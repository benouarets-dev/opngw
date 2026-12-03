//! `opngw login`, `logout`, `whoami` and `switch` (ADR-0089), and how every other command finds
//! its server, credential and tenant: `OPNGW_TOKEN` (pipelines) wins over the stored login.

use std::fmt::Write as _;
use std::io::{BufRead, Write};
use std::path::Path;

use http::Method;
use serde::Deserialize;

use crate::profile::{Named, Profile};
use crate::{Client, Error, device, write};

/// Client label of the command line tool in the console's list of logins.
const CLIENT: &str = "opngw cli";

#[derive(Debug, Deserialize)]
struct Me {
    user: User,
    organizations: Vec<MeOrganization>,
}

#[derive(Debug, Deserialize)]
struct User {
    email: String,
    #[serde(default)]
    display_name: String,
}

#[derive(Debug, Deserialize)]
struct MeOrganization {
    organization: Entity,
    tenants: Vec<MeTenant>,
}

#[derive(Debug, Deserialize)]
struct MeTenant {
    tenant: Entity,
}

#[derive(Debug, Clone, Deserialize)]
struct Entity {
    id: String,
    name: String,
    slug: String,
}

impl Entity {
    fn named(&self) -> Named {
        Named {
            id: self.id.clone(),
            slug: self.slug.clone(),
            name: self.name.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct TokenInfo {
    name: String,
    tenant_id: String,
    #[serde(default)]
    organization_id: Option<String>,
}

/// A tenant the person can open, with its organization.
#[derive(Debug, Clone)]
struct Choice {
    organization: Entity,
    tenant: Entity,
}

impl Me {
    fn choices(&self) -> Vec<Choice> {
        self.organizations
            .iter()
            .flat_map(|o| {
                o.tenants.iter().map(|t| Choice {
                    organization: o.organization.clone(),
                    tenant: t.tenant.clone(),
                })
            })
            .collect()
    }
}

/// Picks a tenant by id, slug or `<organization>/<tenant>`.
fn pick<'a>(choices: &'a [Choice], wanted: &str) -> Result<&'a Choice, Error> {
    let wanted = wanted.trim();
    let matches: Vec<&Choice> = choices
        .iter()
        .filter(|c| {
            c.tenant.id == wanted
                || c.tenant.slug == wanted
                || format!("{}/{}", c.organization.slug, c.tenant.slug) == wanted
        })
        .collect();
    match matches.as_slice() {
        [one] => Ok(one),
        [] => Err(Error::Usage(format!(
            "no tenant {wanted:?}; `opngw switch` lists the tenants you can open"
        ))),
        many => Err(Error::Usage(format!(
            "{wanted:?} is ambiguous; use one of: {}",
            many.iter()
                .map(|c| format!("{}/{}", c.organization.slug, c.tenant.slug))
                .collect::<Vec<_>>()
                .join(", ")
        ))),
    }
}

/// A server URL without trailing slash; `https://` unless given.
fn server_url(text: &str) -> Result<String, Error> {
    let text = text.trim().trim_end_matches('/');
    let url = if text.contains("://") {
        text.to_owned()
    } else {
        format!("https://{text}")
    };
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err(Error::Usage(format!("{text:?}: use https://")));
    }
    Ok(url)
}

/// How the global options and the stored login name the installation.
#[derive(Debug, Clone, Default)]
pub(crate) struct Options {
    /// `--url` / `OPNGW_URL`.
    pub url: Option<String>,
    /// `--token` / `OPNGW_TOKEN`.
    pub token: Option<String>,
    /// `--tenant` / `OPNGW_TENANT`.
    pub tenant: Option<String>,
    /// `--ca-file`.
    pub ca_file: Option<String>,
}

/// An authenticated connection with the tenant (and organization) commands act on.
pub(crate) struct Connection {
    pub client: Client,
    pub tenant: String,
    /// Id of the tenant's organization, if known without another request.
    pub organization: Option<String>,
    /// Slug of the organization, if known.
    pub organization_slug: Option<String>,
}

/// Connects with `OPNGW_TOKEN` (pipelines) or else the login of `opngw login`.
pub(crate) async fn connect(options: &Options, dir: &Path) -> Result<Connection, Error> {
    let profile = Profile::load(dir)?;
    if let Some(token) = &options.token {
        let url = options
            .url
            .clone()
            .or_else(|| profile.server.clone())
            .ok_or_else(|| Error::Usage("set OPNGW_URL or --url".into()))?;
        let client = Client::new(&url, token, options.ca_file.as_deref())?;
        let info: TokenInfo = client.call(Method::GET, "/token", None::<&()>).await?;
        if let Some(wanted) = &options.tenant
            && *wanted != info.tenant_id
        {
            return Err(Error::Usage(
                "a management token works only for its own tenant; drop --tenant/OPNGW_TENANT"
                    .into(),
            ));
        }
        return Ok(Connection {
            client,
            tenant: info.tenant_id,
            organization: info.organization_id,
            organization_slug: None,
        });
    }
    let (Some(server), Some(token)) = (&profile.server, &profile.token) else {
        return Err(Error::Usage(
            "not logged in: run `opngw login --server <console address>` (pipelines set \
             OPNGW_URL and OPNGW_TOKEN)"
                .into(),
        ));
    };
    if let Some(url) = &options.url
        && server_url(url)? != *server
    {
        return Err(Error::Usage(format!(
            "logged in to {server}, not {url}; run `opngw login --server {url}`"
        )));
    }
    let client = Client::new(server, token, options.ca_file.as_deref())?;
    if let Some(wanted) = &options.tenant {
        let me: Me = client.call(Method::GET, "/me", None::<&()>).await?;
        let choices = me.choices();
        let choice = pick(&choices, wanted)?;
        return Ok(Connection {
            client,
            tenant: choice.tenant.id.clone(),
            organization: Some(choice.organization.id.clone()),
            organization_slug: Some(choice.organization.slug.clone()),
        });
    }
    let tenant = profile.tenant.ok_or_else(|| {
        Error::Usage("no tenant chosen: run `opngw switch` or pass --tenant".into())
    })?;
    Ok(Connection {
        client,
        tenant: tenant.id,
        organization: profile.organization.as_ref().map(|o| o.id.clone()),
        organization_slug: profile.organization.map(|o| o.slug),
    })
}

/// `opngw login`: the device flow against the management API; stores the server, the login token
/// and a default tenant.
pub(crate) async fn login(
    options: &Options,
    server: Option<&str>,
    browser: bool,
    dir: &Path,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let mut profile = Profile::load(dir)?;
    let server = server
        .map(str::to_owned)
        .or_else(|| options.url.clone())
        .or_else(|| profile.server.clone())
        .ok_or_else(|| {
            Error::Usage(
                "pass --server with the console's address, e.g. https://console.example.com".into(),
            )
        })?;
    let server = server_url(&server)?;
    let ca_file = options.ca_file.as_deref();
    let tokens = device::login(
        device::Flow {
            base: &server,
            device: "/api/v1/cli/device",
            token: "/api/v1/cli/token",
            client: CLIENT,
            extra: &[],
            browser,
            ca_file,
        },
        out,
    )
    .await?;
    let token = tokens
        .access_token
        .ok_or_else(|| Error::Http("the server returned no login token".into()))?;
    let client = Client::new(&server, &token, ca_file)?;
    let me: Me = client.call(Method::GET, "/me", None::<&()>).await?;
    let choices = me.choices();
    let same_server = profile.server.as_deref() == Some(server.as_str());
    // The previous login of this tool ends: one login per installation and machine.
    if let (true, Some(old)) = (same_server, profile.token.take()) {
        let _ = device::post(&server, "/api/v1/cli/revoke", &[("token", &old)], ca_file).await;
    }
    let keep = profile
        .tenant
        .as_ref()
        .filter(|_| same_server)
        .and_then(|t| choices.iter().find(|c| c.tenant.id == t.id));
    let choice = match &options.tenant {
        Some(wanted) => Some(pick(&choices, wanted)?),
        None => keep.or_else(|| choices.first()),
    };
    profile.sign_out();
    profile.server = Some(server.clone());
    profile.token = Some(token);
    profile.user = Some(me.user.email.clone());
    profile.organization = choice.map(|c| c.organization.named());
    profile.tenant = choice.map(|c| c.tenant.named());
    profile.save(dir)?;
    let mut text = format!("Logged in to {server} as {}.\n", me.user.email);
    match choice {
        Some(c) => {
            let _ = writeln!(
                text,
                "Tenant: {}/{} ({} / {}){}",
                c.organization.slug,
                c.tenant.slug,
                c.organization.name,
                c.tenant.name,
                if choices.len() > 1 {
                    "; change it with `opngw switch`"
                } else {
                    ""
                }
            );
        }
        None => text.push_str("You are not a member of any tenant yet.\n"),
    }
    write(out, &text)
}

/// `opngw logout`: ends the login at the server and forgets it.
pub(crate) async fn logout(
    options: &Options,
    dir: &Path,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let mut profile = Profile::load(dir)?;
    let (Some(server), Some(token)) = (profile.server.clone(), profile.token.clone()) else {
        return write(out, "Not logged in.\n");
    };
    let (status, _) = device::post(
        &server,
        "/api/v1/cli/revoke",
        &[("token", &token)],
        options.ca_file.as_deref(),
    )
    .await?;
    if !status.is_success() {
        return Err(Error::Api(status, "the login could not be ended".into()));
    }
    profile.sign_out();
    profile.save(dir)?;
    write(out, &format!("Logged out of {server}.\n"))
}

/// `opngw whoami`: the person (or management token), organization and tenant commands act on.
pub(crate) async fn whoami(
    options: &Options,
    dir: &Path,
    out: &mut dyn Write,
) -> Result<(), Error> {
    if options.token.is_some() {
        let connection = connect(options, dir).await?;
        let info: TokenInfo = connection
            .client
            .call(Method::GET, "/token", None::<&()>)
            .await?;
        return write(
            out,
            &format!(
                "Management token {:?} (OPNGW_TOKEN)\nServer: {}\nTenant: {}\n",
                info.name,
                connection.client.base(),
                info.tenant_id
            ),
        );
    }
    let connection = connect(options, dir).await?;
    let me: Me = connection
        .client
        .call(Method::GET, "/me", None::<&()>)
        .await?;
    let choices = me.choices();
    let current = choices.iter().find(|c| c.tenant.id == connection.tenant);
    let name = if me.user.display_name.is_empty() {
        me.user.email.clone()
    } else {
        format!("{} <{}>", me.user.display_name, me.user.email)
    };
    let mut text = format!("{name}\nServer: {}\n", connection.client.base());
    match current {
        Some(c) => {
            let _ = writeln!(
                text,
                "Organization: {} ({})\nTenant: {} ({})",
                c.organization.name, c.organization.slug, c.tenant.name, c.tenant.slug
            );
        }
        None => text.push_str("Tenant: none you can open; run `opngw switch`\n"),
    }
    write(out, &text)
}

/// `opngw switch`: chooses the default organization and tenant, by `--tenant` or from a list.
pub(crate) async fn switch(
    options: &Options,
    dir: &Path,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), Error> {
    if options.token.is_some() {
        return Err(Error::Usage(
            "a management token (OPNGW_TOKEN) works only for its own tenant".into(),
        ));
    }
    let mut profile = Profile::load(dir)?;
    let (Some(server), Some(token)) = (profile.server.clone(), profile.token.clone()) else {
        return Err(Error::Usage("not logged in: run `opngw login`".into()));
    };
    let client = Client::new(&server, &token, options.ca_file.as_deref())?;
    let me: Me = client.call(Method::GET, "/me", None::<&()>).await?;
    let choices = me.choices();
    if choices.is_empty() {
        return Err(Error::Invalid("you are not a member of any tenant".into()));
    }
    let choice = if let Some(wanted) = &options.tenant {
        pick(&choices, wanted)?.clone()
    } else {
        let current = profile.tenant.as_ref().map(|t| t.id.as_str());
        let mut text = String::new();
        for (n, c) in choices.iter().enumerate() {
            let _ = writeln!(
                text,
                "{}{:>3}) {}/{}  {} / {}",
                if current == Some(c.tenant.id.as_str()) {
                    "*"
                } else {
                    " "
                },
                n + 1,
                c.organization.slug,
                c.tenant.slug,
                c.organization.name,
                c.tenant.name
            );
        }
        text.push_str("Tenant number: ");
        write(out, &text)?;
        let _ = out.flush();
        let mut line = String::new();
        input
            .read_line(&mut line)
            .map_err(|e| Error::Io("standard input".into(), e))?;
        let n: usize = line
            .trim()
            .parse()
            .ok()
            .filter(|n| (1..=choices.len()).contains(n))
            .ok_or_else(|| Error::Usage(format!("choose 1 to {}", choices.len())))?;
        choices[n - 1].clone()
    };
    profile.organization = Some(choice.organization.named());
    profile.tenant = Some(choice.tenant.named());
    profile.save(dir)?;
    write(
        out,
        &format!(
            "Tenant: {}/{} ({} / {})\n",
            choice.organization.slug,
            choice.tenant.slug,
            choice.organization.name,
            choice.tenant.name
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn choice(org: &str, tenant: &str, id: &str) -> Choice {
        Choice {
            organization: Entity {
                id: format!("{org}-id"),
                name: org.into(),
                slug: org.into(),
            },
            tenant: Entity {
                id: id.into(),
                name: tenant.into(),
                slug: tenant.into(),
            },
        }
    }

    #[test]
    fn tenants_are_picked_by_id_slug_or_both_slugs() {
        let choices = vec![
            choice("acme", "default", "1"),
            choice("acme", "staging", "2"),
            choice("other", "default", "3"),
        ];
        assert_eq!(pick(&choices, "2").unwrap().tenant.id, "2");
        assert_eq!(pick(&choices, "staging").unwrap().tenant.id, "2");
        assert_eq!(pick(&choices, "other/default").unwrap().tenant.id, "3");
        assert!(
            matches!(pick(&choices, "default"), Err(Error::Usage(m)) if m.contains("ambiguous"))
        );
        assert!(pick(&choices, "nope").is_err());
    }

    #[test]
    fn server_urls() {
        assert_eq!(
            server_url("console.example.com/").unwrap(),
            "https://console.example.com"
        );
        assert_eq!(
            server_url("http://localhost:3000").unwrap(),
            "http://localhost:3000"
        );
        assert!(server_url("ftp://x").is_err());
    }
}
