//! `opngw link` and `unlink` (ADR-0089, step 2): a directory bound to an application in
//! `.opngw/project.json`, and how `deploy`, `logs` and `env` find their application: `--app`, else
//! the link of the directory or one of its parents (up to the root of its git repository).

use std::fmt::Write as _;
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use http::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::login::{self, Options};
use crate::{Client, Error, write};

/// Directory of the link, next to `opngw.yaml`.
pub(crate) const DIR: &str = ".opngw";
/// The link inside [`DIR`].
pub(crate) const FILE: &str = "project.json";
/// The manifest a linked directory deploys.
pub(crate) const MANIFEST: &str = "opngw.yaml";

/// Contents of `.opngw/project.json`; unknown keys are kept.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Link {
    /// The installation, e.g. `https://console.example.com`.
    pub server: String,
    pub tenant_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    pub application_id: String,
    /// Application name (as when linked).
    pub application: String,
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

/// Reads the link of `start` or the nearest parent that has one; the search ends at the root of a
/// git repository. Returns the linked directory with the link.
pub(crate) fn find(start: &Path) -> Result<Option<(PathBuf, Link)>, Error> {
    for dir in start.ancestors() {
        let path = dir.join(DIR).join(FILE);
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                let link = serde_json::from_str(&text).map_err(|e| {
                    Error::Document(format!("{}: {e}; run `opngw link` again", path.display()))
                })?;
                return Ok(Some((dir.to_owned(), link)));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(Error::Io(path.display().to_string(), e)),
        }
        if dir.join(".git").exists() {
            break;
        }
    }
    Ok(None)
}

/// Writes the link of `dir`.
pub(crate) fn save(dir: &Path, link: &Link) -> Result<PathBuf, Error> {
    let text = serde_json::to_string_pretty(link).map_err(|e| Error::Usage(e.to_string()))?;
    let target = dir.join(DIR);
    crate::profile::write_private(&target, FILE, &text)?;
    Ok(target.join(FILE))
}

/// Removes the link of `dir` (and `.opngw/` when it is empty then); whether there was one.
pub(crate) fn remove(dir: &Path) -> Result<bool, Error> {
    let path = dir.join(DIR).join(FILE);
    match std::fs::remove_file(&path) {
        Ok(()) => {
            // Other files (none today) keep the directory.
            let _ = std::fs::remove_dir(dir.join(DIR));
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::Io(path.display().to_string(), e)),
    }
}

/// Whether `dir` lies in a git repository.
fn in_git(dir: &Path) -> bool {
    dir.ancestors().any(|d| d.join(".git").exists())
}

/// Adds `.opngw/` to `dir/.gitignore` when `dir` lies in a git repository and the file does not
/// ignore it yet; whether it was added.
pub(crate) fn ignore(dir: &Path) -> Result<bool, Error> {
    if !in_git(dir) {
        return Ok(false);
    }
    let path = dir.join(".gitignore");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(Error::Io(path.display().to_string(), e)),
    };
    if text
        .lines()
        .map(str::trim)
        .any(|l| matches!(l, ".opngw" | ".opngw/" | "/.opngw" | "/.opngw/"))
    {
        return Ok(false);
    }
    let mut text = text;
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str("# opngw link (local only)\n.opngw/\n");
    std::fs::write(&path, text).map_err(|e| Error::Io(path.display().to_string(), e))?;
    Ok(true)
}

/// An application as read from the API (`ApplicationView`).
#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Application {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub components: Vec<Component>,
    #[serde(default)]
    pub environments: Vec<String>,
    /// `opngw.yaml` as stored (single reads only).
    #[serde(default)]
    pub manifest: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct Component {
    pub name: String,
}

#[derive(Deserialize)]
struct Page {
    applications: Vec<Application>,
}

/// Whether `text` looks like an id (a UUID).
pub(crate) fn is_id(text: &str) -> bool {
    text.len() == 36
        && text.char_indices().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

/// Reads an application by id.
async fn read(client: &Client, tenant: &str, id: &str) -> Result<Application, Error> {
    client
        .call(
            Method::GET,
            &format!("/tenants/{tenant}/applications/{id}"),
            None::<&()>,
        )
        .await
}

/// Resolves `--app <name|id>`.
async fn resolve(client: &Client, tenant: &str, app: &str) -> Result<Application, Error> {
    let id = if is_id(app) {
        app.to_owned()
    } else {
        crate::app::find(client, tenant, app)
            .await?
            .ok_or_else(|| {
                Error::Usage(format!(
                    "no application {app:?} in this tenant; `opngw link` lists them"
                ))
            })?
    };
    match read(client, tenant, &id).await {
        Err(Error::Api(StatusCode::NOT_FOUND, _)) => Err(Error::Usage(format!(
            "no application {app:?} in this tenant; `opngw link` lists them"
        ))),
        other => other,
    }
}

/// The application a command acts on, with its connection.
#[derive(Debug)]
pub(crate) struct Target {
    pub client: Client,
    pub tenant: String,
    pub app: Application,
    /// The linked directory, else the working directory (where `opngw.yaml` is looked for).
    pub root: PathBuf,
}

impl Target {
    /// `/tenants/{tenant}/applications/{id}`.
    pub(crate) fn base(&self) -> String {
        format!("/tenants/{}/applications/{}", self.tenant, self.app.id)
    }
}

/// Connects and finds the application: `--app`, else the link of `cwd`.
pub(crate) async fn target(
    options: &Options,
    dir: &Path,
    cwd: &Path,
    app: Option<&str>,
) -> Result<Target, Error> {
    if let Some(app) = app {
        let connection = login::connect(options, dir).await?;
        let found = resolve(&connection.client, &connection.tenant, app).await?;
        return Ok(Target {
            client: connection.client,
            tenant: connection.tenant,
            app: found,
            root: cwd.to_owned(),
        });
    }
    let Some((root, link)) = find(cwd)? else {
        return Err(Error::Usage(
            "this directory is not linked to an application: run `opngw link`, or pass \
             --app <name>"
                .into(),
        ));
    };
    let mut options = options.clone();
    // A management token has its own tenant; a login uses the linked one.
    if options.token.is_none() && options.tenant.is_none() {
        options.tenant = Some(link.tenant_id.clone());
    }
    let connection = login::connect(&options, dir).await?;
    if connection.client.base() != link.server.trim_end_matches('/') {
        return Err(Error::Usage(format!(
            "{} is linked to {}, but you use {}; run `opngw login --server {}` or `opngw link` \
             again",
            root.display(),
            link.server,
            connection.client.base(),
            link.server
        )));
    }
    if connection.tenant != link.tenant_id {
        return Err(Error::Usage(format!(
            "{} is linked to an application of another tenant ({}); pass --app, or run \
             `opngw link` again",
            root.display(),
            link.tenant_id
        )));
    }
    let found = match read(&connection.client, &connection.tenant, &link.application_id).await {
        Err(Error::Api(StatusCode::NOT_FOUND, _)) => {
            return Err(Error::Usage(format!(
                "the linked application {} no longer exists; run `opngw link` again",
                link.application
            )));
        }
        other => other?,
    };
    Ok(Target {
        client: connection.client,
        tenant: connection.tenant,
        app: found,
        root,
    })
}

/// Questions on the terminal; `None` without one (then nothing is asked).
pub(crate) struct Prompt<'a> {
    pub input: Option<&'a mut dyn BufRead>,
}

impl Prompt<'_> {
    /// Asks `question` and returns the answer, trimmed.
    pub(crate) fn ask(&mut self, question: &str, out: &mut dyn Write) -> Result<String, Error> {
        let Some(input) = self.input.as_mut() else {
            return Err(Error::Usage("no terminal to ask on".into()));
        };
        write(out, question)?;
        let _ = out.flush();
        let mut line = String::new();
        input
            .read_line(&mut line)
            .map_err(|e| Error::Io("standard input".into(), e))?;
        Ok(line.trim().to_owned())
    }

    /// Asks a yes/no question; `default` on an empty answer.
    pub(crate) fn confirm(
        &mut self,
        question: &str,
        default: bool,
        out: &mut dyn Write,
    ) -> Result<bool, Error> {
        let hint = if default { "[Y/n]" } else { "[y/N]" };
        let answer = self.ask(&format!("{question} {hint} "), out)?;
        Ok(match answer.as_str() {
            "" => default,
            a => matches!(a, "y" | "Y" | "yes" | "Yes"),
        })
    }

    pub(crate) const fn interactive(&self) -> bool {
        self.input.is_some()
    }
}

/// The name in `dir/opngw.yaml`, if the file is there and valid.
fn manifest_name(dir: &Path) -> Option<(String, String)> {
    let text = std::fs::read_to_string(dir.join(MANIFEST)).ok()?;
    let manifest = opngw_core::manifest::parse(&text).ok()?;
    Some((manifest.name, text))
}

/// What `opngw link` decided.
enum Choice {
    Existing(Application),
    Create(String),
}

/// `opngw link`: binds `cwd` to an application of the tenant.
pub(crate) async fn link(
    options: &Options,
    dir: &Path,
    cwd: &Path,
    (app, yes, json): (Option<&str>, bool, bool),
    prompt: &mut Prompt<'_>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let connection = login::connect(options, dir).await?;
    let (client, tenant) = (&connection.client, connection.tenant.as_str());
    let local = manifest_name(cwd);
    let choice = if let Some(app) = app {
        Choice::Existing(resolve(client, tenant, app).await?)
    } else {
        let page: Page = client
            .call(
                Method::GET,
                &format!("/tenants/{tenant}/applications?limit=200"),
                None::<&()>,
            )
            .await?;
        choose(&page.applications, local.as_ref(), yes, prompt, out)?
    };
    let (found, created) = match choice {
        Choice::Existing(found) => (found, false),
        Choice::Create(manifest) => {
            let created: Application = client
                .call(
                    Method::POST,
                    &format!("/tenants/{tenant}/applications"),
                    Some(&json!({ "manifest": manifest })),
                )
                .await?;
            (created, true)
        }
    };
    let link = Link {
        server: client.base().to_owned(),
        tenant_id: tenant.to_owned(),
        organization_id: connection.organization.clone(),
        application_id: found.id.clone(),
        application: found.name.clone(),
        other: Map::new(),
    };
    let path = save(cwd, &link)?;
    let ignored = ignore(cwd)?;
    if json {
        let text = json!({
            "path": path,
            "server": link.server,
            "tenant_id": link.tenant_id,
            "application_id": link.application_id,
            "application": link.application,
            "created": created,
        });
        return write(out, &format!("{text:#}\n"));
    }
    let mut text = String::new();
    if created {
        let _ = writeln!(
            text,
            "Created application {} from ./{MANIFEST}.",
            found.name
        );
    }
    let _ = writeln!(text, "Linked {} to {}.", cwd.display(), found.name);
    if ignored {
        text.push_str("Added .opngw/ to .gitignore.\n");
    }
    text.push_str("Next: `opngw env ls`, then `opngw deploy --wait`.\n");
    write(out, &text)
}

/// Picks the application to link: the one named in `./opngw.yaml`, else from a list, else a new
/// one from `./opngw.yaml`.
fn choose(
    applications: &[Application],
    local: Option<&(String, String)>,
    yes: bool,
    prompt: &mut Prompt<'_>,
    out: &mut dyn Write,
) -> Result<Choice, Error> {
    if let Some((name, _)) = local
        && let Some(found) = applications.iter().find(|a| a.name == *name)
    {
        if yes
            || !prompt.interactive()
            || prompt.confirm(&format!("Link to application {name}?"), true, out)?
        {
            return Ok(Choice::Existing(found.clone()));
        }
    } else if let Some((name, manifest)) = local {
        if yes {
            return Ok(Choice::Create(manifest.clone()));
        }
        if !prompt.interactive() {
            return Err(Error::Usage(format!(
                "no application {name:?} yet: pass --yes to create it from ./{MANIFEST}, or \
                 --app <name>"
            )));
        }
    }
    if !prompt.interactive() {
        return Err(Error::Usage(
            "pass --app <name> (no terminal to choose on)".into(),
        ));
    }
    let create = local.filter(|(name, _)| !applications.iter().any(|a| a.name == *name));
    if applications.is_empty() && create.is_none() {
        return Err(Error::Usage(format!(
            "the tenant has no applications yet: write ./{MANIFEST} (check it with `opngw app \
             validate`) and run `opngw link` again"
        )));
    }
    let mut text = String::new();
    for (n, a) in applications.iter().enumerate() {
        let _ = writeln!(text, "{:>3}) {}", n + 1, a.name);
    }
    if let Some((name, _)) = create {
        let _ = writeln!(text, "  c) create {name} from ./{MANIFEST}");
    }
    write(out, &text)?;
    let question = if create.is_some() {
        "Application number, or c: "
    } else {
        "Application number: "
    };
    let answer = prompt.ask(question, out)?;
    if let Some((_, manifest)) = create
        && matches!(answer.as_str(), "c" | "C")
    {
        return Ok(Choice::Create(manifest.clone()));
    }
    let n: usize = answer
        .parse()
        .ok()
        .filter(|n| (1..=applications.len()).contains(n))
        .ok_or_else(|| Error::Usage(format!("choose 1 to {}", applications.len())))?;
    Ok(Choice::Existing(applications[n - 1].clone()))
}

/// `opngw unlink`: forgets the link of `cwd` (or the parent that has it).
pub(crate) fn unlink(cwd: &Path, out: &mut dyn Write) -> Result<(), Error> {
    match find(cwd)? {
        Some((root, link)) => {
            remove(&root)?;
            write(
                out,
                &format!("Unlinked {} from {}.\n", root.display(), link.application),
            )
        }
        None => write(out, "This directory is not linked.\n"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("opngw-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn link() -> Link {
        Link {
            server: "https://console.example.com".into(),
            tenant_id: "t1".into(),
            organization_id: None,
            application_id: "a1".into(),
            application: "shop".into(),
            other: Map::new(),
        }
    }

    #[test]
    fn links_are_found_in_parents_up_to_the_repository() {
        let dir = temp("link");
        let repo = dir.join("repo");
        let nested = repo.join("web/src");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        assert!(find(&nested).unwrap().is_none());

        let path = save(&repo, &link()).unwrap();
        assert!(path.ends_with(".opngw/project.json"));
        let (root, found) = find(&nested).unwrap().unwrap();
        assert_eq!(root, repo);
        assert_eq!(found, link());

        // A link above the repository is not used.
        remove(&repo).unwrap();
        save(&dir, &link()).unwrap();
        assert!(find(&nested).unwrap().is_none());
        assert!(!repo.join(DIR).exists());

        // Unknown keys survive; a broken file names the fix.
        std::fs::write(
            dir.join(".opngw/project.json"),
            r#"{"server":"s","tenant_id":"t","application_id":"a","application":"x","later":1}"#,
        )
        .unwrap();
        let (_, found) = find(&dir).unwrap().unwrap();
        assert_eq!(found.other["later"], 1);
        std::fs::write(dir.join(".opngw/project.json"), "{").unwrap();
        assert!(matches!(find(&dir), Err(Error::Document(m)) if m.contains("opngw link")));
        assert!(remove(&dir).unwrap());
        assert!(!remove(&dir).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn gitignore_gets_the_link_once() {
        let dir = temp("ignore");
        assert!(!ignore(&dir).unwrap(), "not a repository");
        assert!(!dir.join(".gitignore").exists());
        std::fs::create_dir_all(dir.join(".git")).unwrap();
        std::fs::write(dir.join(".gitignore"), "node_modules").unwrap();
        assert!(ignore(&dir).unwrap());
        assert!(!ignore(&dir).unwrap());
        let text = std::fs::read_to_string(dir.join(".gitignore")).unwrap();
        assert_eq!(text, "node_modules\n# opngw link (local only)\n.opngw/\n");
        std::fs::write(dir.join(".gitignore"), "/.opngw\n").unwrap();
        assert!(!ignore(&dir).unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn ids_are_told_from_names() {
        assert!(is_id("0b7c1c1e-4f43-4a51-9d1e-2f0c3b9a7e11"));
        assert!(!is_id("shop"));
        assert!(!is_id("0b7c1c1e04f43-4a51-9d1e-2f0c3b9a7e11"));
    }

    fn app(name: &str) -> Application {
        Application {
            id: format!("{name}-id"),
            name: name.into(),
            components: Vec::new(),
            environments: Vec::new(),
            manifest: None,
        }
    }

    #[test]
    fn the_manifest_decides_without_a_terminal() {
        let local = ("shop".to_owned(), "name: shop".to_owned());
        let mut none = Prompt { input: None };
        let mut out = Vec::new();
        let apps = vec![app("blog"), app("shop")];
        let chosen = choose(&apps, Some(&local), false, &mut none, &mut out).unwrap();
        assert!(matches!(chosen, Choice::Existing(a) if a.id == "shop-id"));
        let missing = choose(&[app("blog")], Some(&local), false, &mut none, &mut out);
        assert!(matches!(missing, Err(Error::Usage(m)) if m.contains("--yes")));
        let created = choose(&[app("blog")], Some(&local), true, &mut none, &mut out).unwrap();
        assert!(matches!(created, Choice::Create(m) if m == "name: shop"));
        assert!(matches!(
            choose(&apps, None, false, &mut none, &mut out),
            Err(Error::Usage(m)) if m.contains("--app")
        ));
    }

    #[test]
    fn a_terminal_chooses_from_the_list() {
        let local = ("shop".to_owned(), "name: shop".to_owned());
        let mut out = Vec::new();
        let mut input: &[u8] = b"2\n";
        let mut prompt = Prompt {
            input: Some(&mut input),
        };
        let chosen = choose(&[app("a"), app("b")], None, false, &mut prompt, &mut out).unwrap();
        assert!(matches!(chosen, Choice::Existing(a) if a.name == "b"));

        let mut input: &[u8] = b"c\n";
        let mut prompt = Prompt {
            input: Some(&mut input),
        };
        let mut out = Vec::new();
        let chosen = choose(&[app("a")], Some(&local), false, &mut prompt, &mut out).unwrap();
        assert!(matches!(chosen, Choice::Create(_)));
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("c) create shop from ./opngw.yaml"), "{text}");

        // Declining the matching application shows the list.
        let mut input: &[u8] = b"n\n1\n";
        let mut prompt = Prompt {
            input: Some(&mut input),
        };
        let mut out = Vec::new();
        let chosen = choose(
            &[app("a"), app("shop")],
            Some(&local),
            false,
            &mut prompt,
            &mut out,
        )
        .unwrap();
        assert!(matches!(chosen, Choice::Existing(a) if a.name == "a"));
    }
}
