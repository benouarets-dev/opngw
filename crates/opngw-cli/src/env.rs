//! `opngw env ls|add|rm|pull` (ADR-0089, step 2): the secrets and variables an environment of the
//! linked application needs, through the endpoints of the console's settings. Secret values are
//! write-only: `add` reads them from standard input or a hidden prompt, never from an argument,
//! and `pull` writes only variables.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::path::Path;

use http::Method;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::project::{Prompt, Target};
use crate::{Error, deploy, write};

#[derive(Debug, Deserialize)]
pub(crate) struct Inputs {
    pub environment: String,
    pub secrets: Vec<SecretInput>,
    pub variables: Vec<VariableInput>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct SecretInput {
    pub name: String,
    /// `generated`, `computed` or `input`.
    pub source: String,
    #[serde(default)]
    pub description: Option<String>,
    pub set: bool,
}

#[derive(Debug, Deserialize)]
pub(crate) struct VariableInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub default: Option<String>,
    #[serde(default)]
    pub value: Option<String>,
}

/// What a name is in the manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Secret,
    Variable,
}

impl Kind {
    const fn noun(self) -> &'static str {
        match self {
            Self::Secret => "secret",
            Self::Variable => "variable",
        }
    }

    const fn path(self) -> &'static str {
        match self {
            Self::Secret => "secrets",
            Self::Variable => "variables",
        }
    }
}

impl Inputs {
    /// Whether `name` is a variable or a secret to provide.
    pub(crate) fn kind(&self, name: &str) -> Result<Kind, Error> {
        if self.variables.iter().any(|v| v.name == name) {
            return Ok(Kind::Variable);
        }
        match self.secrets.iter().find(|s| s.name == name) {
            Some(s) if s.source == "computed" => Err(Error::Usage(format!(
                "{name} is computed at every deployment from other values; change its `value` in \
                 opngw.yaml"
            ))),
            Some(_) => Ok(Kind::Secret),
            None => Err(Error::Usage(format!(
                "the manifest declares no secret or variable {name:?} in {}; `opngw env ls` \
                 lists them",
                self.environment
            ))),
        }
    }
}

fn inputs_path(target: &Target, environment: &str) -> String {
    format!(
        "{}/inputs?environment={}",
        target.base(),
        url::form_urlencoded::byte_serialize(environment.as_bytes()).collect::<String>()
    )
}

async fn inputs(target: &Target, environment: &str) -> Result<Inputs, Error> {
    let path = inputs_path(target, environment);
    target.client.call(Method::GET, &path, None::<&()>).await
}

/// `opngw env ls`.
pub(crate) async fn list(
    target: &Target,
    environment: Option<&str>,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let environment = deploy::environment(environment, false, &target.app.environments)?;
    if json {
        let path = inputs_path(target, &environment);
        let view: Value = target.client.call(Method::GET, &path, None::<&()>).await?;
        return write(out, &format!("{view:#}\n"));
    }
    let inputs = inputs(target, &environment).await?;
    write(out, &table(&target.app.name, &inputs))
}

/// The secrets and variables of an environment as a table.
pub(crate) fn table(application: &str, inputs: &Inputs) -> String {
    let mut rows: Vec<(String, &str, String)> = Vec::new();
    for v in &inputs.variables {
        let state = match (&v.value, &v.default) {
            (Some(value), _) => value.clone(),
            (None, Some(default)) => format!("{default} (default)"),
            (None, None) => "missing".to_owned(),
        };
        rows.push((v.name.clone(), "variable", state));
    }
    for s in &inputs.secrets {
        let state = match (s.source.as_str(), s.set) {
            ("computed", _) => "computed",
            ("generated", true) => "generated",
            ("generated", false) => "generated at the next deployment",
            (_, true) => "set",
            (_, false) => "missing",
        };
        rows.push((s.name.clone(), "secret", state.to_owned()));
    }
    let mut text = format!("{application} ({})\n", inputs.environment);
    if rows.is_empty() {
        text.push_str("The manifest declares no secrets or variables.\n");
        return text;
    }
    let width = rows.iter().map(|r| r.0.len()).max().unwrap_or(0).max(4);
    let _ = writeln!(text, "{:<width$}  {:<8}  VALUE", "NAME", "KIND");
    for (name, kind, state) in &rows {
        let _ = writeln!(text, "{name:<width$}  {kind:<8}  {state}");
    }
    let missing = rows.iter().filter(|r| r.2 == "missing").count();
    if missing > 0 {
        let _ = writeln!(
            text,
            "{missing} missing: a deployment is refused until they are set (`opngw env add <name> \
             --env {}`).",
            inputs.environment
        );
    }
    text
}

/// Drops one trailing line break of a value read from a pipe or a prompt.
pub(crate) fn trim_value(mut value: String) -> String {
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    value
}

/// Reads a value from standard input, or from a prompt on the terminal that does not echo.
pub(crate) fn read_value(name: &str, terminal: bool) -> Result<String, Error> {
    if !terminal {
        let mut text = String::new();
        std::io::stdin()
            .read_to_string(&mut text)
            .map_err(|e| Error::Io("standard input".into(), e))?;
        return Ok(trim_value(text));
    }
    hidden(&format!("Value of {name}: "))
}

/// Asks on the terminal without echo (`stty -echo`).
#[cfg(unix)]
fn hidden(question: &str) -> Result<String, Error> {
    use std::io::BufRead;
    use std::process::Command;
    let tty = || {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .map_err(|e| Error::Io("/dev/tty".into(), e))
    };
    let mut terminal = tty()?;
    let stty = |arg: &str| -> Result<(), Error> {
        let status = Command::new("stty")
            .arg(arg)
            .stdin(tty()?)
            .status()
            .map_err(|e| Error::Io("stty".into(), e))?;
        if status.success() {
            Ok(())
        } else {
            Err(Error::Usage(
                "cannot hide the input; pipe the value instead: `printf %s \"$VALUE\" | opngw env \
                 add <name>`"
                    .into(),
            ))
        }
    };
    terminal
        .write_all(question.as_bytes())
        .map_err(|e| Error::Io("/dev/tty".into(), e))?;
    stty("-echo")?;
    let mut line = String::new();
    let read = std::io::BufReader::new(tty()?).read_line(&mut line);
    let restored = stty("echo");
    let _ = terminal.write_all(b"\n");
    read.map_err(|e| Error::Io("/dev/tty".into(), e))?;
    restored?;
    Ok(trim_value(line))
}

#[cfg(not(unix))]
fn hidden(_question: &str) -> Result<String, Error> {
    Err(Error::Usage(
        "pipe the value: `echo VALUE | opngw env add <name>` (no hidden prompt on this platform)"
            .into(),
    ))
}

/// `opngw env add`: sets a secret or variable of an environment.
pub(crate) async fn add(
    target: &Target,
    (name, environment): (&str, Option<&str>),
    value: impl FnOnce() -> Result<String, Error>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let environment = deploy::environment(environment, false, &target.app.environments)?;
    let inputs = inputs(target, &environment).await?;
    let kind = inputs.kind(name)?;
    let value = value()?;
    if kind == Kind::Secret && value.is_empty() {
        return Err(Error::Usage(format!("{name}: the value is empty")));
    }
    let _: Value = target
        .client
        .call(
            Method::PUT,
            &format!("{}/{}/{environment}/{name}", target.base(), kind.path()),
            Some(&json!({ "value": value })),
        )
        .await?;
    write(
        out,
        &format!(
            "Set {} {name} of {} ({environment}); it applies from the next deployment.\n",
            kind.noun(),
            target.app.name
        ),
    )
}

/// `opngw env rm`: removes a secret or a variable value of an environment.
pub(crate) async fn remove(
    target: &Target,
    (name, environment, yes): (&str, Option<&str>, bool),
    prompt: &mut Prompt<'_>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let environment = deploy::environment(environment, false, &target.app.environments)?;
    let inputs = inputs(target, &environment).await?;
    let kind = inputs.kind(name)?;
    if !yes {
        if !prompt.interactive() {
            return Err(Error::Usage("pass --yes to remove without asking".into()));
        }
        let question = format!(
            "Remove {} {name} of {} ({environment})?",
            kind.noun(),
            target.app.name
        );
        if !prompt.confirm(&question, false, out)? {
            return write(out, "Nothing removed.\n");
        }
    }
    let _: Value = target
        .client
        .call(
            Method::DELETE,
            &format!("{}/{}/{environment}/{name}", target.base(), kind.path()),
            None::<&()>,
        )
        .await?;
    let after = if kind == Kind::Variable {
        "its default applies from the next deployment"
    } else {
        "the next deployment needs it again unless opngw generates it"
    };
    write(
        out,
        &format!(
            "Removed {} {name} of {} ({environment}); {after}.\n",
            kind.noun(),
            target.app.name
        ),
    )
}

/// Whether `name` works as an environment variable name.
fn env_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// A value for a dotenv file: bare when safe, else quoted.
fn quoted(value: &str) -> String {
    if !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:@+,".contains(c))
    {
        return value.to_owned();
    }
    let mut text = String::from("\"");
    for c in value.chars() {
        match c {
            '\\' => text.push_str("\\\\"),
            '"' => text.push_str("\\\""),
            '$' => text.push_str("\\$"),
            '\n' => text.push_str("\\n"),
            '\r' => text.push_str("\\r"),
            c => text.push(c),
        }
    }
    text.push('"');
    text
}

/// The dotenv file of an environment, and how many variables have a value in it. Secrets appear
/// as comments: the API never returns their values.
pub(crate) fn dotenv(application: &str, inputs: &Inputs) -> (String, usize) {
    let mut text = format!(
        "# Variables of {application} ({}), written by `opngw env pull`.\n# Secret values are \
         write-only in opngw and not included; set them here by hand.\n",
        inputs.environment
    );
    let mut written = 0;
    for v in &inputs.variables {
        if let Some(d) = &v.description {
            let _ = writeln!(text, "# {d}");
        }
        match v.value.as_ref().or(v.default.as_ref()) {
            Some(value) if env_name(&v.name) => {
                let _ = writeln!(text, "{}={}", v.name, quoted(value));
                written += 1;
            }
            Some(value) => {
                let _ = writeln!(
                    text,
                    "# {} = {} (not a valid variable name here)",
                    v.name,
                    quoted(value)
                );
            }
            None => {
                let _ = writeln!(text, "# {}= (no value in {})", v.name, inputs.environment);
            }
        }
    }
    let secrets: Vec<&SecretInput> = inputs
        .secrets
        .iter()
        .filter(|s| s.source != "computed")
        .collect();
    if !secrets.is_empty() {
        text.push_str("\n# Secrets (values not readable):\n");
        for s in secrets {
            let _ = writeln!(
                text,
                "# {}={}",
                s.name,
                s.description
                    .as_deref()
                    .map_or_else(String::new, |d| format!("  ({d})"))
            );
        }
    }
    (text, written)
}

/// `opngw env pull`: writes the environment's variables to a dotenv file.
pub(crate) async fn pull(
    target: &Target,
    (file, environment, yes): (&Path, Option<&str>, bool),
    prompt: &mut Prompt<'_>,
    out: &mut dyn Write,
) -> Result<(), Error> {
    let environment = deploy::environment(environment, false, &target.app.environments)?;
    let inputs = inputs(target, &environment).await?;
    let (text, written) = dotenv(&target.app.name, &inputs);
    if written == 0 {
        return write(
            out,
            &format!(
                "Nothing to pull: {} has no variable with a value in {environment}, and secret \
                 values are write-only (the API never returns them). No file written.\n",
                target.app.name
            ),
        );
    }
    if file.exists() && !yes {
        if !prompt.interactive() {
            return Err(Error::Usage(format!(
                "{} exists; pass --yes to replace it",
                file.display()
            )));
        }
        if !prompt.confirm(&format!("Replace {}?", file.display()), false, out)? {
            return write(out, "Nothing written.\n");
        }
    }
    let dir = file
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Error::Usage(format!("{}: not a file name", file.display())))?;
    crate::profile::write_private(dir, name, text.trim_end())?;
    let secrets = inputs
        .secrets
        .iter()
        .filter(|s| s.source == "input")
        .count();
    let mut message = format!(
        "Wrote {written} variable{} of {} ({environment}) to {}.\n",
        if written == 1 { "" } else { "s" },
        target.app.name,
        file.display()
    );
    if secrets > 0 {
        let _ = writeln!(
            message,
            "{secrets} secret{} not included: secret values are write-only; they are listed as \
             comments to fill in by hand.",
            if secrets == 1 { " is" } else { "s are" }
        );
    }
    write(out, &message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs() -> Inputs {
        Inputs {
            environment: "production".into(),
            secrets: vec![
                SecretInput {
                    name: "db-password".into(),
                    source: "generated".into(),
                    description: None,
                    set: true,
                },
                SecretInput {
                    name: "database-url".into(),
                    source: "computed".into(),
                    description: None,
                    set: false,
                },
                SecretInput {
                    name: "smtp-password".into(),
                    source: "input".into(),
                    description: Some("Password of the SMTP account".into()),
                    set: false,
                },
            ],
            variables: vec![
                VariableInput {
                    name: "PUBLIC_URL".into(),
                    description: Some("Public address".into()),
                    default: Some("https://app.example.com".into()),
                    value: None,
                },
                VariableInput {
                    name: "BANNER".into(),
                    description: None,
                    default: None,
                    value: Some("Hello \"you\" $HOME".into()),
                },
                VariableInput {
                    name: "SMTP_HOST".into(),
                    description: None,
                    default: None,
                    value: None,
                },
            ],
        }
    }

    #[test]
    fn names_are_secrets_or_variables() {
        let inputs = inputs();
        assert_eq!(inputs.kind("PUBLIC_URL").unwrap(), Kind::Variable);
        assert_eq!(inputs.kind("smtp-password").unwrap(), Kind::Secret);
        assert_eq!(inputs.kind("db-password").unwrap(), Kind::Secret);
        assert!(
            matches!(inputs.kind("database-url"), Err(Error::Usage(m)) if m.contains("computed"))
        );
        assert!(matches!(inputs.kind("nope"), Err(Error::Usage(m)) if m.contains("env ls")));
    }

    #[test]
    fn the_table_shows_state_but_no_secret() {
        let text = table("shop", &inputs());
        assert!(text.starts_with("shop (production)\n"), "{text}");
        assert!(text.contains("https://app.example.com (default)"), "{text}");
        assert!(text.contains("smtp-password  secret    missing"), "{text}");
        assert!(text.contains("2 missing"), "{text}");
    }

    #[test]
    fn dotenv_has_variables_and_names_the_secrets() {
        let (text, written) = dotenv("shop", &inputs());
        assert_eq!(written, 2);
        assert!(
            text.contains("PUBLIC_URL=https://app.example.com\n"),
            "{text}"
        );
        assert!(text.contains(r#"BANNER="Hello \"you\" \$HOME""#), "{text}");
        assert!(
            text.contains("# SMTP_HOST= (no value in production)"),
            "{text}"
        );
        assert!(
            text.contains("# smtp-password=  (Password of the SMTP account)"),
            "{text}"
        );
        assert!(!text.contains("database-url"), "{text}");
    }

    #[test]
    fn values_lose_one_line_break() {
        assert_eq!(trim_value("a\n".into()), "a");
        assert_eq!(trim_value("a\r\n".into()), "a");
        assert_eq!(trim_value("a\n\n".into()), "a\n");
        assert!(env_name("A_1") && env_name("_x") && !env_name("1A") && !env_name("db-host"));
    }
}
