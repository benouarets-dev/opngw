//! The command line tool's own configuration (ADR-0089): the server of `opngw login`, its login
//! token, the chosen organization and tenant, and the registry logins of the docker credential
//! helper. Kept in `config.json` under the user's configuration directory, readable only by its
//! owner (mode 0600).

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::Error;

/// An organization or tenant by id and slug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Named {
    pub id: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
}

/// A registry the docker credential helper signs in to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RegistryEntry {
    /// `https://registry.example.com` (`http://` only for local development).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    /// Login token (`opngw_rt_…`) the docker CLI uses as its identity token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

/// Contents of `config.json`; unknown keys are kept.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Profile {
    /// The installation, e.g. `https://console.example.com` (remembered across logins).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Login token of `opngw login` (`opngw_rt_…`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    /// E-mail address of the person logged in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Default organization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<Named>,
    /// Default tenant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<Named>,
    /// Registry logins of the docker credential helper by host.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub registries: BTreeMap<String, RegistryEntry>,
    #[serde(flatten)]
    pub other: Map<String, Value>,
}

/// The configuration directory: `--config-dir` / `$OPNGW_CONFIG_DIR`, else
/// `$XDG_CONFIG_HOME/opngw`, `~/.config/opngw`, or `%APPDATA%\opngw` on Windows.
pub(crate) fn dir(explicit: Option<&Path>) -> Result<PathBuf, Error> {
    if let Some(dir) = explicit {
        return Ok(dir.to_owned());
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("opngw"));
    }
    if cfg!(windows)
        && let Some(appdata) = std::env::var_os("APPDATA")
    {
        return Ok(PathBuf::from(appdata).join("opngw"));
    }
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".config").join("opngw"))
        .ok_or_else(|| Error::Usage("set HOME or OPNGW_CONFIG_DIR".into()))
}

impl Profile {
    /// Reads `config.json` in `dir`; an absent file is an empty profile.
    pub(crate) fn load(dir: &Path) -> Result<Self, Error> {
        let path = dir.join("config.json");
        match std::fs::read_to_string(&path) {
            Ok(text) if text.trim().is_empty() => Ok(Self::default()),
            Ok(text) => serde_json::from_str(&text)
                .map_err(|e| Error::Document(format!("{}: {e}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(Error::Io(path.display().to_string(), e)),
        }
    }

    /// Writes `config.json` in `dir` (mode 0600, the directory 0700), replacing it atomically.
    pub(crate) fn save(&self, dir: &Path) -> Result<(), Error> {
        let text = serde_json::to_string_pretty(self).map_err(|e| Error::Usage(e.to_string()))?;
        write_private(dir, "config.json", &text)
    }

    /// Forgets the login of `opngw login` (server and registries stay).
    pub(crate) fn sign_out(&mut self) {
        self.token = None;
        self.user = None;
        self.organization = None;
        self.tenant = None;
    }
}

/// Writes `dir/name` readable only by its owner, through a temporary file and a rename, so an
/// interrupted write leaves the old file.
pub(crate) fn write_private(dir: &Path, name: &str, text: &str) -> Result<(), Error> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(dir)
        .map_err(|e| Error::Io(dir.display().to_string(), e))?;
    let path = dir.join(name);
    let temporary = dir.join(format!("{name}.{}.tmp", std::process::id()));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|e| Error::Io(temporary.display().to_string(), e))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.write_all(b"\n"))
        .map_err(|e| Error::Io(temporary.display().to_string(), e))?;
    std::fs::rename(&temporary, &path).map_err(|e| Error::Io(path.display().to_string(), e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_round_trip_privately_and_keep_unknown_keys() {
        let dir = std::env::temp_dir().join(format!("opngw-cli-profile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(Profile::load(&dir).unwrap(), Profile::default());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("config.json"),
            r#"{"server":"https://a.example","later":1}"#,
        )
        .unwrap();
        let mut profile = Profile::load(&dir).unwrap();
        assert_eq!(profile.server.as_deref(), Some("https://a.example"));
        profile.token = Some("opngw_rt_x".into());
        profile.tenant = Some(Named {
            id: "t".into(),
            slug: "default".into(),
            name: String::new(),
        });
        profile.registries.insert(
            "registry.example.com".into(),
            RegistryEntry {
                url: "https://registry.example.com".into(),
                token: Some("opngw_rt_y".into()),
            },
        );
        profile.save(&dir).unwrap();
        let read = Profile::load(&dir).unwrap();
        assert_eq!(read, profile);
        assert_eq!(read.other["later"], 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir.join("config.json")), 0o600);
        }
        let mut out = read;
        out.sign_out();
        assert!(out.token.is_none() && out.tenant.is_none());
        assert_eq!(out.server.as_deref(), Some("https://a.example"));
        assert_eq!(out.registries.len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_directory_can_be_named() {
        assert_eq!(
            dir(Some(Path::new("/tmp/x"))).unwrap(),
            PathBuf::from("/tmp/x")
        );
    }
}
