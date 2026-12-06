//! cloud-init user data for VM providers (ADR-0119 §4): writes the node's files and environment
//! and starts the node image with Docker. The document is JSON, which is valid YAML, so no value
//! needs YAML escaping.

use base64::Engine as _;
use opngw_core::NodeRole;
use serde_json::{Value, json};

use crate::providers::NodeBootstrap;

/// Host directory bind-mounted as the node's state directory.
pub const HOST_DIR: &str = "/var/lib/opngw-node";
/// Environment file with the setup key (root only).
pub const ENV_FILE: &str = "/etc/opngw/node.env";

/// Published ports per role (host:container).
fn ports(role: NodeRole) -> &'static [&'static str] {
    match role {
        NodeRole::Gateway => &["80:8080", "443:8443", "8445:8445"],
        NodeRole::Edge => &["443:8443"],
        _ => &[],
    }
}

/// Renders `#cloud-config` for `bootstrap`.
#[must_use]
pub fn render(bootstrap: &NodeBootstrap) -> String {
    let b64 = |text: &str| base64::engine::general_purpose::STANDARD.encode(text);
    let mut files: Vec<Value> = bootstrap
        .files
        .iter()
        .map(|file| {
            json!({
                "path": format!("{HOST_DIR}/{}", file.path),
                "permissions": "0600",
                "encoding": "b64",
                "content": b64(&file.content),
            })
        })
        .collect();
    let env = bootstrap
        .env
        .iter()
        .fold(String::new(), |mut env, (key, value)| {
            use std::fmt::Write as _;
            let _ = writeln!(env, "{key}={value}");
            env
        });
    files.push(json!({
        "path": ENV_FILE,
        "permissions": "0600",
        "encoding": "b64",
        "content": b64(&env),
    }));

    let mut run = vec![
        "docker".to_owned(),
        "run".into(),
        "-d".into(),
        "--name".into(),
        "opngw-node".into(),
        "--restart".into(),
        "unless-stopped".into(),
        "--read-only".into(),
        "--cap-drop".into(),
        "ALL".into(),
        "--security-opt".into(),
        "no-new-privileges:true".into(),
        "--tmpfs".into(),
        "/tmp".into(),
        "--env-file".into(),
        ENV_FILE.into(),
        "-v".into(),
        format!("{HOST_DIR}:{}", bootstrap.state_dir),
    ];
    for port in ports(bootstrap.role) {
        run.push("-p".into());
        run.push((*port).to_owned());
    }
    if bootstrap.role == NodeRole::Runner {
        run.push("-v".into());
        run.push("/var/run/docker.sock:/var/run/docker.sock".into());
        run.push("--group-add".into());
        run.push("DOCKER_GID".into());
    }
    run.push(bootstrap.image.clone());
    run.extend(bootstrap.command.iter().cloned());
    let run = if bootstrap.role == NodeRole::Runner {
        // The socket's group is only known on the machine.
        let quoted: Vec<String> = run
            .iter()
            .map(|arg| {
                if arg == "DOCKER_GID" {
                    "\"$(stat -c %g /var/run/docker.sock)\"".to_owned()
                } else {
                    format!("'{}'", arg.replace('\'', "'\\''"))
                }
            })
            .collect();
        json!(["sh", "-c", quoted.join(" ")])
    } else {
        json!(run)
    };
    let document = json!({
        "write_files": files,
        "runcmd": [
            ["chown", "-R", "65532:65532", HOST_DIR],
            ["chmod", "0700", HOST_DIR],
            run,
        ],
    });
    format!(
        "#cloud-config\n{}\n",
        serde_json::to_string_pretty(&document).unwrap_or_default()
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::providers::BootstrapFile;

    fn bootstrap(role: NodeRole) -> NodeBootstrap {
        NodeBootstrap {
            role,
            image: "ghcr.io/benouarets-dev/opngw/gateway:1.0.0".into(),
            state_dir: "/var/lib/opngw".into(),
            env: [(
                "OPNGW_SETUP_KEY".to_owned(),
                "opngw_setup_secret".to_owned(),
            )]
            .into(),
            command: vec!["--config".into(), "/var/lib/opngw/node.toml".into()],
            files: vec![BootstrapFile {
                path: "node.toml".into(),
                content: "[sync]\nendpoint = \"https://sync.example.com:8444\"\n".into(),
            }],
        }
    }

    #[test]
    fn writes_files_and_starts_the_node_image() {
        let rendered = render(&bootstrap(NodeRole::Gateway));
        let (head, body) = rendered.split_once('\n').unwrap();
        assert_eq!(head, "#cloud-config");
        let document: Value = serde_json::from_str(body).unwrap();
        let files = document["write_files"].as_array().unwrap();
        assert_eq!(files[0]["path"], "/var/lib/opngw-node/node.toml");
        assert_eq!(files[0]["permissions"], "0600");
        let env = base64::engine::general_purpose::STANDARD
            .decode(files[1]["content"].as_str().unwrap())
            .unwrap();
        assert_eq!(env, b"OPNGW_SETUP_KEY=opngw_setup_secret\n");
        // The secret is only in the root-only environment file, never on a command line.
        assert!(!body.contains("opngw_setup_secret"));
        let run: Vec<&str> = document["runcmd"][2]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(&run[..3], ["docker", "run", "-d"]);
        assert!(run.windows(2).any(|w| w == ["-p", "443:8443"]));
        assert!(
            run.windows(2)
                .any(|w| w == ["-v", "/var/lib/opngw-node:/var/lib/opngw"])
        );
        assert_eq!(
            &run[run.len() - 3..],
            [
                "ghcr.io/benouarets-dev/opngw/gateway:1.0.0",
                "--config",
                "/var/lib/opngw/node.toml"
            ]
        );
    }

    #[test]
    fn runners_get_the_socket_with_its_group() {
        let rendered = render(&bootstrap(NodeRole::Runner));
        let document: Value = serde_json::from_str(rendered.split_once('\n').unwrap().1).unwrap();
        let run = &document["runcmd"][2];
        assert_eq!(run[0], "sh");
        let script = run[2].as_str().unwrap();
        assert!(script.contains("'--group-add' \"$(stat -c %g /var/run/docker.sock)\""));
        assert!(script.contains("'/var/run/docker.sock:/var/run/docker.sock'"));
    }
}
