use super::*;

/// The monorepo example from the manifest guide.
const SHOP: &str = r#"
version: 1
name: shop
components:
  web:
    kind: application
    preset: nextjs
    build:
      context: apps/web
    depends_on: [api]
    env:
      API_URL: http://api
    routes:
      - host: shop.example.com
        access: { public: true }
  api:
    kind: api
    build:
      context: services/api
      dockerfile: Dockerfile
    port: 8080
    protocol: grpc
    replicas: 2
    resources: { cpu: 500m, memory: 512Mi }
    health: { path: /healthz, interval: 10s, timeout: 2s }
    volumes:
      - { name: uploads, path: /data/uploads, size: 10Gi }
    secrets:
      DATABASE_URL: shop-database-url
    routes:
      - host: shop.example.com
        prefix: /api
        access: { api_key: {} }
        rate_limits:
          - { key: ip, requests: 100, window_seconds: 60 }
  nightly:
    kind: workflow
    preset: python
    build:
      context: workflows
    workflow:
      entry: nightly.py
      schedules: ["0 3 * * *"]
      events: [orders.created]
      api: true
      retries: 2
      timeout: 30m
environments:
  production:
    components:
      api: { replicas: 3 }
  staging:
    branch: develop
  preview:
    pull_requests: true
    components:
      web:
        env: { NEXT_PUBLIC_BANNER: preview }
"#;

fn problems(yaml: &str) -> Vec<String> {
    parse(yaml)
        .expect_err("manifest should be invalid")
        .iter()
        .map(ToString::to_string)
        .collect()
}

fn component(body: &str) -> String {
    format!("version: 1\nname: shop\ncomponents:\n  web:\n{body}")
}

#[test]
fn parses_a_monorepo() {
    let manifest = parse(SHOP).unwrap();
    assert_eq!(manifest.name, "shop");
    let names: Vec<&str> = manifest
        .components
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(names, ["api", "nightly", "web"]);

    let api = &manifest.components[0];
    assert_eq!(api.kind, ComponentKind::Api);
    assert_eq!(api.port, Some(8080));
    assert_eq!(api.protocol, Protocol::Grpc);
    assert_eq!(api.replicas, 2);
    assert_eq!(
        api.resources,
        Resources {
            cpu_millis: Some(500),
            memory_bytes: Some(512 << 20),
        }
    );
    assert_eq!(api.volumes[0].size_bytes, Some(10 << 30));
    assert_eq!(api.secrets["DATABASE_URL"], "shop-database-url");
    assert_eq!(api.routes[0].prefix, "/api");
    assert!(api.routes[0].access.api_key.is_some());
    let Source::Build(build) = &api.source else {
        panic!("api is built")
    };
    assert_eq!(build.dockerfile.as_deref(), Some("Dockerfile"));

    let nightly = &manifest.components[1];
    assert_eq!(nightly.port, None);
    assert_eq!(nightly.replicas, 0);
    let workflow = nightly.workflow.as_ref().unwrap();
    assert_eq!(workflow.timeout_seconds, 1800);
    assert_eq!(workflow.retries, 2);

    let web = &manifest.components[2];
    assert_eq!(web.port, Some(3000), "from the Next.js preset");
    assert_eq!(web.depends_on, ["api"]);
    assert_eq!(web.routes[0].prefix, "/");

    let environments: Vec<&str> = manifest
        .environments
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    assert_eq!(environments, ["preview", "production", "staging"]);
    assert!(manifest.environments[0].pull_requests);
    assert_eq!(manifest.environments[1].overrides["api"].replicas, Some(3));
    assert_eq!(manifest.environments[2].branch.as_deref(), Some("develop"));
}

#[test]
fn defaults_to_production_from_the_default_branch() {
    let manifest = parse(&component(
        "    kind: api\n    image: ghcr.io/acme/api@sha256:abc\n    port: 80\n",
    ))
    .unwrap();
    assert_eq!(manifest.environments.len(), 1);
    assert_eq!(manifest.environments[0].name, "production");
    assert_eq!(manifest.environments[0].branch, None);
    assert_eq!(
        manifest.components[0].source,
        Source::Image("ghcr.io/acme/api@sha256:abc".into())
    );
}

#[test]
fn reports_syntax_errors_with_positions() {
    assert_eq!(
        problems(&component("    kind: api\n    prt: 80\n")),
        [
            "6:5: unknown field `prt`, expected one of kind, preset, build, image, start, release, port, protocol, replicas, resources, health, volumes, env, secrets, depends_on, routes, workflow, scale_to_zero, isolate, openapi, triggers, callers, mtls, acme, dev, isolation"
        ]
    );
    let unknown_kind = problems(&component("    kind: job\n"));
    assert!(unknown_kind[0].starts_with("5:11: "), "{unknown_kind:?}");
    let missing = problems("version: 1\nname: shop\n");
    assert!(missing[0].contains("components"), "{missing:?}");
}

#[test]
fn reports_every_problem_in_order() {
    let yaml = "version: 2\nname: Shop\ncomponents:\n  web:\n    kind: api\n    image: nginx\n    port: 70000\n    replicas: 0\n    resources: { cpu: lots, memory: 1Gb }\n";
    assert_eq!(
        problems(yaml),
        [
            "1:10: version: unsupported version 2; this opngw reads version 1",
            "2:7: name: use lower-case letters, digits and '-' (1–63, starting with a letter)",
            "7:11: components.web.port: must be 1–65535",
            "8:15: components.web.replicas: must be 1–100",
            "9:23: components.web.resources.cpu: cores as \"0.5\", \"2\" or \"500m\" (10m–64 cores)",
            "9:37: components.web.resources.memory: size as \"512Mi\" or \"2Gi\" (16Mi–256Gi)",
        ]
    );
}

#[test]
fn checks_sources_and_presets() {
    for (body, expected) in [
        (
            "    kind: api\n    port: 80\n",
            "set build (with a dockerfile), image or preset",
        ),
        (
            "    kind: api\n    image: nginx\n    build: { dockerfile: Dockerfile }\n    port: 80\n",
            "set either build or image, not both",
        ),
        (
            "    kind: application\n    preset: nextjs\n    image: nginx\n",
            "a ready image needs no preset",
        ),
        (
            "    kind: api\n    preset: nextjs\n",
            "preset nextjs builds a application, not a api",
        ),
        (
            "    kind: application\n    preset: astro\n    build: { dockerfile: Dockerfile }\n",
            "a preset generates the Dockerfile",
        ),
        (
            "    kind: api\n    build: { context: . }\n    port: 80\n",
            "set dockerfile or a preset",
        ),
        (
            "    kind: api\n    build: { context: ../other, dockerfile: Dockerfile }\n    port: 80\n",
            "must be a relative path inside the repository",
        ),
        (
            "    kind: api\n    build: { dockerfile: Dockerfile, command: make }\n    port: 80\n",
            "command replaces a preset's build command",
        ),
        (
            "    kind: api\n    image: nginx\n",
            "set port (no preset provides one)",
        ),
        (
            "    kind: api\n    image: 'bad image'\n    port: 80\n",
            "not an image reference",
        ),
    ] {
        let found = problems(&component(body));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{body}: {found:?}"
        );
    }
}

#[test]
fn checks_workflows() {
    for (body, expected) in [
        (
            "    kind: workflow\n    preset: python\n",
            "declare a trigger",
        ),
        (
            "    kind: workflow\n    preset: python\n    workflow: { entry: main.py }\n",
            "declare a trigger",
        ),
        (
            "    kind: workflow\n    preset: python\n    port: 80\n    protocol: grpc\n    workflow: { api: true }\n",
            "workflows are not called by internal name",
        ),
        (
            "    kind: workflow\n    preset: python\n    replicas: 2\n    workflow: { entry: main.py, api: true }\n",
            "workflows run per invocation",
        ),
        (
            "    kind: workflow\n    preset: typescript\n    workflow: { entry: main.ts, schedules: ['61 * * * *'] }\n",
            "cron expression with five fields",
        ),
        (
            "    kind: workflow\n    preset: typescript\n    workflow: { entry: main.ts, events: [Orders] }\n",
            "event names use lower-case letters",
        ),
        (
            "    kind: workflow\n    preset: python\n    workflow: { entry: main.py, api: true, retries: 11, timeout: 2d }\n",
            "must be 0–10",
        ),
        (
            "    kind: workflow\n    preset: python\n    routes: [{ host: a.example.com, access: { public: true } }]\n    workflow: { entry: main.py, api: true }\n",
            "workflows have no public route",
        ),
        (
            "    kind: api\n    image: nginx\n    port: 80\n    workflow: { entry: main.py, api: true }\n",
            "only workflow components take workflow settings",
        ),
    ] {
        let found = problems(&component(body));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{body}: {found:?}"
        );
    }
}

#[test]
fn checks_routes_variables_and_volumes() {
    for (body, expected) in [
        (
            "    kind: api\n    image: nginx\n    port: 80\n    routes: [{ host: '*.com', access: { public: true } }]\n",
            "optionally `*.` + a domain",
        ),
        (
            "    kind: api\n    image: nginx\n    port: 80\n    routes: [{ host: a.example.com, prefix: api, access: { public: true } }]\n",
            "must start with '/'",
        ),
        (
            "    kind: api\n    image: nginx\n    port: 80\n    routes: [{ host: a.example.com, access: {} }]\n",
            "routes are denied by default",
        ),
        (
            "    kind: api\n    image: nginx\n    port: 80\n    routes:\n      - { host: a.example.com, access: { public: true } }\n      - { host: A.example.com, access: { public: true } }\n",
            "a.example.com/ is already routed to web",
        ),
        (
            "    kind: api\n    image: nginx\n    port: 80\n    env: { 1X: a }\n",
            "variable names use letters",
        ),
        (
            "    kind: api\n    image: nginx\n    port: 80\n    env: { OPNGW_TOKEN: a }\n",
            "the OPNGW_ prefix is reserved",
        ),
        (
            "    kind: api\n    image: nginx\n    port: 80\n    secrets: { DB: 'postgres://user:pw@db/x' }\n",
            "never its value",
        ),
        (
            "    kind: api\n    image: nginx\n    port: 80\n    env: { DB: a }\n    secrets: { DB: db }\n",
            "already set in env",
        ),
        (
            "    kind: api\n    image: nginx\n    port: 80\n    volumes: [{ name: a, path: /data }, { name: b, path: /data }]\n",
            "mounted twice",
        ),
        (
            "    kind: api\n    image: nginx\n    port: 80\n    volumes: [{ name: a, path: data }]\n",
            "must be an absolute path",
        ),
        (
            "    kind: api\n    image: nginx\n    port: 80\n    health: { path: /h, interval: 5s, timeout: 5s }\n",
            "must be shorter than the interval",
        ),
    ] {
        let found = problems(&component(body));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{body}: {found:?}"
        );
    }
}

#[test]
fn checks_dependencies() {
    let yaml = "version: 1\nname: shop\ncomponents:\n  a:\n    kind: api\n    image: x\n    port: 1\n    depends_on: [b, missing, a]\n  b:\n    kind: api\n    image: x\n    port: 1\n    depends_on: [c]\n  c:\n    kind: api\n    image: x\n    port: 1\n    depends_on: [a]\n";
    let found = problems(yaml);
    assert!(
        found
            .iter()
            .any(|p| p.contains("unknown component \"missing\"")),
        "{found:?}"
    );
    assert!(
        found.iter().any(|p| p.contains("cannot depend on itself")),
        "{found:?}"
    );
    assert!(
        found
            .iter()
            .any(|p| p.contains("dependency cycle: a → b → c → a")),
        "{found:?}"
    );
}

#[test]
fn checks_environments() {
    let base =
        "version: 1\nname: shop\ncomponents:\n  web:\n    kind: api\n    image: x\n    port: 1\n";
    for (environments, expected) in [
        ("  a: {}\n  b: {}\n", "a already deploys the default branch"),
        (
            "  a: { pull_requests: true }\n  b: { pull_requests: true }\n",
            "a already takes the pull request previews",
        ),
        (
            "  a: { branch: main, pull_requests: true }\n",
            "previews follow pull requests",
        ),
        (
            "  a: { branch: main }\n  b: { branch: main }\n",
            "already deploys another environment",
        ),
        ("  a: { branch: 'bad..name' }\n", "not a valid branch name"),
        (
            "  a: { components: { api: { replicas: 2 } } }\n",
            "unknown component \"api\"",
        ),
        ("  Prod: {}\n", "environments.Prod: use lower-case letters"),
    ] {
        let found = problems(&format!("{base}environments:\n{environments}"));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{environments}: {found:?}"
        );
    }
}

#[test]
fn recognizes_tenant_configuration() {
    let found = problems("# exported\nformat: 1\nroutes: []\n");
    assert_eq!(found.len(), 1);
    assert!(
        found[0].starts_with("2:1: format: this is a tenant configuration"),
        "{found:?}"
    );
}

#[test]
fn rejects_oversized_files() {
    let found = problems(&"#".repeat(MAX_BYTES + 1));
    assert_eq!(found, ["0:0: the manifest is larger than 256 KiB"]);
}

#[test]
fn parses_units() {
    assert_eq!(parse_cpu("0.5"), Some(500));
    assert_eq!(parse_cpu("2"), Some(2000));
    assert_eq!(parse_cpu("250m"), Some(250));
    assert_eq!(parse_cpu("0.0001"), None);
    assert_eq!(parse_cpu("5m"), None);
    assert_eq!(parse_cpu("65"), None);
    assert_eq!(parse_size("1Ki"), Some(1024));
    assert_eq!(parse_size("1GB"), None);
    assert_eq!(parse_size("Gi"), None);
    assert_eq!(parse_duration("90s"), Some(90));
    assert_eq!(parse_duration("2h"), Some(7200));
    assert_eq!(parse_duration("1d"), Some(86_400));
    assert_eq!(parse_duration("1w"), None);
    assert!(is_cron("*/15 0-6,22-23 * 1-12 1-5"));
    assert!(is_cron("0 3 1 * 7"));
    assert!(!is_cron("0 3 * *"));
    assert!(!is_cron("0 24 * * *"));
    assert!(!is_cron("5/2 * * * *"));
    assert!(!is_cron("*/0 * * * *"));
}

#[test]
fn starters_are_valid_manifests() {
    for kind in [
        ComponentKind::Api,
        ComponentKind::Application,
        ComponentKind::Workflow,
        ComponentKind::Worker,
        ComponentKind::Isolate,
    ] {
        let presets = [
            None,
            Some(Preset::Nextjs),
            Some(Preset::Static),
            Some(Preset::Go),
            Some(Preset::Express),
            Some(Preset::Python),
            Some(Preset::Typescript),
        ];
        for preset in presets {
            match starter("shop", kind, preset) {
                Ok(yaml) => {
                    let manifest = parse(&yaml).unwrap_or_else(|e| panic!("{yaml}\n{e:?}"));
                    assert_eq!(manifest.components[0].kind, kind);
                    // SQLite first (PLATFORM.md §3.6).
                    assert_eq!(manifest.resources["db"].kind, ResourceKind::Sqlite);
                }
                Err(message) => {
                    assert!(preset.is_some_and(|p| !p.fits(kind)), "{message}");
                }
            }
        }
    }
    assert!(starter("Shop", ComponentKind::Api, None).is_err());
}

#[test]
fn starters_choose_their_database() {
    let postgres =
        starter_with("shop", ComponentKind::Api, None, StarterDatabase::Postgres).expect("starter");
    let manifest = parse(&postgres).expect("valid");
    assert!(manifest.resources["db"].runs_postgres());
    let none =
        starter_with("shop", ComponentKind::Api, None, StarterDatabase::None).expect("starter");
    assert!(parse(&none).expect("valid").resources.is_empty());
    assert!(starter_with("Shop", ComponentKind::Api, None, StarterDatabase::None).is_err());
}

/// Manduo's shape: one Go image for API, worker and migrations, a Next.js web app and PostgreSQL.
const MANDUO: &str = r#"
version: 1
name: manduo
components:
  db:
    kind: worker
    image: postgres:18-alpine
    port: 5432
    protocol: tcp
    volumes:
      - { name: data, path: /var/lib/postgresql, size: 20Gi }
    secrets:
      POSTGRES_PASSWORD: manduo-db-password
  api:
    kind: api
    build: { context: api, dockerfile: Dockerfile }
    start: manduo serve
    release: { command: manduo migrate, timeout: 15m }
    port: 8080
    health: { path: /healthz }
    depends_on: [db]
    secrets:
      MANDUO_DATABASE_URL: manduo-database-url
    routes:
      - host: api.manduo.app
        prefix: /v1
        access: { oauth: { directory: Manduo, scopes: ["manduo:api"] } }
  worker:
    kind: worker
    build: { context: api, dockerfile: Dockerfile }
    start: manduo worker
    depends_on: [db]
    secrets:
      MANDUO_DATABASE_URL: manduo-database-url
  web:
    kind: application
    preset: nextjs
    build: { context: web }
    depends_on: [api]
    routes:
      - host: manduo.app
        access: { public: true }
"#;

#[test]
fn parses_workers_tcp_services_and_release_steps() {
    let manifest = parse(MANDUO).unwrap();
    let by = |name: &str| manifest.components.iter().find(|c| c.name == name).unwrap();
    let db = by("db");
    assert_eq!(db.kind, ComponentKind::Worker);
    assert_eq!(
        (db.port, db.protocol, db.replicas),
        (Some(5432), Protocol::Tcp, 1)
    );
    let api = by("api");
    assert_eq!(api.start.as_deref(), Some("manduo serve"));
    assert_eq!(
        api.release,
        Some(Release {
            command: "manduo migrate".into(),
            timeout_seconds: 900,
        })
    );
    let worker = by("worker");
    assert_eq!((worker.port, worker.replicas), (None, 1));
    assert_eq!(worker.routes, []);
    assert_eq!(by("web").port, Some(3000));
}

#[test]
fn checks_workers_and_tcp() {
    for (body, expected) in [
        (
            "    kind: worker\n    image: x\n    routes: [{ host: a.example.com, access: { public: true } }]\n",
            "only HTTP components of kind api, application or isolate have public routes",
        ),
        (
            "    kind: api\n    image: x\n    port: 5432\n    protocol: tcp\n    routes: [{ host: a.example.com, access: { public: true } }]\n",
            "only HTTP components of kind api, application or isolate have public routes",
        ),
        (
            "    kind: worker\n    image: x\n    health: { path: /h }\n",
            "an HTTP readiness check needs an HTTP port",
        ),
        (
            "    kind: worker\n    image: x\n    port: 5432\n    protocol: tcp\n    health: { path: /h }\n",
            "an HTTP readiness check needs an HTTP port",
        ),
        (
            "    kind: worker\n    image: x\n    protocol: tcp\n",
            "a protocol needs a port",
        ),
        (
            "    kind: worker\n    preset: nextjs\n",
            "preset nextjs builds a application, not a worker",
        ),
        (
            "    kind: workflow\n    preset: python\n    release: { command: migrate }\n    workflow: { entry: main.py, api: true }\n",
            "workflows have no release step",
        ),
        (
            "    kind: api\n    image: x\n    port: 1\n    release: { command: migrate, timeout: 2h }\n",
            "components.web.release.timeout",
        ),
    ] {
        let found = problems(&component(body));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{body}: {found:?}"
        );
    }
    assert!(
        parse(&component(
            "    kind: worker\n    preset: go\n    build: { context: . }\n"
        ))
        .is_ok()
    );
}

const INPUTS: &str = r#"
version: 1
name: suite
secrets:
  db-password: { generate: password, description: Database password }
  session-key: { generate: hex, length: 64 }
  database-url:
    value: "postgres://suite:${db-password}@db:5432/suite?sslmode=disable"
  smtp-password: { description: Password of the SMTP account }
variables:
  PUBLIC_URL: { description: Public address, default: "https://suite.example.com" }
  SMTP_HOST: { description: SMTP server }
components:
  api:
    kind: api
    image: ghcr.io/acme/api:1
    port: 8080
    env:
      BASE_URL: "${PUBLIC_URL}/api"
      LITERAL: "$${NOT_A_PLACEHOLDER}"
    secrets:
      DATABASE_URL: database-url
"#;

#[test]
fn declares_generated_computed_and_asked_inputs() {
    let manifest = parse(INPUTS).unwrap();
    assert_eq!(
        manifest.secrets["db-password"].source,
        SecretSource::Generate {
            kind: Generate::Password,
            length: 32
        }
    );
    assert_eq!(
        manifest.secrets["session-key"].source,
        SecretSource::Generate {
            kind: Generate::Hex,
            length: 64
        }
    );
    assert!(matches!(
        &manifest.secrets["database-url"].source,
        SecretSource::Template(t) if t.contains("${db-password}")
    ));
    assert_eq!(
        manifest.secrets["smtp-password"].source,
        SecretSource::Input
    );
    assert_eq!(
        manifest.variables["PUBLIC_URL"].default.as_deref(),
        Some("https://suite.example.com")
    );
    assert_eq!(manifest.variables["SMTP_HOST"].default, None);
    let lookup = |name: &str| (name == "PUBLIC_URL").then(|| "https://x.test".to_owned());
    assert_eq!(
        expand("${PUBLIC_URL}/api", &lookup).unwrap(),
        "https://x.test/api"
    );
    assert_eq!(expand("$${PUBLIC_URL}", &lookup).unwrap(), "${PUBLIC_URL}");
    assert_eq!(expand("price: $5", &lookup).unwrap(), "price: $5");
    assert!(expand("${OTHER}", &lookup).is_err());
}

#[test]
fn checks_inputs() {
    let broken = INPUTS
        .replace("length: 64", "length: 8")
        .replace("${db-password}@", "${db-pass}@")
        .replace("${PUBLIC_URL}/api", "${PUBLIK_URL}/api")
        .replace(
            "smtp-password: { description: Password of the SMTP account }",
            "smtp-password: { value: \"${loop}\" }\n  loop: { value: \"${smtp-password}\" }",
        );
    let found = problems(&broken);
    for expected in [
        "secrets.session-key.length: 16–128",
        "secrets.database-url.value: ${db-pass} is neither a declared secret nor a variable",
        "components.api.env.BASE_URL: ${PUBLIK_URL} is not declared under variables or resources",
        "secrets.smtp-password.value: refers to itself through other secrets",
    ] {
        assert!(
            found.iter().any(|p| p.ends_with(expected)),
            "missing {expected:?} in {found:#?}"
        );
    }
    assert!(
        problems(&INPUTS.replace("length: 64", "length: 64, value: x"))
            .iter()
            .any(|p| p.contains("either generate or value"))
    );
}

#[test]
fn routes_may_use_one_wildcard_level() {
    let yaml = component(
        "    kind: application\n    image: nginx\n    port: 80\n    routes:\n      - { host: '*.example.com', access: { public: true } }\n      - { host: example.com, access: { public: true } }\n",
    );
    let manifest = parse(&yaml).unwrap();
    assert_eq!(manifest.components[0].routes[0].host, "*.example.com");
    for bad in ["'*.*.example.com'", "'a.*.example.com'", "'*.com'"] {
        let yaml = component(&format!(
            "    kind: application\n    image: nginx\n    port: 80\n    routes: [{{ host: {bad}, access: {{ public: true }} }}]\n"
        ));
        assert!(parse(&yaml).is_err(), "{bad}");
    }
}

const BUCKETS: &str = r#"
version: 1
name: shop
resources:
  files: { kind: bucket }
secrets:
  files-url: { value: "s3://${files-access-key-id}:${files-secret-access-key}@${files-bucket}" }
components:
  api:
    kind: worker
    image: ghcr.io/acme/api:1
    env:
      S3_BUCKET: "${files-bucket}"
      S3_ENDPOINT: "${files-endpoint}"
      AWS_REGION: "${files-region}"
      AWS_ACCESS_KEY_ID: "${files-access-key-id}"
    secrets:
      AWS_SECRET_ACCESS_KEY: files-secret-access-key
"#;

#[test]
fn buckets_provide_variables_and_a_secret() {
    let manifest = parse(BUCKETS).unwrap();
    assert_eq!(manifest.resources["files"].kind, ResourceKind::Bucket);
    assert_eq!(
        manifest
            .resource_variables()
            .into_iter()
            .collect::<Vec<_>>(),
        [
            "files-access-key-id",
            "files-bucket",
            "files-endpoint",
            "files-region"
        ]
    );
    assert_eq!(
        manifest.resource_secrets().into_iter().collect::<Vec<_>>(),
        ["files-secret-access-key"]
    );
    let sqlite = parse(
        &BUCKETS
            .replace(
                "files: { kind: bucket }",
                "files: { kind: bucket }\n  db: { kind: sqlite }",
            )
            .replace(
                "AWS_REGION: \"${files-region}\"",
                "DB_URL: \"${db-url}\"\n      DB_ID: \"${db-database-id}\"",
            ),
    )
    .unwrap();
    assert_eq!(sqlite.resources["db"].kind, ResourceKind::Sqlite);
    assert!(sqlite.resource_secrets().contains("db-token"));
    assert!(!sqlite.resource_variables().contains("db-bucket"));
    assert!(
        problems(&BUCKETS.replace("kind: bucket", "kind: mysql"))[0]
            .contains("opngw runs no MySQL; use provider: external")
    );
    let broken = BUCKETS
        .replace(
            "files: { kind: bucket }",
            "files: { kind: bucket }\n  Files: { kind: bucket }",
        )
        .replace("${files-region}", "${files-zone}");
    let found = problems(&broken);
    for expected in [
        "resources.Files: use lower-case letters",
        "${files-zone} is not declared under variables or resources",
    ] {
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "missing {expected:?} in {found:#?}"
        );
    }
    let clash = BUCKETS.replace(
        "  files-url:",
        "  files-bucket: { generate: hex }\n  files-url:",
    );
    assert!(
        problems(&clash)
            .iter()
            .any(|p| p.contains("a resource provides a value of this name"))
    );
}

#[test]
fn postgres_resources_run_as_workers_with_two_roles() {
    let manifest = parse(
        "version: 1\nname: shop-app\nresources:\n  db: { kind: postgres, version: \"17\" }\ncomponents:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api:1\n    env:\n      DB_HOST: \"${db-host}\"\n    secrets:\n      DATABASE_URL: db-url\n      MIGRATIONS_URL: db-owner-url\n",
    )
    .unwrap();
    let db = manifest.components.iter().find(|c| c.name == "db").unwrap();
    assert_eq!(db.kind, ComponentKind::Worker);
    assert_eq!(db.protocol, Protocol::Tcp);
    assert_eq!(
        db.source,
        Source::Image("docker.io/library/postgres:17-alpine".into())
    );
    let script = &db.command[2];
    assert!(script.contains("CREATE ROLE shop_app_owner LOGIN"));
    assert!(script.contains("CREATE ROLE shop_app_app LOGIN NOBYPASSRLS"));
    assert!(script.contains("exec docker-entrypoint.sh postgres -c wal_level=logical"));
    assert!(script.contains("-c max_slot_wal_keep_size=1GB"));
    // Statement statistics for the query logs and advisors (ADR-0125 addendum).
    assert!(script.contains("-c shared_preload_libraries=pg_stat_statements"));
    assert!(script.contains("CREATE EXTENSION IF NOT EXISTS pg_stat_statements;"));
    assert!(script.contains("GRANT pg_read_all_stats TO shop_app_owner;"));
    // The change stream's role (ADR-0128 §4), created by the superuser at every start.
    assert!(script.contains("CREATE ROLE shop_app_changes LOGIN REPLICATION;"));
    assert!(script.contains("GRANT CONNECT ON DATABASE shop_app TO shop_app_changes;"));
    assert!(script.contains("-f /tmp/opngw-start.sql"));
    // The claims helpers (ADR-0129 §1), left alone where another role owns them.
    assert!(script.contains("GRANT USAGE ON SCHEMA auth TO shop_app_owner, shop_app_app;"));
    for (name, _) in POSTGRES_AUTH_FUNCTIONS {
        assert!(script.contains(&format!(
            "('{name}', $s$CREATE OR REPLACE FUNCTION auth.{name}("
        )));
    }
    assert!(script.contains("belongs to another role; left alone"));
    assert!(db.postgres);
    assert_eq!(db.secrets["POSTGRES_PASSWORD"], "db-superuser-password");
    assert!(manifest.resource_secrets().contains("db-owner-url"));
    if let Ok(path) = std::env::var("OPNGW_DUMP_POSTGRES_INIT") {
        std::fs::write(path, script).unwrap();
    }
    for (broken, expected) in [
        ("version: \"17\"", "version: \"9\""),
        (
            "kind: postgres, version: \"17\"",
            "kind: bucket, version: \"17\"",
        ),
    ]
    .map(|(from, to)| (manifest_text().replace(from, to), to))
    {
        assert!(!problems(&broken).is_empty(), "{expected}");
    }
    assert!(
        problems(&manifest_text().replace("  api:", "  db:"))
            .iter()
            .any(|p| p.contains("a component has the same name"))
    );
}

#[test]
fn only_opngw_generates_postgres_components() {
    // A component of the file cannot claim the PostgreSQL privileges (WAL shipping, restores) or
    // set an exact command.
    for field in ["    postgres: true\n", "    command: [sh, -c, id]\n"] {
        let text = manifest_text().replace(
            "    image: ghcr.io/acme/api:1\n",
            &format!("    image: ghcr.io/acme/api:1\n{field}"),
        );
        assert!(!problems(&text).is_empty(), "{field}");
    }
}

fn manifest_text() -> String {
    "version: 1\nname: shop-app\nresources:\n  db: { kind: postgres, version: \"17\" }\ncomponents:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api:1\n".to_owned()
}

#[test]
fn external_resources_ask_for_their_connection_details() {
    let manifest = parse(&BUCKETS.replace(
        "files: { kind: bucket }",
        "files: { kind: bucket, provider: external }\n  db: { kind: postgres, provider: external }\n  legacy: { kind: mysql, provider: external }",
    ))
    .unwrap();
    assert_eq!(
        manifest.resources["db"].provider,
        ResourceProvider::External
    );
    // The same names as with opngw, so swapping the provider is one line.
    for name in [
        "files-bucket",
        "files-endpoint",
        "files-region",
        "files-access-key-id",
    ] {
        assert!(manifest.variables[name].default.is_none(), "{name}");
    }
    for name in ["files-secret-access-key", "db-url", "legacy-url"] {
        assert_eq!(manifest.secrets[name].source, SecretSource::Input, "{name}");
    }
    assert_eq!(
        manifest.secrets["db-owner-url"].source,
        SecretSource::Template("${db-url}".into())
    );
    assert!(manifest.resource_variables().contains("db-host"));
    assert!(manifest.resource_secrets().contains("db-password"));
    assert!(
        !manifest
            .resource_secrets()
            .contains("db-superuser-password")
    );
    assert!(manifest.resource_secrets().contains("legacy-password"));
    // No instance runs for an external database.
    assert!(!manifest.components.iter().any(|c| c.name == "db"));
    for (resource, expected) in [
        (
            "files: { kind: sqlite, provider: external }",
            "SQLite databases are always opngw's",
        ),
        (
            "files: { kind: postgres, provider: external, version: \"17\" }",
            "an external database has the version it has",
        ),
        ("files: { kind: mysql }", "opngw runs no MySQL"),
    ] {
        let found = problems(&BUCKETS.replace("files: { kind: bucket }", resource));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "missing {expected:?} in {found:#?}"
        );
    }
}

#[test]
fn postgres_grants_can_be_left_to_the_migrations() {
    let text = |grants: &str| {
        format!(
            "version: 1\nname: shop\nresources:\n  db: {{ kind: postgres{grants} }}\ncomponents:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api:1\n    secrets:\n      DATABASE_URL: db-url\n"
        )
    };
    let script = |manifest: &Manifest| {
        manifest
            .components
            .iter()
            .find(|c| c.name == "db")
            .unwrap()
            .command[2]
            .clone()
    };
    let default = parse(&text("")).unwrap();
    assert_eq!(default.resources["db"].grants, Grants::Default);
    assert_eq!(
        script(&default).matches("ALTER DEFAULT PRIVILEGES").count(),
        3
    );
    let explicit = parse(&text(", grants: explicit")).unwrap();
    assert_eq!(explicit.resources["db"].grants, Grants::Explicit);
    let explicit = script(&explicit);
    assert!(!explicit.contains("ALTER DEFAULT PRIVILEGES"), "{explicit}");
    // Connecting and the schema stay; everything else is up to the migrations.
    assert!(explicit.contains("GRANT CONNECT ON DATABASE shop TO shop_app;"));
    assert!(explicit.contains("GRANT USAGE ON SCHEMA public TO shop_app;"));
    for (resource, expected) in [
        (
            "files: { kind: bucket, grants: explicit }",
            "only PostgreSQL resources that opngw runs",
        ),
        (
            "db: { kind: postgres, provider: external, grants: explicit }",
            "only PostgreSQL resources that opngw runs",
        ),
    ] {
        let found = problems(&text("").replace("db: { kind: postgres }", resource));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "missing {expected:?} in {found:#?}"
        );
    }
}

#[test]
fn previews_branch_own_databases_with_the_schema_by_default() {
    let text = |resources: &str| {
        format!(
            "version: 1\nname: shop\nresources:\n{resources}components:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api:1\n"
        )
    };
    let manifest = parse(&text(
        "  cache: { kind: sqlite }\n  db: { kind: postgres, branch: copy }\n  blank: { kind: sqlite, branch: empty }\n  files: { kind: bucket }\n",
    ))
    .unwrap();
    assert_eq!(manifest.resources["cache"].branch, None);
    assert_eq!(
        manifest.resources["cache"].branch_mode(),
        Some(BranchMode::Schema)
    );
    assert_eq!(
        manifest.resources["db"].branch_mode(),
        Some(BranchMode::Copy)
    );
    assert_eq!(
        manifest.resources["blank"].branch_mode(),
        Some(BranchMode::Empty)
    );
    // Buckets start empty in a preview unless the manifest asks for a copy (ADR-0120 addendum).
    assert_eq!(
        manifest.resources["files"].branch_mode(),
        Some(BranchMode::Empty)
    );
    // The setting survives the stored form.
    let stored: Manifest =
        serde_json::from_str(&serde_json::to_string(&manifest).unwrap()).unwrap();
    assert_eq!(stored.resources["db"].branch, Some(BranchMode::Copy));
    let copied = parse(&text("  files: { kind: bucket, branch: copy }\n")).unwrap();
    assert_eq!(
        copied.resources["files"].branch_mode(),
        Some(BranchMode::Copy)
    );
    let kv = parse(&text("  config: { kind: kv }\n")).unwrap();
    assert_eq!(kv.resources["config"].branch_mode(), None);
    for resource in [
        "  db: { kind: postgres, provider: external, branch: copy }\n",
        "  db: { kind: postgres, database: shared, branch: schema }\n",
        "  files: { kind: bucket, provider: external, branch: copy }\n",
        "  config: { kind: kv, branch: empty }\n",
    ] {
        let found = problems(&text(resource));
        assert!(
            found.iter().any(|p| p.contains("branch")
                && p.contains("only SQLite databases, PostgreSQL instances")),
            "{resource}: {found:#?}"
        );
    }
    for (resource, expected) in [
        (
            "  files: { kind: bucket, branch: schema }\n",
            "a bucket resource branches as empty or copy",
        ),
        (
            "  cache: { kind: sqlite, branch: shared }\n",
            "a sqlite resource branches as schema or copy or empty",
        ),
    ] {
        let found = problems(&text(resource));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{resource}: {found:#?}"
        );
    }
    let found = problems(&text("  cache: { kind: sqlite, branch: all }\n"));
    assert!(
        found
            .iter()
            .any(|p| p.contains("expected one of schema, copy, empty, shared")),
        "{found:#?}"
    );
}

#[test]
fn the_owner_role_may_bypass_row_level_security() {
    let text = |owner: &str| {
        format!(
            "version: 1\nname: shop\nresources:\n  db: {{ kind: postgres{owner} }}\ncomponents:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api:1\n    secrets:\n      DATABASE_URL: db-url\n"
        )
    };
    let script = |manifest: &Manifest| {
        manifest
            .components
            .iter()
            .find(|c| c.name == "db")
            .unwrap()
            .command[2]
            .clone()
    };
    let default = parse(&text("")).unwrap();
    assert_eq!(default.resources["db"].owner, Owner::Default);
    assert!(!script(&default).contains("BYPASSRLS'"));
    let bypass = parse(&text(", owner: bypass-rls")).unwrap();
    assert_eq!(bypass.resources["db"].owner, Owner::BypassRls);
    let bypass = script(&bypass);
    // Applied on every start (also to a database created before), never to the application role.
    assert!(
        bypass.contains("psql -q -U postgres -d shop -c 'ALTER ROLE shop_owner BYPASSRLS'"),
        "{bypass}"
    );
    assert!(bypass.contains("CREATE ROLE shop_app LOGIN NOBYPASSRLS"));
    let found = problems(&text("").replace(
        "db: { kind: postgres }",
        "db: { kind: postgres, provider: external, owner: bypass-rls }",
    ));
    assert!(
        found
            .iter()
            .any(|p| p.contains("only PostgreSQL resources that opngw runs")),
        "{found:#?}"
    );
}

#[test]
fn sign_in_resources_name_a_directory_and_a_component() {
    let text = |auth: &str| {
        format!(
            "version: 1\nname: shop\nresources:\n  auth: {{ kind: oidc{auth} }}\ncomponents:\n  web:\n    kind: application\n    image: ghcr.io/acme/web:1\n    port: 3000\n    env:\n      OIDC_ISSUER: \"${{auth-issuer}}\"\n      OIDC_CLIENT_ID: \"${{auth-client-id}}\"\n    secrets:\n      OIDC_CLIENT_SECRET: auth-client-secret\n    routes:\n      - {{ host: shop.example.com, access: {{ public: true }} }}\n      - {{ host: \"*.shop.example.com\", access: {{ public: true }} }}\n"
        )
    };
    // Defaults: the application's name, the only component with routes, /auth/callback.
    let plain = parse(&text("")).unwrap();
    let sign_in = plain.resources["auth"].sign_in.clone().unwrap();
    assert_eq!(
        sign_in,
        SignIn {
            directory: "shop".into(),
            domain: None,
            component: "web".into(),
            redirect: "/auth/callback".into(),
            scopes: Vec::new(),
            organizations: None,
            roles: Vec::new(),
            groups: Vec::new(),
            attributes: Vec::new(),
        }
    );
    assert!(plain.resource_secrets().contains("auth-client-secret"));
    let full = parse(&text(
        ", directory: Shop, domain: ID.Example.com, component: web, redirect: /login/done, scopes: [\"shop:api\"]",
    ))
    .unwrap();
    let sign_in = full.resources["auth"].sign_in.clone().unwrap();
    assert_eq!(
        (
            sign_in.directory.as_str(),
            sign_in.domain.as_deref(),
            sign_in.redirect.as_str()
        ),
        ("Shop", Some("id.example.com"), "/login/done")
    );
    assert_eq!(sign_in.scopes, ["shop:api"]);
    assert_eq!(sign_in.organizations, None);
    for (auth, mode) in [
        ("none", SignInOrganizations::None),
        ("optional", SignInOrganizations::Optional),
        ("required", SignInOrganizations::Required),
    ] {
        let manifest = parse(&text(&format!(", organizations: {auth}"))).unwrap();
        let sign_in = manifest.resources["auth"].sign_in.clone().unwrap();
        assert_eq!(sign_in.organizations, Some(mode), "{auth}");
    }
    let unknown = problems(&text(", organizations: sometimes"));
    assert!(
        unknown
            .iter()
            .any(|p| p.contains("expected one of none, optional, required")),
        "{unknown:#?}"
    );
    for (auth, expected) in [
        (", component: api", "must be a component with a route"),
        (", redirect: done", "a path starting with '/'"),
        (
            ", domain: \"*.example.com\"",
            "a host name like id.example.com",
        ),
        (", scopes: [\"a b\"]", "at most 20 scopes"),
        (
            ", provider: external",
            "sign-in uses a user directory of this tenant",
        ),
        (
            ", version: \"18\"",
            "only PostgreSQL resources have a version",
        ),
    ] {
        let found = problems(&text(auth));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{auth}: missing {expected:?} in {found:#?}"
        );
    }
    for field in [
        "directory: x",
        "organizations: optional",
        "roles: [{ name: owner }]",
        "groups: [staff]",
        "attributes: [{ key: phone, label: Phone }]",
    ] {
        let bucket = problems(&text("").replace(
            "auth: { kind: oidc }",
            &format!("auth: {{ kind: oidc }}\n  files: {{ kind: bucket, {field} }}"),
        ));
        assert!(
            bucket
                .iter()
                .any(|p| p.contains("only sign-in resources (kind: oidc) have it")),
            "{field}: {bucket:#?}"
        );
    }
}

#[test]
fn standalone_databases_are_bound_by_name() {
    let text = |resource: &str| {
        format!(
            "version: 1\nname: shop\nresources:\n  {resource}\ncomponents:\n  api:\n    kind: worker\n    image: ghcr.io/acme/api:1\n    secrets:\n      DATABASE_URL: db-url\n      OWNER_URL: db-owner-url\n"
        )
    };
    let manifest = parse(&text("db: { kind: postgres, database: orders }")).unwrap();
    let db = &manifest.resources["db"];
    assert_eq!(db.database.as_deref(), Some("orders"));
    assert_eq!(db.version, None);
    assert!(db.is_binding() && !db.runs_postgres());
    // No instance of the environment, and no superuser password.
    assert!(!manifest.components.iter().any(|c| c.name == "db"));
    assert!(
        !manifest
            .resource_secrets()
            .contains("db-superuser-password")
    );
    assert!(manifest.resource_secrets().contains("db-owner-url"));
    for (resource, expected) in [
        (
            "db: { kind: postgres, database: orders, version: \"17\" }",
            "a standalone database has its own",
        ),
        (
            "db: { kind: postgres, database: orders, grants: explicit }",
            "a standalone database has its own",
        ),
        (
            "db: { kind: postgres, database: Orders }",
            "the name of a standalone database",
        ),
        (
            "db: { kind: sqlite, database: orders }",
            "only PostgreSQL resources of opngw",
        ),
        (
            "db: { kind: postgres, provider: external, database: orders }",
            "only PostgreSQL resources of opngw",
        ),
        ("opngw-db: { kind: sqlite }", "reserved"),
    ] {
        let found = problems(&text(resource));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "missing {expected:?} in {found:#?}"
        );
    }
}

#[test]
fn bindings_share_the_component_names() {
    let found = problems(
        "version: 1\nname: shop\nresources:\n  files: { kind: bucket }\ncomponents:\n  files:\n    kind: worker\n    image: ghcr.io/acme/api:1\n",
    );
    assert!(
        found
            .iter()
            .any(|p| p.contains("the binding is reachable under it")),
        "{found:#?}"
    );
    let found = problems(&component(
        "    kind: worker\n    image: ghcr.io/acme/api:1\n  opngw-bindings:\n    kind: worker\n    image: ghcr.io/acme/api:1\n",
    ));
    assert!(found.iter().any(|p| p.contains("reserved")), "{found:#?}");
}

#[test]
fn scale_to_zero_is_per_environment_and_picks_the_sleeping_components() {
    let manifest = parse(
        "
version: 1
name: shop
components:
  web:
    kind: application
    image: web
    port: 3000
    routes:
      - { host: shop.example.com, access: { public: true } }
  api:
    kind: api
    image: api
    port: 8080
    routes:
      - { host: shop.example.com, prefix: /api, access: { public: true } }
    volumes:
      - { name: uploads, path: /data }
  files:
    kind: api
    image: files
    port: 8080
    scale_to_zero: true
    volumes:
      - { name: data, path: /data }
  admin:
    kind: application
    image: admin
    port: 3000
    scale_to_zero: false
    routes:
      - { host: admin.example.com, access: { public: true } }
  queue:
    kind: worker
    image: queue
environments:
  production: {}
  preview:
    pull_requests: true
    scale_to_zero: { idle: 10m }
  staging:
    branch: develop
    scale_to_zero: {}
",
    )
    .expect("valid");
    let env = |name: &str| {
        manifest
            .environments
            .iter()
            .find(|e| e.name == name)
            .expect("environment")
    };
    assert_eq!(env("production").scale_to_zero, None);
    assert_eq!(
        env("preview").scale_to_zero,
        Some(ScaleToZero { idle_seconds: 600 })
    );
    assert_eq!(
        env("staging").scale_to_zero,
        Some(ScaleToZero {
            idle_seconds: DEFAULT_IDLE_SECONDS
        })
    );
    let sleeping: Vec<&str> = manifest
        .components
        .iter()
        .filter(|c| c.sleeps())
        .map(|c| c.name.as_str())
        .collect();
    // web: routed and stateless; files: explicit; api has volumes, admin opted out, queue is a
    // worker without routes.
    assert_eq!(sleeping, ["files", "web"]);
}

#[test]
fn checks_scale_to_zero() {
    let routed = "version: 1\nname: shop\ncomponents:\n  web:\n    kind: api\n    image: x\n    port: 1\n    routes:\n      - { host: a.example.com, access: { public: true } }\n";
    for (yaml, expected) in [
        (
            format!("{routed}environments:\n  a:\n    scale_to_zero: {{ idle: 30s }}\n"),
            "environments.a.scale_to_zero.idle: duration",
        ),
        (
            format!("{routed}environments:\n  a:\n    scale_to_zero: {{ idle: 2d }}\n"),
            "environments.a.scale_to_zero.idle: duration",
        ),
        (
            format!("{routed}environments:\n  a:\n    scale_to_zero: {{ after: 5m }}\n"),
            "unknown field",
        ),
        (
            format!(
                "{}environments:\n  a:\n    scale_to_zero: {{}}\n",
                routed.replace("    port: 1\n", "    port: 1\n    scale_to_zero: false\n")
            ),
            "nothing could wake this environment",
        ),
        (
            "version: 1\nname: shop\ncomponents:\n  w:\n    kind: worker\n    image: x\nenvironments:\n  a:\n    scale_to_zero: {}\n".to_owned(),
            "nothing could wake this environment",
        ),
        (
            "version: 1\nname: shop\ncomponents:\n  n:\n    kind: workflow\n    preset: python\n    scale_to_zero: true\n    workflow: { entry: n.py, api: true }\n".to_owned(),
            "components.n.scale_to_zero: workflows run per invocation",
        ),
    ] {
        let found = problems(&yaml);
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{yaml}: {found:?}"
        );
    }
}

/// An isolate component (ADR-0086).
const EDGE: &str = r"
version: 1
name: edge
components:
  edge:
    kind: isolate
    build: { context: ., dockerfile: Dockerfile }
    isolate:
      main: ./dist/index.mjs
      compatibility_date: 2026-11-01
      compatibility_flags: [nodejs_compat]
    resources: { memory: 64Mi }
    env: { GREETING: hello }
    routes:
      - host: edge.example.com
        access: { public: true }
environments:
  production: {}
";

#[test]
fn isolates_take_their_settings_and_serve_routes() {
    let manifest = parse(EDGE).unwrap_or_else(|e| panic!("{e:?}"));
    let edge = &manifest.components[0];
    assert_eq!(edge.kind, ComponentKind::Isolate);
    assert_eq!(edge.port, None);
    assert_eq!(edge.replicas, 1);
    assert_eq!(edge.routes.len(), 1);
    assert!(edge.sleeps());
    let isolate = edge.isolate.as_ref().expect("isolate settings");
    assert_eq!(isolate.main, "dist/index.mjs");
    assert_eq!(isolate.compatibility_date, "2026-11-01");
    assert_eq!(isolate.compatibility_flags, ["nodejs_compat"]);
    // The default main module.
    let plain = EDGE.replace("      main: ./dist/index.mjs\n", "");
    let manifest = parse(&plain).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(
        manifest.components[0].isolate.as_ref().unwrap().main,
        ISOLATE_MAIN
    );
}

#[test]
fn isolates_reject_what_a_process_has() {
    let with = |extra: &str| {
        EDGE.replace(
            "    env: { GREETING: hello }\n",
            &format!("    env: {{ GREETING: hello }}\n{extra}"),
        )
    };
    for (extra, path) in [
        ("    port: 8080\n", "components.edge.port"),
        ("    start: node index.js\n", "components.edge.start"),
        (
            "    release: { command: migrate }\n",
            "components.edge.release",
        ),
        ("    health: { path: /healthz }\n", "components.edge.health"),
        (
            "    volumes: [{ name: data, path: /data }]\n",
            "components.edge.volumes",
        ),
        ("    replicas: 3\n", "components.edge.replicas"),
        ("    preset: hono\n", "components.edge.preset"),
        ("    protocol: grpc\n", "components.edge.protocol"),
    ] {
        let found = problems(&with(extra));
        assert!(found.iter().any(|p| p.contains(path)), "{extra}: {found:?}");
    }
    let found = problems(&EDGE.replace(
        "    resources: { memory: 64Mi }",
        "    resources: { memory: 1Gi }",
    ));
    assert!(
        found
            .iter()
            .any(|p| p.contains("components.edge.resources.memory")),
        "{found:?}"
    );
}

#[test]
fn isolate_settings_are_checked() {
    let without = EDGE
        .replace("    isolate:\n      main: ./dist/index.mjs\n      compatibility_date: 2026-11-01\n      compatibility_flags: [nodejs_compat]\n", "");
    assert!(
        problems(&without)
            .iter()
            .any(|p| p.contains("isolate settings")),
        "{:?}",
        problems(&without)
    );
    for (from, to, path) in [
        (
            "./dist/index.mjs",
            "../index.js",
            "components.edge.isolate.main",
        ),
        (
            "./dist/index.mjs",
            "index.ts",
            "components.edge.isolate.main",
        ),
        (
            "2026-11-01",
            "2026-02-30",
            "components.edge.isolate.compatibility_date",
        ),
        (
            "2026-11-01",
            "2099-01-01",
            "components.edge.isolate.compatibility_date",
        ),
        (
            "2026-11-01",
            "2020-01-01",
            "components.edge.isolate.compatibility_date",
        ),
        (
            "[nodejs_compat]",
            "[Nodejs-Compat]",
            "components.edge.isolate.compatibility_flags",
        ),
        (
            "[nodejs_compat]",
            "[nodejs_compat, nodejs_compat]",
            "components.edge.isolate.compatibility_flags",
        ),
    ] {
        let found = problems(&EDGE.replace(from, to));
        assert!(found.iter().any(|p| p.contains(path)), "{to}: {found:?}");
    }
    // Isolate settings belong to isolates only.
    let api = SHOP.replace(
        "    port: 8080\n    protocol: grpc\n",
        "    port: 8080\n    protocol: grpc\n    isolate: { compatibility_date: 2026-11-01 }\n",
    );
    assert!(
        problems(&api)
            .iter()
            .any(|p| p.contains("components.api.isolate")),
        "{:?}",
        problems(&api)
    );
}

#[test]
fn compatibility_dates_are_calendar_days_up_to_today() {
    assert!(compatibility_date("2024-02-29"));
    assert!(!compatibility_date("2023-02-29"));
    assert!(!compatibility_date("2026-13-01"));
    assert!(!compatibility_date("2026-1-01"));
    assert!(!compatibility_date("2021-11-02"));
    assert!(compatibility_date("2021-11-03"));
    assert_eq!(civil_date(0), "1970-01-01");
    assert_eq!(civil_date(20_788), "2026-12-01");
}

#[test]
fn routes_take_options_and_apis_an_openapi_document() {
    let yaml = SHOP
        .replace(
            "        rate_limits:\n          - { key: ip, requests: 100, window_seconds: 60 }\n",
            "        rate_limits:\n          - { key: ip, requests: 100, window_seconds: 60 }\n        timeout: 45s\n        retries: 2\n        max_body: 20Mi\n        websocket: true\n        cors: { origins: [\"https://shop.example.com\"], credentials: true }\n",
        )
        .replace(
            "    port: 8080\n    protocol: grpc\n",
            "    port: 8080\n    protocol: grpc\n    openapi: ./openapi.yaml\n",
        );
    let manifest = parse(&yaml).unwrap();
    let api = manifest
        .components
        .iter()
        .find(|c| c.name == "api")
        .unwrap();
    let route = &api.routes[0];
    assert_eq!(route.timeout_seconds, Some(45));
    assert_eq!(route.retries, Some(2));
    assert_eq!(route.max_body_bytes, Some(20 << 20));
    assert!(route.websocket);
    assert!(route.cors.as_ref().unwrap().credentials);
    let openapi = api.openapi.as_ref().unwrap();
    assert_eq!(openapi.path, "openapi.yaml");
    assert_eq!(openapi.validation, WafMode::Block);
    // Without options a route keeps the gateway's defaults.
    let web = manifest
        .components
        .iter()
        .find(|c| c.name == "web")
        .unwrap();
    assert_eq!(web.routes[0].timeout_seconds, None);
    assert!(!web.routes[0].websocket);

    let monitored = SHOP.replace(
        "    port: 8080\n    protocol: grpc\n",
        "    port: 8080\n    protocol: grpc\n    openapi: { path: spec/api.json, validation: monitor }\n",
    );
    let manifest = parse(&monitored).unwrap();
    let api = manifest
        .components
        .iter()
        .find(|c| c.name == "api")
        .unwrap();
    assert_eq!(api.openapi.as_ref().unwrap().validation, WafMode::Monitor);

    for (from, to, path) in [
        (
            "        access: { api_key: {} }\n",
            "        access: { api_key: {} }\n        timeout: 10m\n",
            "routes[0].timeout",
        ),
        (
            "        access: { api_key: {} }\n",
            "        access: { api_key: {} }\n        retries: 9\n",
            "routes[0].retries",
        ),
        (
            "        access: { api_key: {} }\n",
            "        access: { api_key: {} }\n        max_body: 5Gi\n",
            "routes[0].max_body",
        ),
        (
            "        access: { api_key: {} }\n",
            "        access: { api_key: {} }\n        cors: { origins: [\"*\"], credentials: true }\n",
            "routes[0].cors",
        ),
        (
            "    port: 8080\n    protocol: grpc\n",
            "    port: 8080\n    protocol: grpc\n    openapi: ../outside.yaml\n",
            "components.api.openapi",
        ),
        (
            "    port: 8080\n    protocol: grpc\n",
            "    port: 8080\n    protocol: grpc\n    openapi: api.txt\n",
            "components.api.openapi",
        ),
        (
            "    preset: nextjs\n",
            "    preset: nextjs\n    openapi: openapi.yaml\n",
            "components.web.openapi",
        ),
    ] {
        let found = problems(&SHOP.replace(from, to));
        assert!(found.iter().any(|p| p.contains(path)), "{to}: {found:?}");
    }
}

#[test]
fn openapi_documents_read_as_json() {
    let json =
        document_json("openapi: 3.0.3\ninfo: { title: x, version: '1' }\npaths: {}\n").unwrap();
    assert_eq!(json["openapi"], "3.0.3");
    assert_eq!(document_json("{\"a\": 1}").unwrap()["a"], 1);
    assert!(document_json(&"x".repeat(MAX_OPENAPI_BYTES + 1)).is_err());
}

#[test]
fn previews_take_the_settings_of_the_pull_request_environment() {
    let manifest = parse(SHOP).unwrap();
    assert_eq!(preview_environment("preview", 12), "preview-pr-12");
    assert_eq!(preview_of("preview-pr-12"), Some(("preview", 12)));
    assert_eq!(preview_of("preview-pr-"), None);
    assert_eq!(preview_of("preview-pr-1x"), None);
    assert_eq!(preview_of("production"), None);
    let env = manifest.environment("preview-pr-12").unwrap();
    assert_eq!(env.name, "preview");
    assert!(env.overrides.contains_key("web"));
    // Only the environment with pull_requests takes previews.
    assert!(manifest.environment("staging-pr-3").is_none());
    assert_eq!(manifest.environment("staging").unwrap().name, "staging");
    assert_eq!(manifest.previews().unwrap().name, "preview");
    assert_eq!(
        preview_host("shop.example.com", 12).as_deref(),
        Some("pr-12-shop.example.com")
    );
    assert_eq!(preview_host("*.example.com", 12), None);
    assert_eq!(
        preview_host(&format!("{}.example.com", "a".repeat(60)), 12),
        None
    );
}

#[test]
fn environments_move_hosts_to_other_domains() {
    let yaml = r#"version: 1
name: shop
resources:
  auth: { kind: oidc, directory: Shop, domain: id.example.com, component: web }
components:
  web:
    kind: application
    image: shop:1
    port: 3000
    env:
      URL: https://example.com # stays: env values are overridden explicitly
    routes:
      - host: example.com
        access: { public: true }
      - { host: "*.example.com", access: { public: true } }
      - host: API.Example.COM
        prefix: /v1
        access: { public: true }
      - host: other.org
        access: { public: true }
environments:
  production: {}
  lab:
    branch: lab
    hosts:
      example.com: example.lab
      api.example.com: api.lab
"#;
    let manifest = parse(yaml).unwrap_or_else(|e| panic!("{e:?}"));
    let lab = manifest.environment("lab").unwrap();
    assert_eq!(lab.host("example.com").as_deref(), Some("example.lab"));
    assert_eq!(lab.host("*.example.com").as_deref(), Some("*.example.lab"));
    // The longest key wins.
    assert_eq!(
        lab.host("v2.api.example.com").as_deref(),
        Some("v2.api.lab")
    );
    assert_eq!(lab.host("notexample.com"), None);
    assert_eq!(
        manifest.environment_host("production", "example.com"),
        "example.com"
    );
    let rendered = render_environment(yaml, "lab").unwrap();
    assert!(rendered.contains("- host: example.lab\n"));
    assert!(rendered.contains(r#"{ host: "*.example.lab", access"#));
    assert!(rendered.contains("- host: api.lab\n"));
    assert!(rendered.contains("- host: other.org"));
    assert!(rendered.contains("domain: id.example.lab,"));
    assert!(rendered.contains("URL: https://example.com # stays"));
    // Rendering again and other environments change nothing.
    assert_eq!(render_environment(&rendered, "lab").unwrap(), rendered);
    assert_eq!(render_environment(yaml, "production").unwrap(), yaml);
    let deployed = parse(&rendered).unwrap();
    let hosts: Vec<&str> = deployed.components[0]
        .routes
        .iter()
        .map(|r| r.host.as_str())
        .collect();
    assert_eq!(
        hosts,
        ["example.lab", "*.example.lab", "api.lab", "other.org"]
    );
    // A domain under its own key stays put the second time.
    let staging = yaml.replace(
        "example.com: example.lab",
        "example.com: staging.example.com",
    );
    let once = render_environment(&staging, "lab").unwrap();
    assert!(once.contains("- host: staging.example.com\n"));
    assert_eq!(render_environment(&once, "lab").unwrap(), once);
    let bad = yaml.replace("example.com: example.lab", "\"*.example.com\": example.lab");
    assert!(
        problems(&bad)
            .iter()
            .any(|p| p.contains("environments.lab.hosts"))
    );
}

#[test]
fn environments_bind_a_dns_provider_and_zone() {
    let yaml = r"version: 1
name: shop
components:
  web:
    kind: application
    image: shop:1
    port: 3000
    routes:
      - host: shop.example.com
        access: { public: true }
environments:
  production:
    dns: { provider: cloudflare, zone: Example.COM. }
  preview:
    pull_requests: true
";
    let manifest = parse(yaml).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(
        manifest.environment("production").unwrap().dns,
        Some(EnvironmentDns {
            provider: "cloudflare".into(),
            zone: "example.com".into(),
        })
    );
    assert_eq!(manifest.environment("preview").unwrap().dns, None);
    let missing = yaml.replace(
        "{ provider: cloudflare, zone: Example.COM. }",
        "{ zone: example.com }",
    );
    assert!(
        problems(&missing)
            .iter()
            .any(|p| p.contains("environments.production.dns.provider"))
    );
    let wildcard = yaml.replace("zone: Example.COM.", "zone: \"*.example.com\"");
    assert!(
        problems(&wildcard)
            .iter()
            .any(|p| p.contains("environments.production.dns.zone"))
    );
    let previews = yaml.replace(
        "    pull_requests: true\n",
        "    pull_requests: true\n    dns: { provider: cloudflare, zone: example.com }\n",
    );
    assert!(
        problems(&previews)
            .iter()
            .any(|p| p.contains("environments.preview.dns"))
    );
    let unknown = yaml.replace("zone: Example.COM.", "zone: example.com, ttl: 60");
    assert!(parse(&unknown).is_err());
}

#[test]
fn presets_generate_their_dockerfile() {
    for preset in [
        Preset::Nextjs,
        Preset::Astro,
        Preset::Vinext,
        Preset::Angular,
        Preset::Static,
        Preset::Go,
        Preset::Fastapi,
        Preset::Hono,
        Preset::Express,
    ] {
        let text = preset.dockerfile(None, None).unwrap();
        assert!(text.starts_with("FROM "), "{preset:?}");
        let port = preset.port().unwrap();
        assert!(
            text.contains(&format!("EXPOSE {port}")),
            "{preset:?}: {text}"
        );
        assert!(text.contains("\nCMD ["), "{preset:?}");
    }
    assert!(Preset::Python.dockerfile(None, None).is_none());
    let custom = Preset::Nextjs
        .dockerfile(Some("pnpm turbo build"), Some("node server.js"))
        .unwrap();
    assert!(custom.contains("RUN pnpm turbo build\n"));
    assert!(custom.contains(r#"CMD ["sh", "-c", "node server.js"]"#));
}

#[test]
fn repositories_suggest_a_preset() {
    let files = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect::<BTreeMap<_, _>>()
    };
    let package = |deps: &str| format!("{{\"dependencies\": {{{deps}}}}}");
    for (deps, preset) in [
        ("\"next\": \"15\", \"react\": \"19\"", Preset::Nextjs),
        ("\"vinext\": \"1\", \"next\": \"15\"", Preset::Vinext),
        ("\"astro\": \"5\"", Preset::Astro),
        ("\"@angular/core\": \"20\"", Preset::Angular),
        ("\"hono\": \"4\"", Preset::Hono),
        ("\"express\": \"5\"", Preset::Express),
        ("\"vite\": \"7\"", Preset::Static),
    ] {
        assert_eq!(
            detect_preset(&files(&[("package.json", &package(deps))])),
            Some(preset),
            "{deps}"
        );
    }
    assert_eq!(
        detect_preset(&files(&[("go.mod", "module x")])),
        Some(Preset::Go)
    );
    assert_eq!(
        detect_preset(&files(&[("requirements.txt", "FastAPI==0.115\n")])),
        Some(Preset::Fastapi)
    );
    assert_eq!(
        detect_preset(&files(&[("index.html", "<html>")])),
        Some(Preset::Static)
    );
    assert_eq!(
        detect_preset(&files(&[("requirements.txt", "flask")])),
        None
    );
    assert_eq!(detect_preset(&BTreeMap::new()), None);
}

/// ADR-0087: cron triggers, workflows called by the engine, service bindings.
#[test]
fn triggers_workflows_and_service_bindings() {
    let yaml = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\n    callers: [billing]\n    triggers:\n      cron: ['*/15 * * * *', '0  3 * * *']\n  checkout:\n    kind: workflow\n    image: wf\n    port: 8080\n    workflow: { api: true, timeout: 10m }\n  edge:\n    kind: workflow\n    image: edge\n    isolate: { compatibility_date: 2026-11-01 }\n    workflow: { schedules: ['0 * * * *'] }\nresources:\n  payments:\n    kind: service\n    application: billing\n    component: api\n";
    let manifest = parse(yaml).unwrap_or_else(|e| panic!("{e:?}"));
    let api = &manifest.components[0];
    assert_eq!(api.cron, ["*/15 * * * *", "0 3 * * *"]);
    assert_eq!(api.callers.as_deref(), Some(&["billing".to_owned()][..]));
    let checkout = manifest
        .components
        .iter()
        .find(|c| c.name == "checkout")
        .unwrap();
    let settings = checkout.workflow.as_ref().unwrap();
    assert_eq!((settings.retries, settings.timeout_seconds), (3, 600));
    assert_eq!(checkout.port, Some(8080));
    let edge = manifest
        .components
        .iter()
        .find(|c| c.name == "edge")
        .unwrap();
    assert!(edge.isolate.is_some());
    assert_eq!(edge.cron, ["0 * * * *"]);
    let payments = &manifest.resources["payments"];
    assert!(payments.is_binding());
    assert_eq!(
        payments.service,
        Some(ServiceTarget {
            application: "billing".into(),
            component: "api".into(),
            environment: None,
            entrypoint: None,
        })
    );
    assert!(manifest.resource_variables().contains("payments-url"));

    for (body, expected) in [
        (
            "    kind: worker\n    image: w\n    triggers: { cron: ['* * * * *'] }\n",
            "it needs an HTTP port",
        ),
        (
            "    kind: api\n    image: a\n    port: 80\n    triggers: { cron: ['* * *'] }\n",
            "five fields",
        ),
        (
            "    kind: api\n    image: a\n    port: 80\n    triggers: { cron: ['* * * * *', '*  * * * *'] }\n",
            "listed twice",
        ),
        (
            "    kind: workflow\n    image: a\n    port: 80\n    triggers: { cron: ['* * * * *'] }\n    workflow: { schedules: ['* * * * *'] }\n",
            "old name of triggers.cron",
        ),
        (
            "    kind: worker\n    image: a\n    callers: [billing]\n",
            "called as a service",
        ),
        (
            "    kind: api\n    image: a\n    port: 80\n    callers: [Billing]\n",
            "lower-case",
        ),
    ] {
        let found = problems(&component(body));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{body}: {found:?}"
        );
    }
    for (resource, expected) in [
        (
            "{ kind: service, component: api }",
            "resources.pay.application: required",
        ),
        (
            "{ kind: service, application: billing }",
            "resources.pay.component: required",
        ),
        (
            "{ kind: service, application: billing, component: api, provider: external }",
            "leave provider out",
        ),
        (
            "{ kind: sqlite, application: billing }",
            "only service resources",
        ),
        (
            "{ kind: service, application: billing, component: api, version: '18' }",
            "version",
        ),
    ] {
        let yaml = format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: a\n    port: 80\nresources:\n  pay: {resource}\n"
        );
        let found: Vec<String> = parse(&yaml)
            .err()
            .unwrap_or_default()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{resource}: {found:?}"
        );
    }
}

/// ADR-0090: KV namespaces, queues and their consumers.
#[test]
#[allow(clippy::too_many_lines)] // one case per line of the table
fn kv_namespaces_queues_and_consumers() {
    let yaml = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\n  worker:\n    kind: worker\n    image: w\n    port: 8081\n    triggers:\n      queues:\n        - jobs\n        - { queue: mails, batch_size: 50, max_wait: 30s, retries: 5, retry_delay: 1m, dead_letter: dlq, concurrency: 4 }\n  edge:\n    kind: isolate\n    image: edge\n    isolate: { compatibility_date: 2026-11-01 }\n    triggers: { queues: [dlq] }\nresources:\n  config: { kind: kv }\n  jobs: { kind: queue }\n  mails: { kind: queue, delivery_delay: 10s, retention: 2d }\n  dlq: { kind: queue }\n";
    let manifest = parse(yaml).unwrap_or_else(|e| panic!("{e:?}"));
    let worker = manifest
        .components
        .iter()
        .find(|c| c.name == "worker")
        .unwrap();
    assert_eq!(worker.consumers[0], QueueConsumer::new("jobs"));
    assert_eq!(
        worker.consumers[1],
        QueueConsumer {
            queue: "mails".into(),
            batch_size: 50,
            max_wait_ms: 30_000,
            retries: 5,
            retry_delay_seconds: 60,
            dead_letter: Some("dlq".into()),
            concurrency: 4,
        }
    );
    assert_eq!(worker.cron, Vec::<String>::new());
    assert!(manifest.resources["config"].is_binding());
    assert!(manifest.resources["jobs"].is_binding());
    assert_eq!(manifest.resources["config"].queue, None);
    assert_eq!(
        manifest.resources["jobs"].queue,
        Some(QueueSettings::default())
    );
    assert_eq!(
        manifest.resources["mails"].queue,
        Some(QueueSettings {
            delivery_delay_seconds: 10,
            retention_seconds: 2 * 86_400,
        })
    );
    // Neither provides variables or secrets: only the bindings proxy uses their tokens.
    assert!(
        !manifest
            .resource_variables()
            .iter()
            .any(|v| v.starts_with("jobs"))
    );
    assert!(
        !manifest
            .resource_secrets()
            .iter()
            .any(|v| v.starts_with("config"))
    );

    let with = |components: &str, resources: &str| {
        format!("version: 1\nname: shop\ncomponents:\n{components}resources:\n{resources}")
    };
    let queue = "  jobs: { kind: queue }\n  dlq: { kind: queue }\n  config: { kind: kv }\n";
    for (components, resources, expected) in [
        (
            "  w:\n    kind: worker\n    image: w\n    triggers: { queues: [jobs] }\n",
            queue,
            "needs an HTTP port",
        ),
        (
            "  w:\n    kind: workflow\n    image: w\n    port: 80\n    workflow: { api: true }\n    triggers: { queues: [jobs] }\n",
            queue,
            "is not a workflow",
        ),
        (
            "  w:\n    kind: api\n    image: w\n    port: 80\n    triggers: { queues: [config] }\n",
            queue,
            "config is not a queue resource",
        ),
        (
            "  w:\n    kind: api\n    image: w\n    port: 80\n    triggers: { queues: [jobs] }\n  v:\n    kind: api\n    image: v\n    port: 80\n    triggers: { queues: [jobs] }\n",
            queue,
            "jobs already has a consumer",
        ),
        (
            "  w:\n    kind: api\n    image: w\n    port: 80\n    triggers: { queues: [jobs, jobs] }\n",
            queue,
            "listed twice",
        ),
        (
            "  w:\n    kind: api\n    image: w\n    port: 80\n    triggers: { queues: [{ queue: jobs, dead_letter: jobs }] }\n",
            queue,
            "another queue than the consumed one",
        ),
        (
            "  w:\n    kind: api\n    image: w\n    port: 80\n    triggers: { queues: [{ queue: jobs, dead_letter: nope }] }\n",
            queue,
            "nope is not a queue resource",
        ),
        (
            "  w:\n    kind: api\n    image: w\n    port: 80\n    triggers: { queues: [{ queue: jobs, batch_size: 101 }] }\n",
            queue,
            "batch_size: 1 to 100",
        ),
        (
            "  w:\n    kind: api\n    image: w\n    port: 80\n    triggers: { queues: [{ queue: jobs, max_wait: 2m }] }\n",
            queue,
            "max_wait",
        ),
        (
            "  w:\n    kind: api\n    image: w\n    port: 80\n",
            "  jobs: { kind: queue, retention: 30d }\n",
            "resources.jobs.retention",
        ),
        (
            "  w:\n    kind: api\n    image: w\n    port: 80\n",
            "  config: { kind: kv, retention: 1d }\n",
            "only queues (kind: queue) have it",
        ),
        (
            "  w:\n    kind: api\n    image: w\n    port: 80\n",
            "  config: { kind: kv, provider: external }\n",
            "always opngw's",
        ),
        (
            "  jobs:\n    kind: api\n    image: w\n    port: 80\n",
            "  jobs: { kind: queue }\n",
            "a component has the same name",
        ),
    ] {
        let found = problems(&with(components, resources));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{components}{resources}: {found:?}"
        );
    }
}

/// ADR-0091: workflow bindings name a workflow component of the manifest.
#[test]
fn workflow_bindings() {
    let yaml = "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\n  checkout:\n    kind: workflow\n    image: wf\n    port: 8080\nresources:\n  checkout-flow: { kind: workflow, workflow: checkout }\n";
    let manifest = parse(yaml).unwrap_or_else(|e| panic!("{e:?}"));
    let spec = &manifest.resources["checkout-flow"];
    assert_eq!(spec.kind, ResourceKind::Workflow);
    assert_eq!(spec.workflow.as_deref(), Some("checkout"));
    assert!(spec.is_binding());
    assert!(spec.variables().is_empty() && spec.secrets().is_empty());

    let with = |resources: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\n  checkout:\n    kind: workflow\n    image: wf\n    port: 8080\nresources:\n{resources}"
        )
    };
    for (resources, expected) in [
        (
            "  flow: { kind: workflow }\n",
            "required: the workflow component",
        ),
        (
            "  flow: { kind: workflow, workflow: api }\n",
            "api is not a workflow component",
        ),
        (
            "  flow: { kind: workflow, workflow: nope }\n",
            "nope is not a workflow component",
        ),
        (
            "  flow: { kind: workflow, workflow: Bad_Name }\n",
            "resources.flow.workflow",
        ),
        (
            "  flow: { kind: kv, workflow: checkout }\n",
            "only workflow bindings",
        ),
        (
            "  flow: { kind: workflow, workflow: checkout, provider: external }\n",
            "always opngw's",
        ),
        (
            "  checkout: { kind: workflow, workflow: checkout }\n",
            "a component has the same name",
        ),
    ] {
        let found = problems(&with(resources));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{resources}: {found:?}"
        );
    }
}

/// ADR-0091: Durable Object namespaces name a class an isolate component exports.
#[test]
fn durable_object_namespaces() {
    let base = "version: 1\nname: chat\ncomponents:\n  chat:\n    kind: isolate\n    image: chat\n    isolate: { compatibility_date: 2026-11-01 }\n  api:\n    kind: api\n    image: api\n    port: 8080\n  jobs:\n    kind: worker\n    image: jobs\nresources:\n";
    let manifest = parse(&format!(
        "{base}  rooms: {{ kind: durable_object, class_name: ChatRoom, component: chat }}\n  limits: {{ kind: durable_object, class_name: $Limiter_2, component: chat }}\n  counters: {{ kind: durable_object, class_name: Counter, component: api }}\n"
    ))
    .unwrap_or_else(|e| panic!("{e:?}"));
    let rooms = &manifest.resources["rooms"];
    assert_eq!(rooms.kind, ResourceKind::DurableObject);
    assert_eq!(
        rooms.durable_object,
        Some(DurableObjectClass {
            class_name: "ChatRoom".into(),
            component: "chat".into(),
            storage_class: None,
            application: None,
            storage_key: None,
        })
    );
    // A container component with an HTTP port hosts classes in its class host (ADR-0121).
    assert_eq!(
        manifest.object_runtime(rooms),
        Some(crate::manifest::ObjectRuntime::Isolate)
    );
    assert_eq!(
        manifest.object_runtime(&manifest.resources["counters"]),
        Some(crate::manifest::ObjectRuntime::Container)
    );
    assert_eq!(
        manifest.class_host_components(),
        std::collections::BTreeSet::from(["api"])
    );
    // Not a binding of the proxy: workerd holds the namespace.
    assert!(!rooms.is_binding());
    assert!(rooms.variables().is_empty() && rooms.secrets().is_empty());
    assert_eq!(
        serde_json::to_value(ResourceKind::DurableObject).unwrap(),
        "durable_object"
    );

    for (resources, expected) in [
        (
            "  rooms: { kind: durable_object, component: chat }\n",
            "required: the class",
        ),
        (
            "  rooms: { kind: durable_object, class_name: Room }\n",
            "required: the component that defines the class",
        ),
        (
            "  rooms: { kind: durable_object, class_name: 1Room, component: chat }\n",
            "a class name",
        ),
        (
            "  rooms: { kind: durable_object, class_name: Room, component: jobs }\n",
            "jobs is not a component of this manifest that can define Durable Object classes",
        ),
        (
            "  rooms: { kind: durable_object, class_name: Room, component: nope }\n",
            "nope is not a component of this manifest that can define",
        ),
        (
            "  rooms: { kind: durable_object, class_name: Room, component: chat }\n  again: { kind: durable_object, class_name: Room, component: chat }\n",
            "already is the namespace of chat.Room",
        ),
        (
            "  rooms: { kind: durable_object, class_name: Room, component: chat }\n  again: { kind: durable_object, class_name: Room, component: api }\n",
            "defines a class Room as well",
        ),
        (
            "  rooms: { kind: kv, class_name: Room }\n",
            "only Durable Object namespaces",
        ),
        (
            "  rooms: { kind: durable_object, class_name: Room, component: chat, provider: external }\n",
            "always opngw's",
        ),
    ] {
        let found = problems(&format!("{base}{resources}"));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{resources}: {found:?}"
        );
    }
}

#[test]
fn sign_in_resources_get_an_own_directory_in_previews_unless_shared() {
    let text = |branch: &str| {
        format!(
            "version: 1\nname: shop\nresources:\n  auth: {{ kind: oidc{branch} }}\ncomponents:\n  web:\n    kind: application\n    image: ghcr.io/acme/web:1\n    port: 3000\n    routes:\n      - {{ host: shop.example.com, access: {{ public: true }} }}\n"
        )
    };
    let plain = parse(&text("")).unwrap();
    assert_eq!(plain.resources["auth"].branch, None);
    assert_eq!(
        plain.resources["auth"].branch_mode(),
        Some(BranchMode::Empty)
    );
    let shared = parse(&text(", branch: shared")).unwrap();
    assert_eq!(
        shared.resources["auth"].branch_mode(),
        Some(BranchMode::Shared)
    );
    // Copying people would copy their credentials.
    let found = problems(&text(", branch: copy"));
    assert!(
        found
            .iter()
            .any(|p| p.contains("a oidc resource branches as empty or shared")),
        "{found:#?}"
    );
}

#[test]
fn binding_names_and_the_wrangler_preset() {
    let text = "version: 1\nname: edge\ncomponents:\n  worker:\n    kind: isolate\n    preset: wrangler\n    build: { context: . }\n    isolate: { compatibility_date: 2026-01-01 }\n    env: { OPNGW_JSON_VARS: LIMITS, LIMITS: '{}' }\nresources:\n  my-db: { kind: sqlite, binding: DB }\n  cache: { kind: kv, binding: CACHE }\n";
    let manifest = parse(text).unwrap();
    assert_eq!(manifest.resources["my-db"].binding.as_deref(), Some("DB"));
    assert_eq!(manifest.components[0].preset, Some(Preset::Wrangler));
    let dockerfile = Preset::Wrangler.dockerfile(None, None).unwrap();
    assert!(dockerfile.contains("ARG WRANGLER_CONFIG=\"\""));
    assert!(dockerfile.ends_with("COPY --from=build /out/opngw /opngw\n"));

    let bad = text
        .replace("binding: CACHE", "binding: DB")
        .replace("OPNGW_JSON_VARS", "OPNGW_OTHER");
    let problems: Vec<String> = parse(&bad)
        .unwrap_err()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(
        problems
            .iter()
            .any(|p| p.contains("binding name DB is taken")),
        "{problems:#?}"
    );
    assert!(
        problems
            .iter()
            .any(|p| p.contains("OPNGW_ prefix is reserved")),
        "{problems:#?}"
    );
    let bad = text.replace("binding: DB", "binding: 9db");
    assert!(parse(&bad).is_err());
    // Other components keep refusing the preset.
    let bad = text.replace("kind: isolate", "kind: api");
    assert!(parse(&bad).is_err());
}

/// ADR-0108 §8: email bindings, shaped like Cloudflare's `send_email`.
#[test]
fn email_bindings() {
    let with = |resources: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n{resources}"
        )
    };
    let manifest = parse(&with(
        "  mail: { kind: email }\n  alerts:\n    kind: email\n    allowed_sender_addresses: [Noreply@Example.com, shop.example]\n    destination_address: ops@example.com\n  team:\n    kind: email\n    allowed_destination_addresses: [a@example.com, b@example.com, a@example.com]\n",
    ))
    .unwrap_or_else(|e| panic!("{e:?}"));
    let mail = &manifest.resources["mail"];
    assert_eq!(mail.kind, ResourceKind::Email);
    assert!(mail.is_binding());
    assert!(mail.variables().is_empty() && mail.secrets().is_empty());
    let open = mail.email.clone().unwrap_or_default();
    assert!(open.sender_allowed("x@any.example") && open.destination_allowed("y@other.example"));

    let alerts = manifest.resources["alerts"].email.clone().unwrap();
    assert_eq!(
        alerts.allowed_sender_addresses,
        vec!["noreply@example.com", "shop.example"]
    );
    assert_eq!(
        alerts.destination_address.as_deref(),
        Some("ops@example.com")
    );
    assert!(alerts.sender_allowed("NOREPLY@example.com"));
    assert!(alerts.sender_allowed("any@shop.example"));
    assert!(!alerts.sender_allowed("sales@example.com"));
    assert!(alerts.destination_allowed("Ops@Example.com"));
    assert!(!alerts.destination_allowed("dev@example.com"));
    let team = manifest.resources["team"].email.clone().unwrap();
    assert_eq!(
        team.allowed_destination_addresses,
        vec!["a@example.com", "b@example.com"]
    );
    assert!(!team.destination_allowed("c@example.com"));

    for (resources, expected) in [
        (
            "  mail: { kind: email, destination_address: a@example.com, allowed_destination_addresses: [b@example.com] }\n",
            "not both",
        ),
        (
            "  mail: { kind: email, destination_address: not-an-address }\n",
            "resources.mail.destination_address",
        ),
        (
            "  mail: { kind: email, allowed_destination_addresses: [example.com] }\n",
            "is not an address",
        ),
        (
            "  mail: { kind: email, allowed_sender_addresses: [\"a b@example.com\"] }\n",
            "neither an address",
        ),
        (
            "  mail: { kind: email, allowed_sender_addresses: [] }\n",
            "list 1–100 entries",
        ),
        (
            "  mail: { kind: kv, allowed_sender_addresses: [a@example.com] }\n",
            "only email bindings",
        ),
        (
            "  mail: { kind: email, provider: external }\n",
            "always opngw's",
        ),
        (
            "  mail: { kind: email, branch: copy }\n",
            "resources.mail.branch",
        ),
    ] {
        let found = problems(&with(resources));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{resources}: {found:?}"
        );
    }
}

#[test]
fn dev_commands_and_local_steps() {
    let manifest = parse(
        "version: 1\nname: shop\ncomponents:\n  web:\n    kind: application\n    preset: nextjs\n    dev: { command: next dev, watch: false }\n  api:\n    kind: api\n    preset: go\n    dev: go run .\n  edge:\n    kind: isolate\n    image: edge\n    isolate: { compatibility_date: 2026-11-01 }\n",
    )
    .unwrap_or_else(|e| panic!("{e:?}"));
    let dev = |name: &str| {
        manifest
            .components
            .iter()
            .find(|c| c.name == name)
            .and_then(|c| c.dev.clone())
    };
    assert_eq!(
        dev("web"),
        Some(Dev {
            command: "next dev".into(),
            watch: false
        })
    );
    assert_eq!(
        dev("api").map(|d| (d.command, d.watch)),
        Some(("go run .".into(), true))
    );
    assert_eq!(dev("edge"), None);
    let problems = parse(
        "version: 1\nname: shop\ncomponents:\n  edge:\n    kind: isolate\n    image: edge\n    isolate: { compatibility_date: 2026-11-01 }\n    dev: { command: esbuild, watch: false }\n",
    )
    .unwrap_err();
    assert!(
        problems
            .iter()
            .any(|p| p.path == "components.edge.dev.watch"),
        "{problems:?}"
    );

    // The local steps are the Dockerfile's.
    let go = Preset::Go.local(None, None).unwrap();
    assert_eq!(
        go.build.as_deref(),
        Some(
            "mkdir -p \"$OPNGW_DEV_OUT\" && CGO_ENABLED=0 go build -trimpath -o \"$OPNGW_DEV_OUT\"/server ."
        )
    );
    assert!(
        Preset::Go
            .dockerfile(None, None)
            .unwrap()
            .contains(local::GO_BUILD)
    );
    let next = Preset::Nextjs
        .local(Some("pnpm turbo build"), None)
        .unwrap();
    assert_eq!(next.build.as_deref(), Some("pnpm turbo build"));
    assert_eq!(next.start.as_deref(), Some("npm start"));
    assert_eq!(next.installed, Some("node_modules"));
    let fastapi = Preset::Fastapi.local(None, None).unwrap();
    assert!(fastapi.start.unwrap().contains("--port \"$PORT\""));
    let site = Preset::Static.local(None, None).unwrap();
    assert!(site.start.is_none() && site.serve.contains(&"dist"));
    let worker = Preset::Wrangler.local(None, None).unwrap();
    assert!(worker.pack);
    assert!(
        Preset::Wrangler
            .dockerfile(None, None)
            .unwrap()
            .contains("wrangler\\s+deploy")
    );
    assert!(wrangler_pack().contains("OPNGW_PACK_OUT"));
    assert!(Preset::Python.local(None, None).is_none());
}

/// ADR-0122: a renamed class keeps its storage (`storage_class`), and a service binding names
/// an entrypoint class.
#[test]
fn renamed_classes_and_entrypoints() {
    let manifest = parse("version: 1\nname: chat\ncomponents:\n  chat:\n    kind: isolate\n    image: chat\n    isolate: { compatibility_date: 2026-11-01 }\nresources:\n  rooms: { kind: durable_object, class_name: Room, component: chat, storage_class: ChatRoom, binding: ROOMS }\n  admin: { kind: service, application: billing, component: api, entrypoint: AdminApi, binding: ADMIN }\n")
        .unwrap_or_else(|e| panic!("{e:?}"));
    let rooms = manifest.resources["rooms"].durable_object.as_ref().unwrap();
    assert_eq!(rooms.key_class(), "ChatRoom");
    let key = |class: &str| format!("app-production-{class}");
    let described = manifest
        .bindings_description(&BTreeMap::new(), Some(&key as &dyn Fn(&str) -> String))
        .unwrap();
    assert!(
        described.contains("\"unique_key\":\"app-production-ChatRoom\""),
        "{described}"
    );
    assert_eq!(
        manifest.resources["admin"]
            .service
            .as_ref()
            .unwrap()
            .entrypoint
            .as_deref(),
        Some("AdminApi")
    );
    for (resources, expected) in [
        (
            "  rooms: { kind: durable_object, class_name: Room, component: chat, storage_class: 1x }\n",
            "a class name",
        ),
        (
            "  q: { kind: queue, storage_class: Room }\n",
            "only Durable Object namespaces",
        ),
        (
            "  admin: { kind: service, application: billing, component: api, entrypoint: default }\n",
            "an entrypoint is",
        ),
        (
            "  q: { kind: queue, entrypoint: Admin }\n",
            "only service resources",
        ),
    ] {
        let found = problems(&format!(
            "version: 1\nname: chat\ncomponents:\n  chat:\n    kind: isolate\n    image: chat\n    isolate: {{ compatibility_date: 2026-11-01 }}\nresources:\n{resources}"
        ));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{resources}: {found:?}"
        );
    }
}

/// ADR-0126 §2: extensions of PostgreSQL resources opngw runs, from the allow-list, created by the
/// superuser at every start.
#[test]
fn change_streams() {
    let with = |resources: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n{resources}"
        )
    };
    let manifest = parse(&with(
        "  db:\n    kind: postgres\n    changes: { tables: [orders, billing.invoices], retention: 2h }\n  local:\n    kind: sqlite\n    changes: true\n  quiet:\n    kind: sqlite\n    changes: false\n",
    ))
    .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(
        manifest.resources["db"].changes,
        Some(ChangeStream {
            tables: vec!["public.orders".into(), "billing.invoices".into()],
            retention_seconds: 7200,
            webhooks: Vec::new(),
            realtime: None,
        })
    );
    assert_eq!(
        manifest.resources["local"].changes,
        Some(ChangeStream::default())
    );
    assert_eq!(manifest.resources["quiet"].changes, None);
    assert!(
        manifest.resources["db"]
            .changes
            .as_ref()
            .unwrap()
            .captures("public.orders")
    );
    assert!(
        !manifest.resources["db"]
            .changes
            .as_ref()
            .unwrap()
            .captures("public.users")
    );
    assert!(ChangeStream::default().captures("anything"));
    for (resources, expected) in [
        (
            "  db:\n    kind: postgres\n    provider: external\n    changes: true\n",
            "only SQLite resources and PostgreSQL resources that opngw runs",
        ),
        (
            "  files:\n    kind: bucket\n    changes: true\n",
            "only SQLite resources and PostgreSQL resources that opngw runs",
        ),
        (
            "  db:\n    kind: sqlite\n    changes: { retention: 30m }\n",
            "duration",
        ),
        (
            "  db:\n    kind: sqlite\n    changes: { retention: 8d }\n",
            "duration",
        ),
        (
            "  db:\n    kind: sqlite\n    changes: { tables: [a, a] }\n",
            "listed twice",
        ),
        (
            "  db:\n    kind: postgres\n    changes: { tables: [a.b.c] }\n",
            "schema.table",
        ),
        (
            "  db:\n    kind: sqlite\n    changes: { tables: ['a\"b'] }\n",
            "no quotes",
        ),
        (
            "  db:\n    kind: sqlite\n    changes: { tables: [a], since: 1 }\n",
            "",
        ),
    ] {
        let found = problems(&with(resources));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{resources}: {found:?}"
        );
    }
    assert_eq!(
        change_table(ResourceKind::Postgres, "orders").as_deref(),
        Some("public.orders")
    );
    assert_eq!(
        change_table(ResourceKind::Sqlite, "a.b").as_deref(),
        Some("a.b")
    );
    assert_eq!(change_table(ResourceKind::Postgres, ".x"), None);
}

/// ADR-0170 §6: `changes.realtime` on PostgreSQL (policies decide) and SQLite (a rule per table).
#[test]
fn realtime_changes() {
    let with = |resources: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n{resources}"
        )
    };
    let manifest = parse(&with(
        "  db:\n    kind: postgres\n    changes:\n      tables: [todos, messages]\n      realtime:\n        tables: [todos]\n        deletes: { todos: keys }\n        anon: true\n  local:\n    kind: sqlite\n    changes:\n      tables: [notes, posts]\n      realtime:\n        rules:\n          notes: { owner: user_id }\n          posts: all\n  other:\n    kind: postgres\n    changes:\n      realtime: true\n",
    ))
    .unwrap_or_else(|e| panic!("{e:?}"));
    let db = manifest.resources["db"].changes.as_ref().unwrap();
    assert_eq!(
        db.realtime,
        Some(RealtimeChanges {
            tables: vec!["public.todos".into()],
            deletes: BTreeMap::from([("public.todos".into(), RealtimeDeletes::Keys)]),
            anon: true,
            rules: BTreeMap::new(),
        })
    );
    assert_eq!(db.realtime_tables(), Some(&["public.todos".to_owned()][..]));
    let local = manifest.resources["local"].changes.as_ref().unwrap();
    let rules = &local.realtime.as_ref().unwrap().rules;
    assert_eq!(rules["notes"], RealtimeRule::Owner("user_id".into()));
    assert_eq!(rules["posts"], RealtimeRule::All);
    // Default: every captured table; `true` takes the defaults.
    assert_eq!(
        local.realtime_tables(),
        Some(&["notes".to_owned(), "posts".to_owned()][..])
    );
    let other = manifest.resources["other"].changes.as_ref().unwrap();
    assert_eq!(other.realtime, Some(RealtimeChanges::default()));
    assert_eq!(other.realtime_tables(), Some(&[][..]));
    assert_eq!(ChangeStream::default().realtime_tables(), None);
    // `realtime: false` is off.
    let off = parse(&with(
        "  db:\n    kind: postgres\n    changes: { realtime: false }\n",
    ))
    .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(off.resources["db"].changes.as_ref().unwrap().realtime, None);
}

/// ADR-0170 §6: what `changes.realtime` refuses.
#[test]
fn realtime_changes_are_validated() {
    let with = |resources: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n{resources}"
        )
    };
    for (resources, expected) in [
        (
            "  db:\n    kind: postgres\n    changes:\n      tables: [todos]\n      realtime: { tables: [users] }\n",
            "public.users is not in changes.tables",
        ),
        (
            "  db:\n    kind: postgres\n    changes:\n      realtime: { tables: [todos, todos] }\n",
            "listed twice",
        ),
        (
            "  db:\n    kind: postgres\n    changes:\n      realtime: { rules: { todos: all } }\n",
            "rules are for SQLite only",
        ),
        (
            "  db:\n    kind: postgres\n    changes:\n      realtime: { tables: [todos], deletes: { users: keys } }\n",
            "public.users is not a realtime table",
        ),
        (
            "  db:\n    kind: postgres\n    changes:\n      realtime: { deletes: { todos: all } }\n",
            "keys or none",
        ),
        (
            "  db:\n    kind: postgres\n    changes:\n      realtime: { since: 1 }\n",
            "",
        ),
        (
            "  db:\n    kind: sqlite\n    changes:\n      realtime: true\n",
            "SQLite has no row-level security: name the realtime tables",
        ),
        (
            "  db:\n    kind: sqlite\n    changes:\n      tables: [notes, posts]\n      realtime:\n        rules: { notes: all }\n",
            "posts needs a rule",
        ),
        (
            "  db:\n    kind: sqlite\n    changes:\n      realtime:\n        tables: [notes]\n        rules: { notes: { owner: user_id, scope: x } }\n",
            "all, { owner: <column> } or { scope: <scope> }",
        ),
        (
            "  db:\n    kind: sqlite\n    changes:\n      realtime:\n        tables: [notes]\n        rules: { notes: everyone }\n",
            "all, { owner: <column> } or { scope: <scope> }",
        ),
        (
            "  db:\n    kind: sqlite\n    changes:\n      realtime:\n        tables: [notes]\n        rules: { notes: all, posts: all }\n",
            "posts is not a realtime table",
        ),
    ] {
        let found = problems(&with(resources));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{resources}: {found:?}"
        );
    }
    let scoped = parse(&with(
        "  db:\n    kind: sqlite\n    changes:\n      realtime:\n        tables: [notes]\n        rules: { notes: { scope: \"notes:read\" } }\n",
    ))
    .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(
        scoped.resources["db"]
            .changes
            .as_ref()
            .unwrap()
            .realtime
            .as_ref()
            .unwrap()
            .rules["notes"],
        RealtimeRule::Scope("notes:read".into())
    );
}

/// ADR-0170 §6: only an instance that opted into realtime changes gets the realtime role; every
/// other instance keeps today's start script byte for byte, so nothing restarts.
#[test]
fn realtime_start_script_is_opt_in() {
    let manifest = |changes: &str| {
        parse(&format!(
            "version: 1\nname: shop-app\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n  db:\n    kind: postgres\n    version: \"17\"\n{changes}"
        ))
        .unwrap_or_else(|e| panic!("{e:?}"))
    };
    let script = |m: &Manifest| {
        m.components
            .iter()
            .find(|c| c.name == "db")
            .unwrap()
            .command[2]
            .clone()
    };
    let digest = |text: &str| {
        ring::digest::digest(&ring::digest::SHA256, text.as_bytes())
            .as_ref()
            .iter()
            .fold(String::new(), |mut hex, byte| {
                use std::fmt::Write;
                let _ = write!(hex, "{byte:02x}");
                hex
            })
    };
    let plain = script(&manifest(""));
    let streamed = script(&manifest("    changes: true\n"));
    let realtime = script(&manifest("    changes:\n      realtime: true\n"));
    // The script before ADR-0170, unchanged for instances without realtime.
    assert_eq!(digest(&plain), PLAIN_START_SCRIPT);
    assert_eq!(plain, streamed);
    assert!(!plain.contains("_realtime"));
    assert_eq!(
        postgres_start_sql("shop-app", false)
            .matches("_realtime")
            .count(),
        0
    );
    // Realtime on is a different workload shape: the instance restarts at the next deployment.
    assert_ne!(plain, realtime);
    assert_eq!(
        postgres_start_sql("shop-app", true),
        format!(
            "{}{}",
            postgres_start_sql("shop-app", false),
            postgres_realtime_sql("shop-app")
        )
    );
    assert_eq!(postgres_realtime_role("shop-app"), "shop_app_realtime");
    for line in [
        "CREATE ROLE shop_app_realtime LOGIN NOINHERIT NOBYPASSRLS;",
        "GRANT CONNECT ON DATABASE shop_app TO shop_app_realtime;",
        "GRANT shop_app_app TO shop_app_realtime;",
        "GRANT anon TO shop_app_realtime;",
        "GRANT authenticated TO shop_app_realtime;",
    ] {
        assert!(realtime.contains(line), "{line}");
    }
}

/// SHA-256 of the PostgreSQL component's script for `shop-app` without realtime, as before
/// ADR-0170.
const PLAIN_START_SCRIPT: &str = "cc734082eba53770a69c276138f999de79ef0c7725dc368679047511fd306b0a";

#[test]
fn database_webhooks() {
    let with = |db: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  audit:\n    kind: workflow\n    image: audit\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n  events: {{ kind: queue }}\n  db:\n    kind: postgres\n{db}"
        )
    };
    let manifest = parse(&with(
        "    changes:\n      tables: [orders, users]\n      webhooks:\n        - { name: new-orders, tables: [orders], events: [INSERT, update], queue: events }\n        - { name: audit, workflow: audit }\n",
    ))
    .unwrap_or_else(|e| panic!("{e:?}"));
    let webhooks = &manifest.resources["db"].changes.as_ref().unwrap().webhooks;
    assert_eq!(
        webhooks[0],
        DatabaseWebhook {
            name: "new-orders".into(),
            tables: vec!["public.orders".into()],
            events: vec!["insert".into(), "update".into()],
            target: WebhookTarget::Queue("events".into()),
        }
    );
    assert_eq!(webhooks[1].target, WebhookTarget::Workflow("audit".into()));
    assert_eq!(webhooks[1].target.name(), "audit");
    // The webhook counts as the workflow's trigger.
    parse(&with(
        "    changes:\n      webhooks: [{ name: a, workflow: audit }]\n",
    ))
    .unwrap_or_else(|e| panic!("{e:?}"));
    for (db, expected) in [
        (
            "    changes:\n      webhooks: [{ name: a, queue: nope }]\n",
            "nope is not a queue resource",
        ),
        (
            "    changes:\n      webhooks: [{ name: a, workflow: api }]\n",
            "api is not a workflow component",
        ),
        (
            "    changes:\n      webhooks: [{ name: a }]\n",
            "give either queue or workflow",
        ),
        (
            "    changes:\n      webhooks: [{ name: a, queue: events, workflow: audit }]\n",
            "give either queue or workflow",
        ),
        (
            "    changes:\n      webhooks: [{ name: A, queue: events }]\n",
            "lower-case letters",
        ),
        (
            "    changes:\n      webhooks: [{ name: a, queue: events }, { name: a, queue: events }]\n",
            "the name is taken",
        ),
        (
            "    changes:\n      tables: [orders]\n      webhooks: [{ name: a, tables: [users], queue: events }]\n",
            "public.users is not in changes.tables",
        ),
        (
            "    changes:\n      webhooks: [{ name: a, events: [upsert], queue: events }]\n",
            "insert, update, delete or truncate",
        ),
    ] {
        let found = problems(&with(db));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{db}: {found:?}"
        );
    }
    let sqlite = with("    changes: true\n").replace("kind: postgres\n    changes: true", "kind: sqlite\n    changes:\n      webhooks: [{ name: a, events: [truncate], queue: events }]");
    assert!(
        problems(&sqlite)
            .iter()
            .any(|p| p.contains("only PostgreSQL streams have truncate events"))
    );
    // No trigger at all is still refused.
    assert!(
        problems(&with(""))
            .iter()
            .any(|p| p.contains("declare a trigger"))
    );
}

#[test]
fn postgres_extensions() {
    let with = |resources: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n{resources}"
        )
    };
    let manifest = parse(&with(
        "  db:\n    kind: postgres\n    extensions: [vector, postgis, pg_trgm, uuid-ossp]\n",
    ))
    .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(
        manifest.resources["db"].extensions,
        vec!["vector", "postgis", "pg_trgm", "uuid-ossp"]
    );
    let db = manifest
        .components
        .iter()
        .find(|c| c.name == "db")
        .unwrap_or_else(|| panic!("no db component"));
    let script = db.command.last().cloned().unwrap_or_default();
    assert!(
        script.contains(
            "CREATE EXTENSION IF NOT EXISTS \"vector\" CASCADE; ALTER EXTENSION \"vector\" UPDATE;"
        ),
        "{script}"
    );
    assert!(script.contains("\"uuid-ossp\""), "{script}");
    assert!(script.contains("-d shop -c"), "{script}");
    // Without extensions only opngw's own `pg_stat_statements` (ADR-0126 addendum) is created.
    let plain = parse(&with("  db: { kind: postgres }\n")).unwrap_or_else(|e| panic!("{e:?}"));
    let script = plain
        .components
        .iter()
        .find(|c| c.name == "db")
        .map_or_else(String::new, |c| c.command.join(" "));
    assert_eq!(script.matches("CREATE EXTENSION").count(), 1, "{script}");
    assert!(script.contains("CREATE EXTENSION IF NOT EXISTS pg_stat_statements;"));
    assert_eq!(
        postgres_extension_script("shop", &["plperlu".to_owned()]),
        ""
    );

    for (resources, expected) in [
        (
            "  db: { kind: postgres, extensions: [pgvector] }\n",
            "called vector",
        ),
        (
            "  db: { kind: postgres, extensions: [plpython3u] }\n",
            "not an extension opngw installs",
        ),
        (
            "  db: { kind: postgres, extensions: [dblink] }\n",
            "allowed: vector, postgis",
        ),
        (
            "  db: { kind: postgres, extensions: [citext, citext] }\n",
            "listed twice",
        ),
        (
            "  db: { kind: postgres, provider: external, extensions: [citext] }\n",
            "resources.db.extensions",
        ),
        (
            "  db: { kind: postgres, database: main, extensions: [citext] }\n",
            "resources.db.extensions",
        ),
        (
            "  db: { kind: sqlite, extensions: [citext] }\n",
            "only PostgreSQL resources",
        ),
    ] {
        let found = problems(&with(resources));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{resources}: {found:?}"
        );
    }
}

/// ADR-0126 §4: vector indexes stored in a PostgreSQL resource of the application.
#[test]
#[allow(clippy::too_many_lines)] // one case per rule
fn vector_indexes() {
    let with = |resources: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n{resources}"
        )
    };
    let manifest = parse(&with(
        "  db: { kind: postgres, extensions: [pg_trgm] }\n  embeddings:\n    kind: vectorize\n    binding: VECTORIZE\n    dimensions: 768\n    metric: dot-product\n    metadata_indexes: { genre: string, year: number, \"a.b\": boolean }\n  plain: { kind: vectorize }\n",
    ))
    .unwrap_or_else(|e| panic!("{e:?}"));
    let embeddings = &manifest.resources["embeddings"];
    assert_eq!(embeddings.kind, ResourceKind::Vectorize);
    assert!(embeddings.is_binding());
    assert!(embeddings.variables().is_empty() && embeddings.secrets().is_empty());
    let index = embeddings
        .vectorize
        .clone()
        .unwrap_or_else(|| panic!("no index"));
    assert_eq!(index.store, "db");
    assert_eq!(index.dimensions, Some(768));
    assert_eq!(index.metric, VectorMetric::DotProduct);
    assert_eq!(index.metadata_indexes.len(), 3);
    let plain = manifest.resources["plain"]
        .vectorize
        .clone()
        .unwrap_or_else(|| panic!("no index"));
    assert_eq!(
        (plain.store.as_str(), plain.dimensions, plain.metric),
        ("db", None, VectorMetric::Cosine)
    );
    // The store gets pgvector without listing it.
    assert_eq!(
        instance_extensions(&manifest.resources, "db"),
        vec!["vector", "pg_trgm"]
    );
    let db = manifest
        .components
        .iter()
        .find(|c| c.name == "db")
        .map(|c| c.command.join(" "));
    assert!(db.unwrap_or_default().contains("\"vector\""));
    let described = manifest
        .bindings_description(&BTreeMap::new(), None)
        .unwrap_or_default();
    let described: serde_json::Value = serde_json::from_str(&described).unwrap_or_default();
    assert_eq!(
        described["embeddings"],
        serde_json::json!({"kind": "vectorize", "dimensions": 768, "metric": "dot-product", "binding": "VECTORIZE"})
    );
    assert_eq!(
        described["plain"],
        serde_json::json!({"kind": "vectorize", "dimensions": null, "metric": "cosine"})
    );

    for (resources, expected) in [
        ("  v: { kind: vectorize }\n", "add one"),
        (
            "  a: { kind: postgres }\n  b: { kind: postgres }\n  v: { kind: vectorize }\n",
            "name the PostgreSQL resource that stores the index (a, b)",
        ),
        (
            "  a: { kind: postgres }\n  v: { kind: vectorize, store: b }\n",
            "b is no PostgreSQL resource",
        ),
        (
            "  a: { kind: postgres, database: main }\n  v: { kind: vectorize, store: a }\n",
            "a is no PostgreSQL resource",
        ),
        (
            "  a: { kind: postgres }\n  v: { kind: vectorize, dimensions: 1537 }\n",
            "1–1536 dimensions",
        ),
        (
            "  a: { kind: postgres }\n  v: { kind: vectorize, dimensions: 0 }\n",
            "1–1536 dimensions",
        ),
        (
            "  a: { kind: postgres }\n  v: { kind: vectorize, metric: manhattan }\n",
            "expected one of cosine, euclidean, dot-product",
        ),
        (
            "  a: { kind: postgres }\n  v: { kind: vectorize, metadata_indexes: { \"$x\": string } }\n",
            "not starting with $",
        ),
        (
            "  a: { kind: postgres }\n  v: { kind: vectorize, metadata_indexes: { a: string, b: string, c: string, d: string, e: string, f: string, g: string, h: string, i: string, j: string, k: string } }\n",
            "at most 10 metadata indexes",
        ),
        (
            "  a: { kind: postgres, dimensions: 3 }\n",
            "only vector indexes",
        ),
        (
            "  a: { kind: postgres }\n  v: { kind: vectorize, provider: external }\n",
            "always opngw's",
        ),
        (
            "  a: { kind: postgres }\n  v: { kind: vectorize, branch: copy }\n",
            "resources.v.branch",
        ),
    ] {
        let found = problems(&with(resources));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{resources}: {found:?}"
        );
    }
}

#[test]
fn browsers() {
    let with = |resources: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n{resources}"
        )
    };
    let manifest =
        parse(&with("  browser: { kind: browser }\n")).unwrap_or_else(|e| panic!("{e:?}"));
    let browser = &manifest.resources["browser"];
    assert_eq!(browser.kind, ResourceKind::Browser);
    assert!(browser.is_binding());
    assert!(browser.variables().is_empty() && browser.secrets().is_empty());
    let described = manifest
        .bindings_description(&BTreeMap::new(), None)
        .unwrap_or_default();
    assert!(
        described.contains(r#""browser":{"kind":"browser"}"#),
        "{described}"
    );
    let found = problems(&with("  browser: { kind: browser, provider: external }\n"));
    assert!(
        found.iter().any(|p| p.contains("always opngw's")),
        "{found:?}"
    );
    let found = problems(&with("  browser: { kind: browser, dimensions: 3 }\n"));
    assert!(
        found.iter().any(|p| p.contains("only vector indexes")),
        "{found:?}"
    );
}

/// ADR-0131 §2–§3: image transformations, with remote origins for URL transformations.
#[test]
fn images_resources() {
    let with = |resources: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\nresources:\n{resources}"
        )
    };
    let manifest = parse(&with(
        "  images:\n    kind: images\n    binding: IMAGES\n    origins: [cdn.example.net, \"*.images.example\", cdn.example.net]\n",
    ))
    .unwrap_or_else(|e| panic!("{e:?}"));
    let images = &manifest.resources["images"];
    assert_eq!(images.kind, ResourceKind::Images);
    assert!(images.is_binding());
    assert!(images.variables().is_empty() && images.secrets().is_empty());
    assert_eq!(images.origins, vec!["cdn.example.net", "*.images.example"]);
    for (resources, expected) in [
        (
            "  images: { kind: images, origins: [\"https://cdn.example.net\"] }\n",
            "is not a host name",
        ),
        (
            "  images: { kind: images, origins: [Example.com] }\n",
            "is not a host name",
        ),
        (
            "  kv: { kind: kv, origins: [cdn.example.net] }\n",
            "only images resources have origins",
        ),
        (
            "  images: { kind: images, provider: external }\n",
            "always opngw's",
        ),
    ] {
        let found = problems(&with(resources));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{resources}: {found:?}"
        );
    }
}

/// ADR-0138 §1: management access names its scopes and a sign-in resource of the manifest;
/// it provides the API's address, the tenant and the token.
#[test]
fn management_access_resources() {
    let with = |resources: &str| {
        format!(
            "version: 1\nname: crm\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\n    env:\n      CONTROL: \"${{mgmt-url}}\"\n      TENANT: \"${{mgmt-tenant-id}}\"\n      REALM: \"${{auth-directory-id}}\"\n    secrets:\n      TOKEN: mgmt-token\n    routes:\n      - {{ host: crm.example, access: {{ public: true }} }}\nresources:\n  auth: {{ kind: oidc, directory: Crm }}\n{resources}"
        )
    };
    let manifest = parse(&with(
        "  mgmt: { kind: management_access, scopes: [people:manage, people:read, people:read], directory: auth }\n",
    ))
    .unwrap_or_else(|e| panic!("{e:?}"));
    let mgmt = &manifest.resources["mgmt"];
    assert_eq!(mgmt.kind, ResourceKind::ManagementAccess);
    assert!(!mgmt.is_binding());
    assert!(mgmt.sign_in.is_none());
    assert_eq!(
        mgmt.management,
        Some(ManagementAccess {
            scopes: vec!["people:manage".into(), "people:read".into()],
            directory: "auth".into(),
        })
    );
    assert_eq!(mgmt.variables(), &["url", "tenant-id"]);
    assert_eq!(mgmt.kind.secrets(), &["token"]);
    for (resources, expected) in [
        (
            "  mgmt: { kind: management_access, scopes: [config:write], directory: auth }\n",
            "is not a scope of management access",
        ),
        (
            "  mgmt: { kind: management_access, scopes: [], directory: auth }\n",
            "at least one scope",
        ),
        (
            "  mgmt: { kind: management_access, directory: auth }\n",
            "management access needs scopes",
        ),
        (
            "  mgmt: { kind: management_access, scopes: [people:read] }\n",
            "names the sign-in resource",
        ),
        (
            "  mgmt: { kind: management_access, scopes: [people:read], directory: files }\n  files: { kind: bucket }\n",
            "files is not a sign-in resource",
        ),
        (
            "  mgmt: { kind: management_access, scopes: [people:read], directory: auth, provider: external }\n",
            "always opngw's",
        ),
        (
            "  mgmt: { kind: management_access, scopes: [people:read], directory: auth, domain: id.example.com }\n",
            "only sign-in resources (kind: oidc) have it",
        ),
    ] {
        let found = problems(&with(resources));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{resources}: {found:?}"
        );
    }
}

/// ADR-0134 §2: a namespace that took over another application's class names the application;
/// its unique key is the one the control plane resolves.
#[test]
fn moved_classes_name_their_application() {
    let manifest = parse("version: 1\nname: chat\ncomponents:\n  chat:\n    kind: isolate\n    image: chat\n    isolate: { compatibility_date: 2026-11-01 }\nresources:\n  rooms: { kind: durable_object, class_name: Room, component: chat, application: lobby, storage_class: ChatRoom }\n")
        .unwrap_or_else(|e| panic!("{e:?}"));
    let mut rooms = manifest.resources["rooms"].durable_object.clone().unwrap();
    assert_eq!(rooms.application.as_deref(), Some("lobby"));
    let key = |class: &str| format!("app-production-{class}");
    assert_eq!(rooms.unique_key(&key), "app-production-ChatRoom");
    rooms.storage_key = Some("lobby-production-ChatRoom".into());
    assert_eq!(rooms.unique_key(&key), "lobby-production-ChatRoom");
    let bad = parse(
        "version: 1\nname: chat\ncomponents:\n  chat:\n    kind: isolate\n    image: chat\n    isolate: { compatibility_date: 2026-11-01 }\nresources:\n  rooms: { kind: durable_object, class_name: Room, component: chat, application: Not_A_Label }\n",
    );
    assert!(bad.is_err());
}

#[test]
#[allow(clippy::too_many_lines)] // one case per rule
fn sign_in_resources_define_roles_groups_and_attributes() {
    let text = |schema: &str| {
        format!(
            "version: 1\nname: shop\nresources:\n  auth:\n    kind: oidc\n{schema}components:\n  web:\n    kind: application\n    image: ghcr.io/acme/web:1\n    port: 3000\n    routes:\n      - {{ host: shop.example.com, access: {{ public: true }} }}\n"
        )
    };
    let manifest = parse(&text(
        "    roles:\n      - name: owner\n        description: \" Runs the company \"\n        permissions: [\"projects:write\", \"billing:read\", \"projects:write\"]\n        manage_members: true\n      - { name: support, kind: directory }\n    groups: [manduo-staff, sales]\n    attributes:\n      - { key: phone, label: \" Phone \" }\n      - { key: seats, label: Seats, kind: integer }\n",
    ))
    .unwrap();
    let sign_in = manifest.resources["auth"].sign_in.clone().unwrap();
    assert_eq!(
        sign_in.roles,
        [
            DirectoryRole {
                name: "owner".into(),
                description: "Runs the company".into(),
                kind: DirectoryRoleKind::Organization,
                permissions: vec!["billing:read".into(), "projects:write".into()],
                manage_members: true,
            },
            DirectoryRole {
                name: "support".into(),
                description: String::new(),
                kind: DirectoryRoleKind::Directory,
                permissions: Vec::new(),
                manage_members: false,
            },
        ]
    );
    assert_eq!(sign_in.groups, ["manduo-staff", "sales"]);
    assert_eq!(
        sign_in.attributes,
        [
            DirectoryAttribute {
                key: "phone".into(),
                label: "Phone".into(),
                kind: DirectoryAttributeKind::Text,
            },
            DirectoryAttribute {
                key: "seats".into(),
                label: "Seats".into(),
                kind: DirectoryAttributeKind::Integer,
            },
        ]
    );
    // Without the keys nothing is defined.
    let plain = parse(&text("")).unwrap();
    let sign_in = plain.resources["auth"].sign_in.clone().unwrap();
    assert!(sign_in.roles.is_empty() && sign_in.groups.is_empty() && sign_in.attributes.is_empty());

    for (schema, path, expected) in [
        (
            "    roles: [{ name: Owner }]\n",
            "roles[0].name",
            "lower-case letters",
        ),
        (
            "    roles: [{ name: a }, { name: a }]\n",
            "roles[1].name",
            "named twice",
        ),
        (
            "    roles: [{ name: a, description: \"x\\u0007\" }]\n",
            "roles[0].description",
            "at most 200",
        ),
        (
            "    roles: [{ name: a, permissions: [\"has space\"] }]\n",
            "roles[0].permissions",
            "without spaces",
        ),
        (
            "    roles: [{ name: a, kind: directory, manage_members: true }]\n",
            "roles[0].manage_members",
            "only roles of organizations",
        ),
        ("    roles: [{ name: a, title: A }]\n", "", "unknown field"),
        (
            "    roles: [{ name: a, kind: global }]\n",
            "",
            "expected one of directory, organization",
        ),
        (
            "    groups: [Staff]\n",
            "groups[0]",
            "a group name is a slug",
        ),
        ("    groups: [staff, staff]\n", "groups[1]", "named twice"),
        (
            "    attributes: [{ key: Phone, label: Phone }]\n",
            "attributes[0].key",
            "a key is a slug",
        ),
        (
            "    attributes: [{ key: phone, label: \" \" }]\n",
            "attributes[0].label",
            "1–80 characters",
        ),
        (
            "    attributes: [{ key: a, label: A }, { key: a, label: B }]\n",
            "attributes[1].key",
            "named twice",
        ),
        (
            "    attributes: [{ key: a, label: A, kind: date }]\n",
            "",
            "expected one of text, integer, boolean",
        ),
        (
            "    attributes: [{ key: a, label: A, required: true }]\n",
            "",
            "unknown field",
        ),
    ] {
        let found = problems(&text(schema));
        assert!(
            found.iter().any(|p| (path.is_empty()
                || p.contains(&format!("resources.auth.{path}")))
                && p.contains(expected)),
            "{schema}: missing {path} {expected:?} in {found:#?}"
        );
    }
    let many = format!(
        "    groups: [{}]\n",
        (0..=DIRECTORY_GROUPS)
            .map(|i| format!("g{i}"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    assert!(
        problems(&text(&many))
            .iter()
            .any(|p| p.contains("at most 100 groups"))
    );
}

/// ADR-0122 addendum 2026-12-07: the pack finds a Next.js build's `OpenNext` cache in a real
/// `.open-next` layout and writes its KV entries, keyed as `OpenNext` keys them, for the entry
/// module. Runs with `OPNGW_TEST_OPEN_NEXT`: a `node_modules` with `@opennextjs/cloudflare`.
#[test]
fn the_pack_lists_an_open_next_cache_to_populate() {
    let Some(modules) = std::env::var_os("OPNGW_TEST_OPEN_NEXT") else {
        eprintln!(
            "skipped: set OPNGW_TEST_OPEN_NEXT to a node_modules with @opennextjs/cloudflare"
        );
        return;
    };
    let dir = std::env::temp_dir().join(format!("opngw-pack-open-next-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (app, out) = (dir.join("app"), dir.join("out"));
    let write = |path: &str, text: &str| {
        let file = app.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, text).unwrap();
    };
    std::os::unix::fs::symlink(&modules, {
        std::fs::create_dir_all(&app).unwrap();
        app.join("node_modules")
    })
    .unwrap();
    write(
        ".open-next/.build/open-next.config.edge.mjs",
        "import kv from \"@opennextjs/cloudflare/overrides/incremental-cache/kv-incremental-cache\";\n\
         export default { default: { override: { incrementalCache: async () => kv } } };\n",
    );
    write(".open-next/assets/index.html", "home");
    write(
        ".open-next/cache/B1/route-cache/APP_PAGE/1ee2/$/legal.cache",
        "{\"type\":\"app\"}",
    );
    write(".open-next/cache/__fetch/B1/717e", "{\"kind\":\"FETCH\"}");
    write(".open-next/cache/B1/stray.txt", "not an entry");
    std::fs::write(dir.join("pack.mjs"), wrangler_pack()).unwrap();
    let status = std::process::Command::new("node")
        .arg(dir.join("pack.mjs"))
        .current_dir(&app)
        .env("OPNGW_PACK_OUT", &out)
        .env("WRANGLER_ASSETS", r#"{"directory":".open-next/assets"}"#)
        .status()
        .unwrap();
    assert!(status.success());
    let populate: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("opngw/populate.json")).unwrap()).unwrap();
    let kv = &populate["kv"];
    assert_eq!(kv["binding"], "NEXT_INC_CACHE_KV");
    let entries = kv["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2, "{populate}");
    // OpenNext's key: `incremental-cache/<build id>/<sha256 of the path>.<cache type>`.
    let keys: Vec<&str> = entries.iter().map(|e| e["key"].as_str().unwrap()).collect();
    assert_eq!(
        keys,
        [
            "incremental-cache/B1/70e23c635e8affcccc70c19b8ce3a565ea8d75cd8675b546180a673c828bd971.cache",
            "incremental-cache/B1/195f6ef779c346900c3bf636e0ffc83a799726c7fc385454511c937ac4a61688.fetch",
        ]
    );
    for entry in entries {
        let file = out
            .join("opngw/populate")
            .join(entry["file"].as_str().unwrap());
        assert!(file.is_file(), "{entry}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_worker_without_replicas_is_built_for_its_image() {
    let yaml = "version: 1\nname: s\ncomponents:\n  api:\n    kind: worker\n    build: { context: . , dockerfile: Dockerfile }\n    env:\n      IMAGE: \"${OPNGW_IMAGE_box}\"\n  box:\n    kind: worker\n    replicas: 0\n    build: { context: box, dockerfile: Dockerfile }\n";
    let m = parse(yaml).unwrap();
    assert_eq!(
        m.components
            .iter()
            .find(|c| c.name == "box")
            .unwrap()
            .replicas,
        0
    );
    let found = problems(
        &yaml.replace("OPNGW_IMAGE_box", "OPNGW_IMAGE_nope").replace(
            "kind: worker\n    replicas: 0",
            "kind: api\n    port: 80\n    replicas: 0",
        ),
    );
    for expected in [
        "components.api.env.IMAGE: ${OPNGW_IMAGE_nope} is not declared under variables or resources",
        "components.box.replicas: must be 1–100",
    ] {
        assert!(
            found.iter().any(|p| p.ends_with(expected)),
            "missing {expected:?} in {found:#?}"
        );
    }
}

/// The pack checks the bundle's external imports against the shipped workerd (ADR-0166 §3): a
/// stand-in Wrangler writes the bundle and esbuild's metafile.
fn pack_with_imports(
    name: &str,
    imports: &[&str],
    flags: Option<&str>,
) -> (bool, String, std::path::PathBuf) {
    let dir =
        std::env::temp_dir().join(format!("opngw-pack-runtime-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (app, out) = (dir.join("app"), dir.join("out"));
    let bin = app.join("node_modules/.bin");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(app.join("node_modules/wrangler")).unwrap();
    std::fs::write(
        app.join("node_modules/wrangler/package.json"),
        r#"{"name":"wrangler","version":"4.0.0"}"#,
    )
    .unwrap();
    let inputs: Vec<serde_json::Value> = imports
        .iter()
        .map(|p| serde_json::json!({ "path": p, "kind": "import-statement", "external": true }))
        .collect();
    let meta = serde_json::json!({ "inputs": { "src/index.js": { "imports": inputs } } });
    let wrangler = format!(
        "#!/usr/bin/env node\nconst fs = require('node:fs');\nconst a = process.argv;\n\
         const out = a[a.indexOf('--outdir') + 1];\nfs.mkdirSync(out, {{ recursive: true }});\n\
         fs.writeFileSync(out + '/index.js', 'export default {{ fetch() {{ return new Response(\"ok\"); }} }};\\n');\n\
         if (a.includes('--metafile')) fs.writeFileSync(a[a.indexOf('--metafile') + 1], {meta:?});\n",
        meta = meta.to_string()
    );
    let script = bin.join("wrangler");
    std::fs::write(&script, wrangler).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    std::fs::write(dir.join("pack.mjs"), wrangler_pack()).unwrap();
    let mut command = std::process::Command::new("node");
    command
        .arg(dir.join("pack.mjs"))
        .current_dir(&app)
        .env("OPNGW_PACK_OUT", &out)
        .env("WRANGLER_MAIN", "src/index.js");
    if let Some(flags) = flags {
        command.env("WRANGLER_FLAGS", flags);
    }
    let output = command.output().unwrap();
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        out,
    )
}

#[test]
fn the_pack_refuses_imports_the_shipped_workerd_cannot_run() {
    let (ok, stderr, _) = pack_with_imports(
        "refused",
        &[
            "cloudflare:sockets",
            "node:fs",
            "cloudflare:nope",
            "cloudflare:ai",
            "node:nope",
        ],
        None,
    );
    assert!(!ok, "{stderr}");
    assert!(
        stderr.contains(
            "opngw: node_module_without_compat: module:node:fs: imported by src/index.js; node:fs needs Node.js compatibility: set compatibility_flags = [\"nodejs_compat\"]"
        ),
        "{stderr}"
    );
    assert!(
        stderr.contains("opngw: unsupported_runtime_module: module:cloudflare:nope:"),
        "{stderr}"
    );
    assert!(
        stderr.contains("opngw: unsupported_runtime_module: module:cloudflare:ai:"),
        "{stderr}"
    );
    assert!(stderr.contains("M30"), "{stderr}");
    assert!(
        stderr.contains("opngw: unsupported_node_module: module:node:nope:"),
        "{stderr}"
    );
    assert!(!stderr.contains("module:cloudflare:sockets"), "{stderr}");
    assert!(
        stderr
            .contains("https://developers.opngw.com/reference/wrangler#node_module_without_compat")
    );
}

#[test]
fn the_pack_reports_the_imports_of_a_compatible_worker() {
    let (ok, stderr, out) = pack_with_imports(
        "accepted",
        &[
            "cloudflare:sockets",
            "node:fs",
            "path",
            "cloudflare:workers",
        ],
        Some(r#"["nodejs_compat"]"#),
    );
    assert!(ok, "{stderr}");
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.join("opngw/runtime.json")).unwrap()).unwrap();
    assert_eq!(report["workerd"], crate::workers_runtime::WORKERD_VERSION);
    assert_eq!(report["imports"]["node:fs"], "src/index.js");
    assert_eq!(report["imports"]["path"], "src/index.js");
    assert_eq!(report["diagnostics"], serde_json::json!([]));
    // Without the flag a bare Node built-in is a Node module too.
    let (ok, stderr, _) = pack_with_imports("bare", &["path"], None);
    assert!(!ok);
    assert!(
        stderr.contains("module:path: imported by src/index.js; node:path needs"),
        "{stderr}"
    );
}

/// `isolation: sandboxed` runs a component under gVisor (ADR-0169); the default is standard.
#[test]
fn isolation_is_standard_or_sandboxed() {
    let yaml = |isolation: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  web:\n    kind: api\n    image: x\n    port: 1\n{isolation}"
        )
    };
    let m = parse(&yaml("")).unwrap();
    assert_eq!(m.components[0].isolation, Isolation::Standard);
    let m = parse(&yaml("    isolation: sandboxed\n")).unwrap();
    assert_eq!(m.components[0].isolation, Isolation::Sandboxed);
    let found = problems(&yaml("    isolation: vm\n"));
    assert!(
        found
            .iter()
            .any(|p| p.contains("components.web.isolation") && p.contains("standard or sandboxed")),
        "{found:?}"
    );
}

/// `callers` names applications or single components of them (ADR-0162 addendum 2026-12-08).
#[test]
fn callers_name_applications_or_single_components() {
    let manifest = |callers: &str| {
        format!(
            "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\n    callers: {callers}\n"
        )
    };
    let parsed = parse(&manifest("[billing/api, shop]")).unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(
        parsed.components[0].callers.as_deref(),
        Some(&["billing/api".to_owned(), "shop".to_owned()][..])
    );
    for wrong in ["[billing/api/v1]", "[billing/]", "[/api]", "[Billing/api]"] {
        let found = problems(&manifest(wrong));
        assert!(
            found
                .iter()
                .any(|p| p.contains("<application>/<component>")),
            "{wrong}: {found:?}"
        );
    }
}

#[test]
fn mtls_and_acme_need_a_container_with_a_port() {
    let parsed = parse(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\n    mtls: required\n    acme: true\n  web:\n    kind: application\n    image: web\n    port: 3000\n    mtls: optional\n",
    )
    .unwrap_or_else(|e| panic!("{e:?}"));
    assert_eq!(parsed.components[0].mtls, Some(Mtls::Required));
    assert!(parsed.components[0].acme);
    assert_eq!(parsed.components[1].mtls, Some(Mtls::Optional));
    assert!(!parsed.components[1].acme);
    for (component, expected) in [
        (
            "  jobs:\n    kind: worker\n    image: jobs\n    mtls: required\n",
            "mutual TLS needs a port",
        ),
        (
            "  jobs:\n    kind: worker\n    image: jobs\n    acme: true\n",
            "ACME certificates are for a port",
        ),
        (
            "  jobs:\n    kind: worker\n    image: jobs\n    port: 8080\n    replicas: 0\n    mtls: optional\n",
            "only built and never runs",
        ),
        (
            "  edge:\n    kind: isolate\n    isolate:\n      main: src/index.js\n      compatibility_date: \"2026-01-01\"\n    mtls: required\n",
            "isolates have no TLS listener",
        ),
    ] {
        let found = problems(&format!("version: 1\nname: shop\ncomponents:\n{component}"));
        assert!(
            found.iter().any(|p| p.contains(expected)),
            "{component}: {found:?}"
        );
    }
    let found = problems(
        "version: 1\nname: shop\ncomponents:\n  api:\n    kind: api\n    image: api\n    port: 8080\n    mtls: sometimes\n",
    );
    assert!(
        found.iter().any(|p| p.contains("unknown variant")),
        "{found:?}"
    );
}

/// Heap classes and their heaps (ADR-0086 addendum 2026-12-08).
#[test]
fn isolate_budgets_fall_into_heap_classes() {
    const MIB: u64 = 1 << 20;
    assert_eq!(isolate_budget(None), 128 * MIB);
    assert_eq!(isolate_budget(Some(64 * MIB)), 128 * MIB, "raised");
    assert_eq!(isolate_budget(Some(200 * MIB)), 200 * MIB);
    for (budget, class) in [
        (16, 128),
        (128, 128),
        (129, 256),
        (256, 256),
        (300, 512),
        (512, 512),
        (1000, 1024),
        (1025, 2048),
    ] {
        assert_eq!(isolate_heap_class(budget * MIB), class * MIB, "{budget}");
    }
    for (class, heap) in [(128, 20), (256, 41), (512, 84), (1024, 169), (2048, 340)] {
        assert_eq!(isolate_heap_mib(class * MIB), heap, "{class}");
        // A loaded isolate (idle share 8 + 6 × heap, measured) fits its class.
        assert!(8 + 6 * heap <= class, "{class}");
    }
    assert_eq!(isolate_heap_mib(64 * MIB), 16, "at least 16 MiB");
    assert_eq!(
        ISOLATE_HOST_BASE_MEMORY + ISOLATE_HOST_NATIVE_MEMORY,
        96 * MIB
    );
}
