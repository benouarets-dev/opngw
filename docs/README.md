# Documentation

The user documentation of opngw lives in its own repository and is published as a website:

- **Read it:** [developers.opngw.com](https://developers.opngw.com)
- **Edit it:** [benouarets-dev/opngw-docs](https://github.com/benouarets-dev/opngw-docs) (Markdown,
  one folder per area with a `toc.yml`; the site is built by
  [opngw-developers](https://github.com/benouarets-dev/opngw-developers))

Update the page in opngw-docs together with a change of behavior here, and link to pages as
`https://developers.opngw.com/<area>/<page>`.

What stays in this repository:

| Folder | Contents |
| --- | --- |
| [adr/](adr/) | Architecture decision records; the documentation links to them |
| [compliance/](compliance/README.md) | GDPR, ISO 27001, NIS2 and CRA mappings |
| [security/](security/) | Threat model and security architecture |
| [design/](design/), [plans/](plans/) | Design notes and milestone plans |

## Where the former guides went

| Former guide (`docs/guides/`) | Page in opngw-docs |
| --- | --- |
| `getting-started.md` | `get-started/concepts.md`, `developers/apis/publish.md`, `administrators/tenants-and-organizations.md`, `administrators/members-and-roles.md`, `administrators/firewall-waf.md`, `administrators/audit-and-retention.md` |
| `application-manifest.md` | `developers/applications/manifest.md`, `components.md`, `environments.md`, `secrets-and-settings.md`; `developers/bindings.md`; `reference/manifest.md` |
| `deployments.md` | `developers/applications/deployments.md`, `developers/github.md` |
| `cli.md` | `developers/cli.md`, `reference/cli.md` |
| `databases.md` | `developers/databases.md`, `operators/data-nodes.md` |
| `storage.md` | `developers/storage.md`, `operators/data-nodes.md` |
| `registry.md` | `developers/registry.md`, `operators/data-nodes.md` |
| `identity-header.md` | `developers/identity-header.md` |
| `api-versions.md` | `developers/apis/versions.md` |
| `declarative-configuration.md` | `developers/declarative-configuration.md` |
| `user-directories.md` | `administrators/user-directories.md`, `developers/sign-in.md`, `operators/configuration.md` |
| `saml.md`, `scim.md` | `administrators/saml.md`, `administrators/scim.md` |
| `certificates.md` | `administrators/certificates.md`, `administrators/internal-acme.md`, `operators/pki.md` |
| `internal-acme.md` | `administrators/internal-acme.md` |
| `log-export.md` | `administrators/log-export.md` |
| `tenant-export.md` | `administrators/tenant-export.md` |
| `mobile-app.md` | `administrators/mobile-app.md`, `operators/configuration.md` |
| `operations.md` | `operators/installation.md`, `nodes.md`, `monitoring.md`, `backups.md`, `updates.md`, `incidents.md`, `security.md`, `releases.md`; `get-started/architecture.md` |
| `runners.md` | `operators/runners.md` (the old file stays until a pending change in it is moved over) |
