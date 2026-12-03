# Platform console UI inventory

Source: `/Users/bbenouarets/Projects/opngw-platform`, package `platform` v0.1.2. This is the console for platform admins (operators of an installation), separate from the tenant console. Stack: Next.js 16.4.6 (App Router, `proxy.ts`), React 19.3.1, Tailwind v4, shadcn (`base-nova` style, Base UI primitives), Cloudflare Kumo 2.19.0 (design tokens and some components), lucide icons, sonner toasts, next-themes. Dev and start run on port **3001**.

Conventions throughout:
- Server-first BFF (ADR-0009). Pages are Server Components. They call opngw-control through `load()`/`control()` in `lib/control.ts`, and mutations are Server Actions. The browser never calls the management API.
- Every mutation form is an `ActionForm` (see §3). It shows a toast "Saved" (`common.saved`) on success unless overridden, an inline destructive `Alert` on error, an optional confirm `AlertDialog`, and a one-time secret or download.
- Server Actions return `FormState { ok?, error?, secret?, download? }`. Errors come from `errorMessage()`: the API `message`, else "The request failed. Please try again."
- Most actions call `revalidatePath("/", "layout")` or a page path after success.
- Dates use `Intl.DateTimeFormat(locale, …)`. The style varies per page and is noted below.
- Text strings are i18n keys (`t("…")`). The English text is given in quotes where it matters.
- "–" (en dash) stands for missing values.

---

## 1. Shell

### 1.1 Root layout `app/layout.tsx`
- Imports `sonner/dist/styles.css` as a file, because the CSP blocks sonner's runtime inline `<style>`. Also imports `./globals.css`.
- Font: `Geist_Mono` from next/font (`--font-geist-mono`, self-hosted at build time). Text uses Kumo's system font stack (`font-sans`).
- Metadata: title default `"opngw platform"`, template `"%s · opngw"`. `robots: { index: false, follow: false }`. Icons: `/brand/opngw-icon-black.png` for `prefers-color-scheme: light` and `/brand/opngw-icon-white.png` for dark.
- Reads the `x-nonce` request header (set by `proxy.ts`) and `getLocale()`.
- `<html lang={locale} suppressHydrationWarning class="antialiased <mono var> font-sans">`.
- Provider tree: `ThemeProvider nonce` → `I18nProvider locale` → `TooltipProvider` → children + `<Toaster position="top-right" />`.
- `app/favicon.ico` also exists.

### 1.2 `(console)` layout `app/(console)/layout.tsx`
- `const me = await getMe()`, i.e. `load<Me>("/me")`, cached per request. Without a session (401) it redirects to `/login`. This is the console's auth gate.
- Structure:
  - `SidebarProvider`
    - `AppSidebar me`
    - `SidebarInset`
      - `<header>`: sticky top-0 z-20, h-12, border-b, `bg-background/95` with backdrop-blur, px-4. It holds a `SidebarTrigger` (-ml-1), a vertical `Separator` (h-4, mr-2) and `HeaderBreadcrumb`.
      - `<main>`: `mx-auto flex w-full max-w-[1400px] flex-1 flex-col gap-8 px-6 py-8 lg:px-10`, containing the page.
- Pages render fragments directly into this `main`, so page sections are spaced by `gap-8`.

### 1.3 `(auth)` layout `app/(auth)/layout.tsx`
- `<main>`: full-height (`h-svh`) centered column, overflow-y-auto, `bg-background`, px-4 py-2 (sm: px-12 py-3).
- Decorative top glow: an absolutely positioned 18rem (`h-72`) radial gradient of `--primary` at 7%.
- Content box `max-w-[400px]`, holding:
  - Card shell: rounded `calc(radius*2.2)`, border `border/80`, `bg-card`, custom light and dark shadows. In dark mode the border is `white/8%`. It forces `form>button[type=submit]` to full width.
    - Children (the page).
    - Footer strip: border-t, centered, text-xs muted, showing `auth.securedBy` ("Secured by") and `OpngwLogo size="sm"` at 85% opacity.
  - Below the card (mt-3): `AuthPreferences`, which holds the language select and the theme toggle.

### 1.4 Navigation model `lib/nav.ts`
`NAV: NavSection[]` (`{label?: MessageKey, items: {href, label, icon}[]}`) is the single source for the sidebar, the breadcrumb and the quick search.

| Section | Item | href | Label key (EN) | Icon |
|---|---|---|---|---|
| (none) | Organizations | `/` | `nav.organizations` | Building2Icon |
| `nav.infrastructure` "Infrastructure" | Providers | `/providers` | `nav.providers` "Providers" | CloudIcon |
| | Nodes | `/nodes` | `nav.nodes` | ServerIcon |
| | PKI | `/pki` | `nodes.tabPki` "PKI" | ShieldCheckIcon |
| | Secrets | `/secrets` | `nav.secrets` | KeyRoundIcon |
| | GitHub | `/github` | `nav.github` | GitBranchIcon |
| | Updates | `/updates` | `nav.updates` | ArrowUpCircleIcon |
| `nav.access` "Access" | Administrators | `/admins` | `nav.admins` | UserCogIcon |
| | Platform SSO | `/sso` | `nav.platformSso` | FingerprintIcon |
| `nav.manage` "Manage" | Audit log | `/audit` | `nav.audit` | HistoryIcon |
| | Data requests | `/privacy` | `nav.privacy` | ShieldCheckIcon |
| | Settings | `/settings` | `nav.settings` | SettingsIcon |

- `isActive(href, pathname)`: `/` matches exactly. Any other href matches itself or `href/…`.
- `locate(pathname)` returns `{section, item, rest[]}`, where `rest` is the path segments after the item href.

### 1.5 Sidebar `components/app-sidebar.tsx` (client)
- `<Sidebar collapsible="icon">` (shadcn sidebar: width 16rem, mobile 18rem, icon rail 3rem). Its state is kept in the cookie `sidebar_state` (7 days), and **⌘/Ctrl+B** toggles it. `SidebarRail` is at the end.
- **Header**:
  - A `SidebarMenuButton size="lg"` linking to `/`.
    - Collapsed: only `OpngwIcon size="sm"` is shown.
    - Expanded: `OpngwLogo size="sm"` (18×101 px) with the caption `console.platform` ("Platform console") below it (11px, medium, tracking-wide, muted).
  - Below it: `CommandSearch`, with items = every NAV item `{title: t(label), href, section: t(section.label) ?? "opngw"}`.
- **Content**: one `SidebarGroup` per NAV section, with a `SidebarGroupLabel` if the section has a label. Each item is a `SidebarMenuButton isActive tooltip={label}` rendered as a `Link`, with the icon and the label.
- **Footer**: the user menu.
  - Trigger: a `SidebarMenuButton size="lg"` showing `UserAvatar(display_name, email)`, the name (medium, truncate), the email (xs, muted) and `ChevronsUpDownIcon`.
  - `DropdownMenuContent` (min-w-60, align end, side top):
    1. Header row: avatar, name and email.
    2. Separator, then a group:
       - "Settings" (SettingsIcon) → Link `/settings`.
       - "Toggle theme" (MoonIcon) switches light/dark based on `resolvedTheme`.
    3. Separator, then a group with the label `nav.language` ("Language"):
       - Items "Deutsch" and "English". The current one is disabled.
       - Clicking one calls `setLocale(FormData{locale})`, then `router.refresh()`.
    4. Separator, then:
       - "Sign out" (LogOutIcon) → server action `signOut()`.
       - "Sign out everywhere" (LogOutIcon) → server action `signOutEverywhere()`.

### 1.6 Breadcrumb `components/header-breadcrumb.tsx` (client)
- Built from `locate(usePathname())`. It renders nothing if the path is not in NAV.
- Crumbs:
  1. `[section label]` (plain span; hidden below md).
  2. Item label. It links to the item href when there are rest segments; otherwise it is the current page.
  3. If there are rest segments, the first one, URI-decoded. If it looks like a UUID (`/^[0-9a-f]{8}-[0-9a-f]{4}-/i`), it shows `nav.details` ("Details") instead.
- The last crumb is a `BreadcrumbPage`. Separators before section-level crumbs are hidden below md.

### 1.7 Quick search `components/command-search.tsx` (client)
- Trigger button in the sidebar header (hidden when the sidebar is collapsed to icons):
  - Styling: h-9, rounded-lg, `bg-kumo-base`, `ring-kumo-line`, `text-kumo-subtle`.
  - Contents: SearchIcon, `search.placeholder` ("Quick search…") and a `Kbd` with "⌘K" on Mac or "Ctrl K" otherwise. The platform is detected with `useSyncExternalStore`; the server renders the Ctrl hint.
- Global **⌘K / Ctrl+K** toggles the palette. The keydown listener is attached through a ref callback with cleanup.
- Palette: Kumo `CommandPalette.Root`.
  - Filtering is client-side: case-insensitive substring match on title or section. Results are grouped by section, and the group label is the section name.
  - Empty state: `search.empty` ("Nothing found.").
  - Selecting an item does `router.push(href)`. With ⌘/Ctrl (or newTab) it opens `window.open(href,"_blank","noopener")`. Closing resets the query.

### 1.8 Theme `components/theme-provider.tsx` (client)
- next-themes: `attribute={["class","data-mode"]}`, `defaultTheme="system"`, `enableSystem`, `disableTransitionOnChange`, and the `nonce` is passed in. Kumo tokens switch via `data-mode`.
- `ThemeHotkey`: pressing **d** (no modifiers, not repeated, not in input/textarea/select/contentEditable, not `defaultPrevented`) toggles dark/light. It is attached through a ref callback on a hidden span.

### 1.9 Locale
- Cookie `opngw_locale` (path `/`, sameSite lax, max-age 1 year) is set by the `setLocale` server action. Only `en` and `de` are accepted.
- `getLocale()` checks the cookie first, then `Accept-Language` starting with `de`, else `en`.

### 1.10 Shell server actions `app/actions.ts`
- `setLocale(formData)`: sets the cookie as described above. It returns nothing.
- `signOut()`: `POST /auth/logout` (errors ignored), then `clearSession()` (deletes the browser session cookie), then `redirect("/login")`.
- `signOutEverywhere()`: the same, with `POST /auth/logout-everywhere`.

### 1.11 Error pages
- `app/(console)/error.tsx` (client): a destructive `Alert` (max-w-xl) titled `error.title` ("Something went wrong"). The description holds one outline sm button "↻" that calls `reset()`.
- There is **no** custom `not-found.tsx`, `loading.tsx` or `global-error.tsx`. `notFound()` therefore shows the Next default 404.
- Pages call `notFound()` for non-platform-admins (see each route).

### 1.12 Auth redirects summary
- `(console)` layout and every `load()` call: a 401 redirects to `/login`.
- `/login`: if `GET /setup` returns `{required:true}`, it redirects to `/setup`.
- `/setup`: if setup is not required, it redirects to `/login`.
- `/app/authorize`: without a session it redirects to `/login?next=<encoded /app/authorize?…>`.
- The passkey login finish redirects to `next` (validated by `safeNext`) or `/`.
- The recovery login redirects to `/settings`.
- SSO callback and SAML ACS: on success they meta-refresh to `next` or `/`. On failure they go to `/login?error=sso`.
- The platform-admin gate is per page: `if (!me.user.platform_admin) notFound()` on providers, nodes, pki, secrets, github, admins and sso. The other pages have **no** page-level check and rely on the API.

---

## 2. Routes (navigation order, then auth and API routes)

### 2.1 `/` Organizations (`app/(console)/page.tsx`)
- **Metadata title**: "Organizations".
- **Permission**: no page-level check (relies on the API).
- **Data**:
  - `load<Organization[]>("/organizations")`.
  - Then, in parallel for each org, `load<Tenant[]>("/organizations/{org.id}/tenants")`.
- **Date format**: `dateStyle: "medium"`.

**PageHeader**
- Title `orgs.title` "Organizations".
- Description `orgs.hint` ("Organizations and their tenants on this installation. Members and everything inside a tenant are managed in the tenant console.").
- Action: `CreateDialog` with trigger/title `orgs.new` ("New organization") and submit `orgs.create` ("Create organization"). It calls the action `createOrganization`. Fields:

| Name | Type | Label | Validation | Placeholder | Hint |
|---|---|---|---|---|---|
| `name` | text | `common.name` | required, maxLength 100 | "Acme" | – |
| `slug` | text | `orgs.slug` "Slug" | required, pattern `[a-z0-9-]+`, maxLength 63 | "acme" | `orgs.slugHint` ("lower case letters, digits and -; part of URLs") |

**Organization cards**: one `Card` per organization. There is no empty state for zero organizations (the page then shows only the header).
- `CardTitle`: `{o.name}`, followed by `<code class="text-xs font-normal text-muted-foreground">{o.slug}</code>`.
- `DataTable`:
  - Columns: Name | Slug | Created (`orgs.created`).
  - Rows: `tenant.name` | `<code>{slug}</code>` | `created_at` (medium date).
  - Empty: `orgs.noTenants` ("No tenants yet.").
- Inline `ActionForm` (`flex flex-wrap items-end gap-4`) with submit `orgs.createTenant` ("Create tenant"). It calls the action `createTenant.bind(null, org.id)`. Fields:

| id | Name | Label | Validation | Placeholder |
|---|---|---|---|---|
| `tenant-name-{orgId}` | `name` | `orgs.tenantName` | required, maxLength 100 | "Production" |
| `tenant-slug-{orgId}` | `slug` | `orgs.slug` | required, pattern `[a-z0-9-]+`, maxLength 63 | "prod" |

**Actions** (`app/(console)/actions.ts`). Fields are trimmed. On success they revalidate `/` (layout) and return ok, which shows the toast "Saved". The CreateDialog then closes.
- `createOrganization`: `POST /organizations {name, slug}`.
- `createTenant(org)`: `POST /organizations/{org}/tenants {name, slug}`.
- Tenant rows have no links (the tenant console handles everything inside a tenant).

### 2.2 `/providers` Infrastructure providers (`providers/page.tsx`, `provider-fields.tsx`, `actions.ts`)
- **Metadata title**: "Infrastructure providers".
- **Permission**: `getMe()`. If the user is not `platform_admin`, `notFound()`.
- **Data** (parallel):
  - `load<InfrastructureProvider[]>("/platform/infrastructure/providers")`.
  - `load<PlatformSecret[]>("/platform/secrets")`.
- **Date format**: medium date + short time.
- **Local types** (in `provider-fields.tsx`):
  - `ProviderKind = "proxmox" | "hetzner_cloud" | "docker"`.
  - `InfrastructureProvider {id, name, kind, settings: Record<string,unknown>, has_credentials, credentials_secret_id|null, created_at, updated_at}`.
  - `PlatformSecret {id, name, description, has_value}`.
  - `ProviderCatalog {locations, server_types, images, networks, nodes, storages: {value,label}[]}`.
- **Kind labels**: hetzner_cloud → `providers.hetzner` "Hetzner Cloud". proxmox → "Proxmox VE". Anything else → `providers.docker` "Docker (local socket)".

**PageHeader**
- Title `providers.title` "Infrastructure providers".
- Description `providers.hint`.
- Action: `CreateDialog` with trigger/title `providers.create` ("Add provider") and description `providers.createHint`. It calls the action `createProvider` with submit "Save" and `manualSubmit` (the wizard renders its own buttons). Content: `<ProviderFields secrets />`.

**List**
- **Empty**: `EmptyState icon=CloudIcon title=providers.empty` ("No infrastructure providers configured.").
- Otherwise a `SettingsCard` with one `SettingsRow` per provider (className `gap-4`):
  - label = `provider.name`.
  - description = a flex-wrap line of:
    - `Badge secondary` with the kind label.
    - Credentials text:
      - Docker without a linked secret: `providers.dockerNoSecret` ("No secret required (local socket)").
      - Otherwise: `"{providers.secret}: {secret.name ?? providers.noCredentials}"` ("Credential secret: …" / "No credential secret is linked.").
    - `"{providers.updated}: {updated_at}"`.
  - Right side:
    - `Badge secondary` `secrets.stored` ("Value stored"), shown only if `has_credentials`.
    - Compact `CreateDialog`: trigger `providers.edit` ("Edit provider"), title `"Edit provider: {name}"`, action `updateProvider.bind(null, id)`, `manualSubmit`. Content: `<ProviderFields secrets provider />`.
    - `ActionForm` delete: submit `common.delete`, `confirm=providers.deleteConfirm` ("Delete this provider configuration? Existing infrastructure resources are not deleted."), ghost sm.

**`ProviderFields` wizard** (client)
- **Static data**:
  - Provider cards (`PROVIDERS`), in this order:

    | kind | Logo | Status text |
    |---|---|---|
    | hetzner_cloud | `/providers/hetzner.svg` | `providers.statusAdapter` ("API adapter available · deployment pending") |
    | docker | `/providers/docker.svg` | `providers.statusPlanned` ("Configuration only · runtime pending") |
    | proxmox | `/providers/proxmox.svg` | `providers.statusDeferred` ("Read-only catalog · deployment deferred") |

  - Guided fields per kind (`FIELDS`):

    | Kind | Key | Label (EN) | Placeholder | Catalog options |
    |---|---|---|---|---|
    | hetzner_cloud | `location` | "Default location" | fsn1 | `locations` |
    | | `server_type` | "Default server type" | cx23 | `server_types` |
    | | `image` | "Default image" | ubuntu-24.04 | `images` |
    | | `network_id` | "Network ID" | – | `networks` |
    | docker | `socket_path` | "Socket path" | /var/run/docker.sock | – |
    | | `network` | "Docker network" | – | – |
    | proxmox | `endpoint` | "API endpoint" | https://pve.example:8006 | – |
    | | `node` | "Default node" | – | `nodes` |
    | | `storage` | "Storage" | – | `storages` |

    Each field has a help text `providers.help.<key>`, shown as an `InfoHint` tooltip.
  - Initial settings: docker → `{socket_path: "/var/run/docker.sock"}`, others → `{}`.
- **State**:
  - `kind`: defaults to `provider.kind` or hetzner_cloud.
  - `guided`: the settings object.
  - `json`: pretty JSON (indent 2).
  - `mode` "guided" | "json". For an existing provider it starts as `json` if any settings key is not one of its kind's FIELDS.
  - Also: `jsonError`, `secretId`, `catalog`, `catalogError`, `catalogLoading` (a transition), `stepId`, `name`, `stepError`.
- **Steps**:
  - Kinds other than docker: provider → credentials → settings → review (`providers.stepProvider/stepCredentials/stepSettings/stepReview`: "Provider", "Credentials", "Settings", "Review").
  - Docker skips credentials (3 steps).
  - The steps are registered into the CreateDialog's right TOC rail via `useCreateDialogSteps`. Later steps are disabled; clicking an earlier step goes back and clears the error.
  - Mobile (`lg:hidden`): a `<nav aria-label=providers.setupSteps>` with a 3- or 4-column grid of step buttons. Each shows a top border (primary when active), the number and the label, and is disabled for future steps.
- **Step "provider"**:
  - `TextField name="name"`: label `providers.name`, required, maxLength 100, controlled.
  - `fieldset`:
    - legend `providers.kind` ("Provider type").
    - Hidden `kind` input.
    - `RadioGroup` (`sm:grid-cols-3`) of card labels: logo 28px, `RadioGroupItem` (id `provider-{provider.id|new}-{kind}`), label and status text. The selected card has `border-primary bg-primary/5 ring-2 ring-primary/15`.
    - Below: "About runtimes" (`providers.runtimeLabel`) with an InfoHint (`providers.runtimeHint`, which explains that containerd runs on runner nodes and is not a provider).
  - `selectKind(next)`:
    - Resets settings to the kind's initial settings (`guided`), the JSON, `mode=guided`, the errors and the catalog.
    - Switching to docker clears `secretId` and, if on the credentials step, goes back to the provider step.
- **Step "credentials"** (not docker):
  - If there are no secrets: a muted box with `providers.secretUnavailable` ("Create a secret before adding a provider.") and a primary-styled Link to `/secrets` (`providers.openSecrets` "Open secrets").
  - Otherwise: `SelectField name="credentials_secret_id"`, label `providers.secret` ("Credential secret"), required, controlled.
    - InfoHint: `providers.help.proxmoxSecret` for proxmox (JSON with api_token_id/api_token_secret), otherwise `providers.help.hetznerSecret` (JSON with api_token).
    - Hint `providers.secretHint`.
    - First option is disabled, value "": `providers.noSecret` ("Select a stored secret"). Then one option per secret (`name`).
    - Changing it resets the catalog.
  - Docker sends a hidden `credentials_secret_id=""` instead.
- **Step "settings"**:
  - Header row: "Settings" plus a segmented pair of buttons, "Guided" / "JSON" (sm; secondary when active, else ghost; `aria-pressed`).
  - Switching to JSON serialises `guided`. Switching back parses the JSON; if the result is invalid or not an object it sets `jsonError` and stays.
  - Not docker: an outline sm button with RefreshCwIcon, labelled `providers.loadOptions` "Load choices from provider" (or "Loading choices…"). It is disabled while loading or without a secret, and has an InfoHint `providers.catalogHint`. Clicking runs the server action `loadProviderCatalog(kind, settings, secretId)`, which calls `POST /platform/infrastructure/providers/catalog {kind, settings, credentials_secret_id}`. Without a secret the action returns `providers.noSecret`.
  - `catalogError` is shown as `p role=alert text-destructive`.
  - Guided mode:
    - Hidden input `settings=JSON.stringify(guided)`.
    - A 2-column grid of fields (`name="guided_<key>"`, used only for display). If the catalog has options for a field, it renders a `SelectField`:
      - First option is empty: `providers.chooseOption` ("Select an option").
      - If the current value is not among the options, the current value is added as its own option.
      - Then the catalog options (`label`).
    - Otherwise a `TextField` with a placeholder. An empty value deletes the key. Editing `endpoint` resets the catalog.
  - JSON mode: `TextAreaField name="settings"` (required, rows 8, monospace xs, spellCheck off, `aria-invalid=jsonError`, hint `providers.settingsHint`). Editing it clears the error and the catalog.
  - `jsonError` shows `providers.settingsInvalid` ("Settings must be a valid JSON object."). In guided mode a muted xs `providers.settingsHint` ("Connection metadata only. Do not put credentials here; use a platform secret.") is shown below.
- **Step "review"**: a muted box with:
  - The name (medium).
  - `"{kind label} · {secret name | dockerNoSecret}"`.
  - `providers.reviewHint`.
- **All steps are always mounted** (hidden via a class) except review, so every field submits.
- **Footer** (border-t, justify-between):
  - "Back" (outline), shown when stepIndex > 0.
  - "Continue" (`providers.next`) until the last step; then `SubmitButton` "Save".
  - "Continue" validation:
    - Provider step: an empty name gives `providers.nameRequired` ("Enter a provider name.").
    - Credentials step: no secret gives `providers.noSecret`.
    - Settings step in JSON mode: invalid JSON gives `providers.settingsInvalid`.
- **Actions** (`providers/actions.ts`):
  - `createProvider` / `updateProvider(id)`:
    - Parse `settings` from the form. If it is not a JSON object, return the error `providers.settingsInvalid`.
    - `POST /platform/infrastructure/providers` or `PUT /platform/infrastructure/providers/{id}` with `{name (trimmed), kind, settings, credentials_secret_id: trimmed || null}`.
    - Revalidate `/providers`.
  - `deleteProvider(id)`: `DELETE /platform/infrastructure/providers/{id}`, then revalidate `/providers`.

### 2.3 `/nodes` Nodes (`nodes/page.tsx`, `actions.ts`)
- **Metadata title**: "Nodes".
- **Search params**: `q`, `tab`, `page`.
  - `tab=pki` redirects to `/pki` (legacy).
  - `tab` ∈ {`nodes`, `setup-keys`}, default `nodes`.
- **Permission**: platform_admin, else `notFound()`.
- **Data** (parallel):
  - `load<Node[]>("/nodes")`.
  - `load<{signing_key, version}>("/sync")`.
  - `load<SetupKey[]>("/setup-keys")`.
- **Date format**: short date + medium time.
- **Role labels**: gateway/edge/runner/storage/database → `nodes.role*` ("Gateway", "Edge", "Runner", "Storage", "Database").

**PageHeader**
- Title `nodes.title` "Nodes".
- Description `nodes.pageHint`.
- Action: `CreateDialog` with trigger/title `nodes.new` ("New node"), description `nodes.newHint`, submit `nodes.register` ("Register node"). It calls the action `registerNode`. Fields:

| Name | Type | Label | Default | Validation | Placeholder | Hint |
|---|---|---|---|---|---|---|
| `name` | text | Name | – | required, pattern `[a-z0-9-]{1,63}` | "gw-eu-1" | – |
| `role` | `SelectField` | Role | gateway | options gateway, edge, runner, storage, database | – | – |
| `region` | text | `nodes.region` "Region" | – | optional, pattern `[a-z0-9-]{1,63}` | "eu-1" | `nodes.regionHint` |

  - Result: the one-time secret `"token: <token>\nsigning_key: <signing_key>"`. The dialog stays open and shows the secret.

**Tabs**: `UrlTabs key={tab} defaultValue={tab}` with triggers "Nodes" (`nodes.tabNodes`) and "Setup keys" (`nodes.tabSetupKeys`). The open tab is kept in `?tab=` via replaceState.

**Tab "nodes"** (flex col, gap-6, pt-4)
1. `SettingsSection` titled "Nodes", with description `nodes.hint`:
   - `SearchBar` (`?q=`) with placeholder `search.table` ("Search…") and reload label "Reload". It filters with `matches(q, name, role, region)`.
   - `PagedTable` (`?page=`, keeping `q` and `tab`). Empty: `nodes.empty` ("No nodes registered."). Columns:

     | Column | Content |
     |---|---|
     | Name | name (font-medium) |
     | Role | role label |
     | Region | region or "–" |
     | Version | `reported_version` or "–" |
     | Status | badge, see below |
     | Last seen | `last_seen_at` formatted, or `nodes.never` ("never") |
     | (actions) | right-aligned buttons, see below |

   - Status badge, first match wins:
     1. `!approved`: outline "awaiting approval".
     2. `rotate_requested`: secondary "rotating".
     3. `report_ok === false`: destructive "rejected", with `title=report_error`.
     4. `(reported_version ?? 0) >= sync.version && sync.version > 0`: default (info) "in sync".
     5. Otherwise: secondary "behind".
   - Action buttons (right-aligned, gap-1):
     - If not approved: `ActionForm approveNode(id)` "Approve" (sm). Success toast "Node approved".
     - If approved: `ActionForm rotateNode(id)` "Rotate credentials" (ghost sm). Confirm `nodes.rotateConfirm` ("The node gets a new token and new certificates within a minute."). Success toast "Rotation requested".
     - Always: `ActionForm removeNode(id)` "Delete" (ghost sm), with **no confirm**.
2. `SettingsSection` titled `nodes.signingKey` ("Signing key (sync.signing_key)"), with description `nodes.signingKeyHint`: a `SecretValue` showing `sync.signing_key` with a copy button.

**Tab "setup-keys"**: a `SettingsSection` titled "Setup keys" with description `setupKeys.hint`.
- Section action: `CreateDialog` with trigger/title `setupKeys.new` ("New setup key"), description `setupKeys.newHint`, submit `setupKeys.create` ("Create setup key"). It calls the action `createSetupKey`. Fields:

  | Name | Type | Label | Default | Validation | Placeholder | Hint |
  |---|---|---|---|---|---|---|
  | `name` | text | Name | – | required, maxLength 100 | "eu-1 gateways" | – |
  | `role` | select | Role | gateway | same options as nodes | – | – |
  | `region` | text | Region | – | optional, pattern `[a-z0-9-]{1,63}` | – | regionHint |
  | `ttl_hours` | `FormSlider` (Kumo) | `setupKeys.ttl` "Valid for (hours)" (visible label) | 24 | 1–720 | – | – |
  | `max_uses` | number | `setupKeys.maxUses` "Uses" | 1 | required, 1–1000 | – | `setupKeys.maxUsesHint` |
  | `requires_approval` | `CheckboxField` | `setupKeys.approval` ("New nodes wait for approval (four-eyes principle)") | – | – | – | – |

  - Result: the one-time secret (the key).
- `DataTable` (not paged). Empty: `setupKeys.empty`. Columns:

  | Column | Content |
  |---|---|
  | Name | name (medium) |
  | Role | role label |
  | Region | region or "–" |
  | Used | `"{uses} / {max_uses}"` |
  | Expires | `expires_at` formatted |
  | State | badges, see below |
  | (action) | Revoke button, or "" when not active |

  - State badges: state active → secondary "active". expired / used up / revoked → outline "expired" / "used up" / "revoked". In addition, an outline "with approval" badge if `requires_approval`.
  - Action: only for active keys, `ActionForm revokeSetupKey(id)` "Revoke" (ghost sm) with confirm `setupKeys.revokeConfirm`.

**Actions** (all revalidate `/nodes`):
- `registerNode`: `POST /nodes {name (trimmed), role, region: trimmed || null}` → `{node, token, signing_key}`.
- `createSetupKey`: `POST /setup-keys {name, role, region|null, ttl_hours: Number (default 24), max_uses: Number (default 1), requires_approval: ==="on"}` → `{secret}`.
- `revokeSetupKey(id)`: `DELETE /setup-keys/{id}`.
- `approveNode(id)`: `POST /nodes/{id}/approve`.
- `rotateNode(id)`: `POST /nodes/{id}/rotate`.
- `removeNode(id)`: `DELETE /nodes/{id}`.

### 2.4 `/pki` Certificate authority (`pki/page.tsx`, `actions.ts`)
- **Metadata title**: "PKI".
- **Permission**: platform_admin, else `notFound()`.
- **Data**: `load<PkiInfo>("/pki")` → `{configured, acme, authorities[{id, parent_id, subject, not_after, key_online, offline_crl_next_update, pem}]}`. `acme` and `pem` are not displayed.
- **Date format**: short date + medium time. `root = authorities.find(id === "root")`.

**PageHeader**
- Title `pki.title` "Certificate authority".
- Description `pki.hint`.
- Action: if `configured && authorities.length === 0`, an `ActionForm setupPki` with submit `pki.setup` ("Set up certificate authority").

**Body**
- If `!configured`: a muted paragraph `pki.notConfigured` ("No [pki] section in control.toml: the PKI is disabled.").
- If there are authorities: a `DataTable`. Columns:

  | Column | Content |
  |---|---|
  | "CA" | `<code>{id}</code>` |
  | "Subject" | subject (text-xs) |
  | Expires (`certs.expires`) | `not_after` formatted |
  | (key) | badge: secondary "key online" or outline "key offline" |
  | (CRL) | `"root CRL valid until {date}"` if `offline_crl_next_update`, else "" |

  The "CA" and "Subject" headers are literal (not translated).
- If the root key is online: `ActionForm takeRootOffline` (grid, max-w-2xl, gap-4) with submit `pki.offline` ("Export and take offline").
  - Heading `pki.offlineTitle` with hint `pki.offlineHint`.
  - Fields:

    | Name | Type | Label | Validation |
    |---|---|---|---|
    | `password` | password | `pki.password` | autoComplete new-password, minLength 12, required |
    | `password_repeat` | password | `pki.passwordRepeat` | same as above |
    | `confirm` | `CheckboxField` | `pki.offlineConfirm` | required |

  - Result: a one-time **download** `opngw-root-ca.p12` (`application/x-pkcs12`). The page deliberately does not revalidate, so the download stays visible.
- If the root key is offline: `ActionForm bringRootOnline` with submit `pki.online` ("Import root key").
  - Heading `pki.onlineTitle` with hint `pki.onlineHint`.
  - Fields:

    | id / Name | Type | Label | Validation |
    |---|---|---|---|
    | id `root-file`, `file` | file, accept `.p12,.pfx,application/x-pkcs12` | `pki.file` | required |
    | `password` | password | `pki.password` | autoComplete current-password, required |

**Actions**:
- `setupPki`: `POST /pki/setup`, then revalidate `/` (layout).
- `takeRootOffline`:
  - Passwords that differ return `pki.passwordMismatch`. A missing confirmation returns `pki.confirmRequired`.
  - `POST /pki/ca/root/offline {password}` → `{pkcs12_base64}`, returned as the download.
- `bringRootOnline`:
  - A missing or empty file returns the error text `pki.file`.
  - Reads the file as base64 and calls `POST /pki/ca/root/online {pkcs12_base64, password}`, then revalidates `/pki`.

### 2.5 `/secrets` Secret management (`secrets/page.tsx`, `actions.ts`)
- **Metadata title**: "Secret management".
- **Permission**: platform_admin, else `notFound()`. Every action also re-checks it via `requirePlatformAdmin()`, which returns the error "Platform administrator access required." (hardcoded English).
- **Data**: `load<PlatformSecret[]>("/platform/secrets")` (`{id, name, description, has_value, created_at, updated_at}`).
- **Date format**: medium date + short time.

**PageHeader**
- Title `secrets.title` "Secret management".
- Description `secrets.hint`.
- Action: `CreateDialog` with trigger/title `secrets.create` ("Add secret"), description `secrets.createHint`, submit "Save". It calls the action `createSecret`. Fields:

| Name | Type | Label | Validation | Other |
|---|---|---|---|---|
| `name` | text | `secrets.name` | required, maxLength 100, autoComplete off | placeholder "hetzner-cloud-api" |
| `description` | textarea | `secrets.description` | maxLength 500, rows 2 | placeholder = its own label |
| `value` | textarea | `secrets.value` "Secret value" | required, maxLength 65536, rows 5, autoComplete new-password | monospace, spellCheck off, hint `secrets.valueHint` |

**Body**
- An `Alert variant="info"` with LockKeyholeIcon and `secrets.valueHint` ("Shown only while entering. The value is write-only after saving.").
- **Empty**: `EmptyState icon=KeyRoundIcon title=secrets.empty` ("No secrets stored yet.").
- Otherwise a `SettingsCard` with one `SettingsRow` per secret:
  - label = name.
  - description = `description || secrets.title`, followed by `"{secrets.updated}: {updated_at}"`.
  - Right side:
    - `Badge secondary` "Value stored".
    - Replace: an icon-only `CreateDialog` (PencilIcon), trigger `secrets.replace` ("Replace value"), title `"Replace value: {name}"`, description `secrets.replaceHint`, action `replaceSecret.bind(id)`. Field: `value` textarea, same as in create.
    - Delete: `ActionForm deleteSecret(id)` with an icon submit (Trash2Icon plus sr-only "Delete"), `confirm=secrets.deleteConfirm`, `confirmSubmit="Delete"`, outline `icon-sm`.

**Actions** (all revalidate `/secrets`):
- `createSecret`: `POST /platform/secrets {name (trimmed), description (trimmed), value (raw)}`.
- `replaceSecret(id)`: `PUT /platform/secrets/{id} {value}`.
- `deleteSecret(id)`: `DELETE /platform/secrets/{id}`.

### 2.6 `/github` GitHub App (`github/page.tsx`, `actions.ts`; plus route `/github/created`)
- **Metadata title**: "GitHub".
- **Search param**: `code`.
- **Permission**: platform_admin, else `notFound()`. Actions also check it with `requirePlatformAdmin()`.
- **Data**:
  - `load<GitHubApp>("/platform/github")` → `{configured, app_id, slug, html_url, created_at}`.
  - If `!configured && !code`, also `control<{url, manifest}>("/platform/github/manifest", POST)`. This is a POST during render, not `load()`.
- **Date format**: medium date.
- **PageHeader**: title `github.title` "GitHub", description `github.hint`. No actions.

**Three states**, each a `SettingsCard`:
1. **Configured**:
   - Row "App" (`github.app`), description = slug. Its control is an outline Button rendered as `<a href={html_url}>` labelled `github.open` ("Open on GitHub"), shown if `html_url` is set.
   - Row "Connected" (`github.created`), description = `created_at` (medium date). Its control is `ActionForm deleteGitHubApp` "Disconnect" (outline) with confirm `github.disconnectConfirm`.
2. **Returned with `?code`**: row `github.finish` ("Finish the setup"), description `github.finishHint`. Its control is `ActionForm finishGitHubApp.bind(code)` with submit `github.finishButton` ("Finish").
3. **Not configured**: row `github.create` ("Create the GitHub App"), description `github.createHint`. Its control is a plain `<form method="post" action={form.url}>` with hidden `manifest` and a submit Button `github.createButton` ("Create on GitHub"). This posts to github.com, which the CSP `form-action` allows.

**Actions**:
- `finishGitHubApp(code)`: `POST /platform/github/conversion {code}`, revalidate `/github`, then `redirect("/github")`. The redirect drops `?code`.
- `deleteGitHubApp`: `DELETE /platform/github`, then revalidate `/github`.

**Route `GET /github/created`** (`app/github/created/route.ts`)
- GitHub's return URL after creating the app.
- If `code` matches `^[0-9A-Za-z]{1,100}$`, the target is `/github?code=…`; otherwise `/github`.
- It responds with a tiny HTML page: `<meta http-equiv="refresh" content="0;url=…">` plus a "Continue" link. Headers: `no-store`, `no-referrer`.
- The page is needed because a SameSite=Strict cookie is not sent on cross-site navigation.

### 2.7 `/updates` Updates (`updates/page.tsx`, `actions.ts`)
- **Metadata title**: "Updates".
- **Permission**: no page-level check.
- **Data**: `load<Updates>("/platform/updates")` → `{available, current, channel, latest: Release|null, update_available, releases[], job: UpdateJob|null, checked_at, error}`.
- **Date format**: medium date + short time.

**Header**: PageHeader with title `updates.title` and description `updates.hint`.
- Action, if `available`: `ActionForm checkNow` with submit RefreshCwIcon + "Check now", pendingLabel "Checking…", success toast "Releases checked", outline.

**Not available**: header plus `EmptyState icon=ArrowUpCircleIcon title=updates.notAvailable description=updates.notAvailableHint`. Nothing else is shown.

**Available**:
- `running = job.state ∈ {running, pending}`. While running, the page renders `<meta httpEquiv="refresh" content="5">` and reloads every 5 s without JS.
- If `updates.error`: a destructive Alert `updates.githubError` ("The list of releases could not be loaded: {error}").
- Layout: `DetailLayout` (a main column plus a 20rem right rail on xl).

**Rail**: `Panel` titled `updates.installation` ("Installation"):
- `SummaryRow` "Installed version": `<code>{current}</code>`.
- `SummaryRow` "Channel": the channel name (`updates.channel.final` "Final" / `.beta` "Beta").
- `SummaryRow` "Checked": `checked_at`, shown if set.
- Footer box (border-t, p-4):
  - `ChannelSwitch`, a segmented control in the Kumo-recessed style.
    - The current channel, and every channel while `running`, renders as a static span (the current one is highlighted with `aria-current`).
    - The other channel is an `ActionForm setChannel(channel)` (ghost sm, no success toast).
  - Muted xs `updates.channelHint` below it.

**Main column, in order**:
1. **Job panel**, if `job`:
   - Title: `"{updates.job} {job.version}"` ("Update 1.2.3").
   - Chip: `StatusPill`. Tone by state: pending/running → warning, succeeded → success, failed → danger. Text `updates.state.<state>` ("Waiting for the updater" / "Running" / "Installed" / "Failed").
   - Rows:
     - Started (if `started_at`).
     - Finished (if `finished_at`).
     - `message` paragraph (destructive text if the job failed).
     - While running, a muted `updates.runningHint`.
     - `log` in a `<pre>` (max-h-96, scroll, mono xs, pre-wrap, muted bg).
   - `requested_by` and `requested_at` are not shown.
2. **If `latest && update_available`**: a `Panel` titled "Update available", with chip `Badge warning` "Beta" if the release is a prerelease.
   - Body:
     - `latest.name || latest.version` (text-lg semibold).
     - "Published {date}".
     - On the right, if not running: `ActionForm startUpdate(latest.version)` with submit `updates.install` ("Update to {version}") and confirm `updates.installConfirm`.
     - Below: the `Notes` block. The Markdown is shown as plain pre-wrap text in a bordered muted box (max-h-[28rem], scroll). If the notes are empty: `updates.noNotes`.
   - **Otherwise**: `EmptyState ArrowUpCircleIcon` titled "opngw is up to date", with description `updates.upToDateHint {version: current, channel: channelName}`.
3. **Releases panel**, if `releases.length`: a divided list. Each row has:
   - `<code>{version}</code>`.
   - `Badge warning` "Beta" if the release is a prerelease.
   - `Badge success` "Installed" if its version equals the current one.
   - The published date, right-aligned and muted.
   - An external-link icon `<a target=_blank rel=noreferrer aria-label="On GitHub">` to `release.url`.

**Actions** (all revalidate `/updates`):
- `setChannel(channel)`: `PUT /platform/updates/channel {channel}`.
- `checkNow`: `POST /platform/updates/check`.
- `startUpdate(version)`: `POST /platform/updates {version}`.

### 2.8 `/admins` Platform administrators (`admins/page.tsx`, `actions.ts`)
- **Metadata title**: "Administrators".
- **Search params**: `q`, `page`, `protocol`, `accounts`. If `protocol` or `accounts` is present, it redirects to `/sso?…` with those params (legacy location of the SSO page).
- **Permission**: platform_admin, else `notFound()`. `isSuper = me.user.super_admin` gates the mutations.
- **Data**: `load<{user: User}[]>("/platform/admins")`.

**PageHeader**
- Title `admins.title` "Platform administrators".
- Description `admins.hint`.
- Action, super admin only: `CreateDialog` with trigger/title/submit `admins.grant` ("Add platform admin"). It calls the action `grantPlatformAdmin`. Field: `email` (email, required, hint `admins.grantHint` "an existing account").

**Body**
- `SearchBar` (`?q=`) filtering by email and display_name.
- `PagedTable` (`?page=`, keeping `q`). Empty: "–". Columns:

  | Column | Content |
  |---|---|
  | Name | display_name (medium) |
  | E-mail | email |
  | Role | badge: default (info) "Super admin" if `super_admin`, else secondary "Platform admin" |
  | (actions) | shown only if the viewer is super admin and the target is not super admin |

- Actions:
  - `ActionForm transferSuperAdmin(id)` "Make super admin" (outline sm). Confirm `admins.transferConfirm` with `{name}` replaced by `display_name` (via `.replace`).
  - `ActionForm revokePlatformAdmin(id)` "Remove" (ghost sm), with **no confirm**.

**Actions** (all revalidate `/` layout):
- `grantPlatformAdmin`: `POST /platform/admins {email (trimmed)}`.
- `revokePlatformAdmin(user)`: `DELETE /platform/admins/{user}`.
- `transferSuperAdmin(user)`: `POST /platform/super-admin {user_id}`.

### 2.9 `/sso` Platform SSO (`sso/page.tsx`; `components/idp-form.tsx`, `components/sso-members.tsx`, `lib/sso-actions.ts`)
- **Metadata title**: "Platform SSO".
- **Search params**:
  - `protocol` (`oidc`|`saml`): the protocol tab of the form.
  - `accounts`: the page number of the members table.
- **Permission**: platform_admin, else `notFound()`.
- **Data** (parallel):
  - `load<IdpView>("/platform/idp")` → `{idp: IdentityProvider|null, redirect_uri, saml: {entity_id, acs_url, metadata}, certificates[{subject, fingerprint, not_after}]}`.
  - `load<{user}[]>("/platform/admins")`.
- **Layout**:
  1. PageHeader with title `sso.platformTitle` ("Single sign-on for platform admins") and description `sso.platformHint`.
  2. `IdpForm view save={saveIdp.bind("/platform")} remove={deleteIdp.bind("/platform")} protocol`. `groups` is **not** set, so there are no group fields on the platform.
  3. If an IdP is connected: `SsoMembers base="/platform" idp users={admins.map(a=>a.user)} page={accounts}`.

**IdpForm** (server component; bordered card, p-4/sm:p-6)
- **Protocol switch**: a segmented control (Kumo recessed style, `role=group aria-label="Protocol"`) with two `Link`s, `?protocol=oidc` "OpenID Connect" and `?protocol=saml` "SAML 2.0". The active one has `aria-current="true"`.
  - Active protocol = the `protocol` param, else the saved protocol, else oidc.
  - Note: the link drops the other query params.
- **Info block**:
  - SAML: a `<dl>` with:
    - "Entity ID of opngw (audience)": `<code select-all>{saml.entity_id}`.
    - "Assertion consumer service URL (POST)": `{saml.acs_url}`.
    - A link "Download metadata of opngw", downloading `opngw-saml-metadata.xml` via the data URL `data:application/samlmetadata+xml;charset=utf-8,<encoded>`.
  - OIDC: "Redirect URI to register at the identity provider: `<code>{redirect_uri}`".
- **ActionForm** (`key=protocol`, grid, gap-4). Submit: "Save" if an IdP exists, else `sso.connect` ("Connect identity provider").
  - Hidden `protocol`.
  - `name`: label Name, required, maxLength 64, default `idp.name`, placeholder "Entra ID".
  - SAML fields:

    | Name | Type | Label | Validation | Default | Shown |
    |---|---|---|---|---|---|
    | `saml_metadata` | textarea | `sso.metadata` | required only when no SAML config is saved; rows 6 | – | always |
    | `entity_id` | text | `sso.entityId` | required | saved | only with a saved SAML config |
    | `sso_url` | url | `sso.ssoUrl` | required | saved | only with a saved SAML config |
    | `certificates` | textarea | `sso.certificates` ("Signing certificates, separated by blank lines") | required, rows 4 | saved certs, each base64 wrapped at 64 characters, joined by blank lines | only with a saved SAML config |
    | `email_attribute` | text | `sso.emailAttribute` | required, maxLength 256 | "email" | always |
    | `name_attribute` | text | `sso.nameAttribute` | required, maxLength 256 | "displayName" | always |
    | `groups_attribute` | text | – | – | "groups" | only if `groups` (not on the platform) |

    - `saml_metadata`: monospace xs, fixed sizing, spellCheck off. Hint `sso.metadataKept` if a SAML config is saved, else `sso.metadataHint`.
    - `certificates` hint: `"{subject} – valid until {medium date} – SHA-256 {first 16 hex}…"`, joined by "; ".
    - `email_attribute` hint: `sso.emailAttributeHint`.
  - OIDC fields:

    | Name | Type | Label | Validation | Default | Placeholder / hint |
    |---|---|---|---|---|---|
    | `issuer` | url | `sso.issuer` | required | saved | placeholder `https://login.microsoftonline.com/<tenant-id>/v2.0`; hint `sso.issuerHint` |
    | `client_id` | text | `sso.clientId` | required | saved | – |
    | `client_secret` | password, autoComplete new-password | `sso.clientSecret` | – | – | hint `sso.secretKept` if `has_secret`, else `sso.secretOptional` |
    | `scopes` | text | `sso.scopes` | – | saved joined by space, else "openid email profile" | hint `sso.scopesHint` |
    | `groups_claim` | text | – | – | "groups" | only if `groups` |

  - `enforce_new`: CheckboxField, label `sso.enforceNew`, default `idp.enforce_new`.
- **If an IdP exists**: a separate `ActionForm deleteIdp` "Disconnect" (ghost sm) with confirm `sso.disconnectConfirm`.

**SsoMembers** (server component), a section labelled `sso.members` ("Accounts", h2 text-lg)
- Header action: `ActionForm bindAll(base)` "Enforce for all" (outline sm) with confirm `sso.enforceAllConfirm`.
  - If the API returns conflicts, the action returns the one-time `secret` "Already bound to another identity provider: a, b" (hardcoded English), shown in the copy box.
- `PagedTable` with page param name `accounts`. Empty: "–". Columns:

  | Column | Content |
  |---|---|
  | Name | display_name (medium) |
  | E-mail | email |
  | Sign-in (`sso.signIn`) | status badge, see below |
  | (action) | see below |

- Status badge:
  - `super_admin`: outline "super admin – never forced".
  - `sso_idp_id === idp.id`: default "single sign-on".
  - Another `sso_idp_id`: destructive "other identity provider".
  - Otherwise: secondary "passkey".
- Action:
  - super admin: none.
  - Bound to this IdP: `unbindUser` "Release" (ghost sm).
  - Bound to another IdP: none.
  - Not bound: `bindUser` "Enforce" (ghost sm).

**Actions** (`lib/sso-actions.ts`; `base` = `/platform` here, or `/tenants/<id>` in the tenant console; all revalidate `/` layout):
- `saveIdp(base)`: `PUT {base}/idp`. The body:
  - `name`.
  - `config` for SAML: `{protocol:"saml", entity_id?, sso_url?, certificates: split on blank lines and trimmed, email_attribute?, name_attribute?, groups_attribute?}`.
  - `config` for OIDC: `{protocol:"oidc", issuer, client_id, scopes: split on whitespace, groups_claim?}`.
  - `saml_metadata` (SAML only, if not empty).
  - `client_secret`: "" for SAML; for OIDC the value, or undefined when empty.
  - `enforce_new: ==="on"`.
  - Optional fields are sent as undefined when empty.
- `deleteIdp(base)`: `DELETE {base}/idp`.
- `bindAll(base)`: `POST {base}/idp/bind {all:true}` → `{bound, conflicts[]}`.
- `bindUser(base, user)`: `POST {base}/idp/bind {user_id}`.
- `unbindUser(base, user)`: `DELETE {base}/idp/bindings/{user}`.

### 2.10 `/audit` Audit log (`audit/page.tsx`, `actions.ts`)
- **Metadata title**: "Audit log".
- **Permission**: no page-level check.
- **Data**: `load<AuditVerification>("/audit/verify")` → `{ok, broken_at_seq, records, checkpoints, problem, last_checkpoint{seq, at}|null, public_key}`. The chain is verified on every visit.
- **Date format**: medium date + short time.
- **PageHeader**: title "Audit log", description `audit.hint`.
  - Action: `ActionForm exportAudit` "Export (JSON Lines)" (outline, no success toast). Its result is the one-time download `opngw-audit.jsonl` (`application/x-ndjson`).
- **Integrity section**: `SettingsSection` titled `audit.integrity` ("Integrity"). Its action is a badge: success "intact" if `ok`, else destructive "broken".
  - Card (p-4, text-sm):
    - `problem`, if any, in destructive text.
    - `<dl>` (2-column grid, tabular numbers):
      - "Records": `records`.
      - "Signed checkpoints": `checkpoints`.
      - "Newest checkpoint": `"#{seq} · {date}"` or "–".
    - Muted `audit.verifyHint`.
    - `<code select-all>{public_key}` (muted bg, break-all).
  - `broken_at_seq` is not shown separately.
- There is no list of audit records in this console.
- **Action**: `exportAudit` calls `controlText("/audit/export")` and returns it base64-encoded as the download.

### 2.11 `/privacy` Data subject requests (`privacy/page.tsx`, `actions.ts`)
- **Metadata title**: "Data subject requests".
- **Permission**: none on the page.
- **Data**: none.
- **PageHeader**: title "Data subject requests", description `privacy.hint`.
- **Two-column grid** (lg):
  1. `SettingsSection` "Export an account". Card:
     - Muted `privacy.exportHint`.
     - `ActionForm exportAccount`: submit "Download" (outline, no toast). Field id `export-email`, name `email` (email, required).
     - Result: the download `opngw-account-{email}.json` (`application/json`, pretty-printed).
  2. `SettingsSection` "Erase an account". Card:
     - Muted `privacy.eraseHint`.
     - `ActionForm eraseAccount`: submit "Erase account" (variant **destructive**), confirm `privacy.eraseConfirm`, success toast "Account erased". Field id `erase-email`, name `email` (email, required).
- **Actions**: the email is trimmed and lower-cased.
  - `exportAccount`: `GET /platform/users/export?email=<enc>`.
  - `eraseAccount`: `POST /platform/users/erase {email}`.
  - Neither revalidates.

### 2.12 `/settings` Account settings (`settings/page.tsx`, `actions.ts`)
- **Metadata title**: "Settings".
- **Permission**: any signed-in user.
- **Data** (parallel):
  - `load<PasskeyInfo[]>("/me/passkeys")` (`{id, name, created_at, last_used_at|null}`).
  - `load<{remaining}>("/me/recovery-codes")`.
  - `load<SessionInfo[]>("/account/sessions")` (`{id, created_at, last_seen_at, expires_at, persistent, current}`).
- **Date formats**: `dateTime` = medium date + short time; `date` = medium date.
- **PageHeader**: title "Settings", nothing else.

**Sections**
1. **"Passkeys"** (card p-4):
   - `DataTable`. Empty: "–". Columns:

     | Column | Content |
     |---|---|
     | Label (`settings.passkeyName`) | name |
     | Last used | `last_used_at` (medium date) or "never" |
     | (action) | `ActionForm removePasskey(id)` "Delete" (ghost sm, no confirm), only if there is more than one passkey |

   - Below (max-w-sm): `PasskeyForm mode="create" start=passkeyStart finish=passkeyFinish submit="Add passkey"`. Field `name`: label "Label", required, maxLength 100, placeholder "MacBook".
2. **"Active sessions"** (card):
   - Muted `sessions.hint`.
   - `DataTable`. Empty: "–". Columns:

     | Column | Content |
     |---|---|
     | Started | `created_at` (dateTime) |
     | Last activity | `last_seen_at` (dateTime) |
     | Expires | `expires_at` (dateTime) |
     | Type | "stay signed in" or "temporary", plus `Badge secondary` "this device" if current |
     | (action) | not current: `ActionForm revokeSession(id)` "Sign out" (ghost sm) |

3. **"Recovery codes"** (card):
   - Muted `recovery.hint`.
   - "Unused codes: {count}" (medium).
   - `ActionForm generateRecoveryCodes` "Generate new codes" (outline, no confirm). Its result is a one-time secret: the codes joined by newlines.

**Actions** (revalidate `/` layout unless noted):
- `passkeyStart(formData)`: `POST /me/passkeys/start {name}` → Ceremony. Returns `{ok, ceremony}` or `{ok:false, error}`.
- `passkeyFinish(ceremonyId, credential)`: `POST /me/passkeys/finish {ceremony_id, credential}`.
- `removePasskey(id)`: `DELETE /me/passkeys/{id}`.
- `generateRecoveryCodes`: `POST /me/recovery-codes` → `{codes[]}`. Revalidates `/settings`.
- `revokeSession(id)`: `DELETE /account/sessions/{id}`.

### 2.13 `/login` Sign in (`app/(auth)/login/page.tsx`, `app/(auth)/actions.ts`)
- **Metadata title**: "Sign in".
- **Search params**: `error`, `next` (validated by `safeNext`).
- **Data**: `control<{required}>("/setup")`. Errors count as not required. If setup is required, it redirects to `/setup`.
- **Layout**: a transparent card (custom spacing). Header:
  - The wordmark `/brand/opngw-black.png` (dark: `-white.png`), 22px tall.
  - h1 `auth.signInTitle` ("Sign in", 1.25rem semibold).
  - Description `auth.signInHint` ("Sign in with your passkey.").
- If `error === "sso"`: `p role=alert text-destructive` `sso.failed`.
- **Main form**: `PasskeyForm mode="get" start=loginStart finish=loginFinish.bind(null, next)`.
  - Submit: KeyRoundIcon + `auth.continue` ("Continue with passkey"). Submit buttons are h-10, left-aligned.
  - Hidden `next`, if present.
  - `email`: email, label "E-mail", autoComplete `username webauthn`, h-10, required, autoFocus.
  - `stay_signed_in`: CheckboxField `auth.staySignedIn` ("Stay signed in on this device (30 days)"), **defaultChecked**.
- **Recovery code**: a `<details>` with a centered summary "Sign in with a recovery code" and a rotating chevron. Inside, a muted rounded box with `ActionForm recoveryLogin` (submit "Sign in with code", outline):

  | id | Name | Type | Label | Other |
  |---|---|---|---|---|
  | `recovery-email` | `email` | email | E-mail | autoComplete username, required |
  | `recovery-code` | `code` | text | "Recovery code" | autoComplete one-time-code, required, placeholder `XXXX-XXXX-XXXX-XXXX` |
  | `recovery-stay` | `stay_signed_in` | checkbox | – | not checked by default |

- **Link** (xs muted, underline) to `/login/passkey`: `sso.fallbackLink`.
- **Actions**:
  - `loginStart(formData)` = `login(fd, fallback=false)`: `POST /auth/login/start {email, fallback, stay_signed_in: ==="on"}`. The response is either:
    - `{method:"passkey", ceremony_id, options}` → returns the ceremony; or
    - `{method:"sso", redirect, state}` → `bindSso(state)` (cookie), `rememberNext(safeNext(next))` (cookie), then returns `{ok, redirect}`. The client then does `window.location.assign(redirect)`.
  - `loginFinish(next, ceremonyId, credential)`: `controlSignIn("/auth/login/finish", {ceremony_id, credential})` relays the session cookie, then `redirect(next ?? "/")`.
  - `recoveryLogin`: `controlSignIn("/auth/recovery", {email, code, stay_signed_in})`, then `redirect("/settings")`.

### 2.14 `/login/passkey` Passkey fallback (`app/(auth)/login/passkey/page.tsx`)
- **Metadata title**: "Sign in with a passkey". This is the break-glass path for platform admins bound to an unavailable IdP.
- **Card**: `CardTitle` with KeyRoundIcon + `sso.fallbackTitle`, and `CardDescription` `sso.fallbackHint` ("… Every use is audited.").
- `PasskeyForm mode="get" start=loginStartFallback finish=loginFinish.bind(null, null) submit="Continue with passkey"`. Fields:
  - `email` (email, autoComplete `username webauthn`, required, autoFocus).
  - `stay_signed_in` checkbox, **not** checked by default.
- `loginStartFallback` is `login(fd, fallback=true)`.

### 2.15 `/setup` First-run setup (`app/(auth)/setup/page.tsx`)
- **Metadata title**: "Setup".
- **Search param**: `token` (string only).
- **Data**: `control<{required}>("/setup")`. Errors propagate. If setup is not required, it redirects to `/login`.
- **Layout**: transparent card with an sr-only h1 `setup.title`, `OpngwLogo md`, and the description `setup.hint`.
- `PasskeyForm mode="create" start=setupStart finish=setupFinish submit="Create administrator with passkey"`. Fields (all required, in order):

  | Name | Type | Label | autoComplete | Default |
  |---|---|---|---|---|
  | `token` | password | "Setup token" | off | `?token` |
  | `email` | email | E-mail | username | – |
  | `display_name` | text | "Your name" | name | – |
  | `organization_name` | text | "Organization" | organization | – |

- **Actions**:
  - `setupStart`: `POST /setup/start {token, email, display_name, organization_name}` → Ceremony.
  - `setupFinish`: `controlSignIn("/setup/finish", {ceremony_id, credential})`, then `redirect("/")`.

### 2.16 `/app/authorize` Mobile app sign-in (`app/(auth)/app/authorize/page.tsx`, `params.ts`)
- **Metadata title**: "Sign in to the app" (ADR-0078). It is opened by the mobile app in the system authentication browser.
- **Validation** (`appRequest(query)`):
  - `redirect_uri` must be exactly `opngw://auth`.
  - `code_challenge_method` must be `S256`.
  - `code_challenge` must match `^[A-Za-z0-9_-]{43}$`.
  - `state` must be 1–512 characters.
  - `name` is trimmed and cut to 100 characters, default "opngw app".
- **Invalid request**: a Card with title `appAuth.invalidTitle` ("Invalid request") and description `appAuth.invalid`.
- **Session**: `control<Me>("/me")`. A 401 counts as no session and redirects to `/login?next=<encodeURIComponent("/app/authorize?" + string params)>`. Other errors are thrown.
- **Layout**:
  - SmartphoneIcon (size-7, muted).
  - h1 `appAuth.title` ("Connect the opngw app").
  - Description `appAuth.question {name, email}`.
  - A plain `<form method="post" action="/app/authorize/decide">` with hidden fields `redirect_uri=opngw://auth`, `code_challenge`, `code_challenge_method=S256`, `state` and `name`, and two submit buttons named `decision`:
    - value `allow`: "Allow" (primary, h-10, full width).
    - value `deny`: "Deny" (outline).
  - Muted xs `appAuth.hint` below.

**Route `POST /app/authorize/decide`** (`decide/route.ts`)
- `fromConsole(request)`: `Sec-Fetch-Site` must be `same-origin`; if that header is absent, `Origin` must equal `PUBLIC_ORIGIN`. Otherwise it returns 403 "forbidden".
- It re-validates the form with `appRequest`. If invalid, it returns 400 "invalid request".
- `allow`: `POST /me/app-logins/authorize {code_challenge, name}` → `{code}`.
  - Success: location `opngw://auth?code=…&state=…`.
  - Failure: `?error=server_error&state=…`.
- `deny`: `?error=access_denied&state=…`.
- The response is an HTML meta-refresh page with an "Open the app" link (headers no-store and no-referrer), not a redirect, because CSP `form-action 'self'` would block the redirect.

### 2.17 Route `GET /auth/sso/callback` (`app/auth/sso/callback/route.ts`)
- OIDC return. It reads `state` and `code` and calls `takeSsoBinding()`, which reads and deletes the SSO cookie.
- If both are present: `controlSignIn("/auth/sso/finish", {state, browser, code})`.
- It calls `takeNext()` (single use).
- Failure: `redirect("/login?error=sso")`.
- Success: an HTML meta-refresh page to `next ?? "/"` (HTML-escaped) with a "Continue" link. A meta refresh is used because the SameSite=Strict session cookie would not be sent in a cross-site redirect chain.

### 2.18 Route `POST /auth/saml/acs` (`app/auth/saml/acs/route.ts`)
- SAML assertion consumer. It calls `takeSsoBinding()` and reads the form fields `RelayState` and `SAMLResponse`.
- It calls `controlSignIn("/auth/saml/finish", {state, browser, response})`.
- Success: a meta-refresh to `/`; failure: to `/login?error=sso`. It does **not** use `next`.

### 2.19 Route `/api/v1/[...path]` (`app/api/v1/[...path]/route.ts`)
- A proxy for the mobile app's platform API (ADR-0078). It handles GET, POST, PUT, PATCH and DELETE.
- The path segments are URI-encoded and joined.
- Without an `Authorization: Bearer …` header, only `POST app/token` is allowed; anything else returns 401 JSON `{error:"unauthorized", message:"sign-in required"}`.
- Body limit 1 MiB (413). Only the `authorization`, `content-type` and `accept` headers are forwarded; cookies never are.
- It fetches `${OPNGW_CONTROL_URL}/api/v1/{path}{search}` with `redirect: manual` and `no-store`.
- It passes back the status, the body and the content-type, plus `cache-control: no-store`.
- `proxy.ts` excludes `/api` from the CSP matcher.

---

## 3. Shared components (`components/*.tsx`, excluding `ui/`)

| Component | Kind | Props | Behavior | Used in |
|---|---|---|---|---|
| `ActionForm` | client | `action(state, fd)`, `children`, `submit`, `pendingLabel?`, `success?: string\|false`, `variant?`, `size?`, `className?` (default `flex flex-col gap-4`), `confirm?`, `confirmSubmit?`, `onSuccess?`, `hideSubmit?` | See below. | nearly every page; `CreateDialog`; `IdpForm`; `SsoMembers` |
| `SubmitButton` | client, exported from action-form | `children`, `pendingLabel?`, `variant?`, `size?` | `useFormStatus`. While pending it shows a Spinner and `pendingLabel ?? "Saving…"`. | `ActionForm`; provider wizard |
| `ConfirmButton` | client, internal | – | `AlertDialog`. The trigger is a type=button Button. Dialog: title `common.confirmTitle` ("Are you sure?"), description = the confirm text, footer Cancel plus a destructive action (`confirmSubmit ?? children`) that calls `form.requestSubmit()`. | `ActionForm` |
| `CreateDialog` | client | `trigger`, `title`, `description?`, `action`, `submit`, `children?` or `sections?: {value, label, content}[]`, `compact?`, `iconOnly?` + `triggerIcon?`, `manualSubmit?` | See below. | orgs, providers, nodes, setup keys, secrets, admins |
| `useCreateDialogSteps(steps)` | hook | `DialogTocStep[]\|null` (`{value, label, active, disabled?, onSelect?}`) | Replaces the TOC with custom wizard steps through context, and clears them on unmount. Uses `useEffect` (the only effects in the app). | `ProviderFields` |
| `DataTable` | server-safe | `columns: string[]`, `rows: ReactNode[][]`, `empty: string` | Without rows: `EmptyState title=empty`. Otherwise `overflow-x-auto rounded-lg border bg-card` around a Kumo Table (header row plus body). | many |
| `PagedTable` | server | DataTable props + `paged: {page, name? = "page", params?}` | `paginate()` over 25 rows, then `DataTable` and `Pager`. | nodes, admins, SsoMembers |
| `Pager` | async server | `page`, `total`, `size=25`, `params`, `name="page"` | See below. | PagedTable |
| `EmptyState` | server-safe | `title`, `description?`, `icon? = InboxIcon`, `className?`, `children?` (action) | Centered card: border, `bg-card`, px-6 py-12, icon size-7 muted, title sm medium, description max-w-md muted. | DataTable, providers, secrets, updates |
| `PageHeader` | server-safe | `title`, `description?`, `docs?` (URL), `badge?`, `children?` (actions) | Row on sm (column below): h1 text-xl semibold, an optional badge, an optional "Docs" pill (BookOpenIcon, rounded-full, target _blank). The description is max-w-3xl muted sm. Actions go on the right, wrapped. `docs` and `badge` are unused here. | every console page |
| `Panel` | server-safe | `title`, `chip?`, `href?`, `actions?`, `className?`, `bodyClassName?` | Card with a muted header bar (min-h-11, `bg-muted/60`, border-b): an h2 sm medium muted title, the chip, and on the right the actions plus an optional ArrowRight link. | updates |
| `SummaryRow` | server-safe | `label`, `children` | Label (muted) left, value right (truncate), border-b except the last row. | updates |
| `StatusPill` | server-safe | `tone: success\|warning\|danger\|neutral` | rounded-full xs pill with a dot (`bg-current`). Kumo tint/text per tone; neutral = `bg-kumo-fill` muted. | updates |
| `DetailLayout` | server-safe | `rail`, `children` | `grid xl:grid-cols-[minmax(0,1fr)_20rem] gap-6`; both columns are flex-col gap-6. | updates |
| `NextSteps`, `QuickStart` | server-safe | – | See below. **Unused** here. | – |
| `SettingsSection` | server-safe | `id?`, `title`, `description?`, `action?`, `children` | h2 text-base semibold plus muted description; the action sits at the right (items-end); scroll-mt-20. | nodes, audit, privacy, settings |
| `SettingsCard` / `SettingsRow` | server-safe | Row: `label`, `description?`, `children?`, `className?` | Card with divided rows. Row: label sm medium and description muted on the left, the control on the right; stacked below sm. | providers, secrets, github |
| `SettingsPanel`, `SettingsWithToc`, `DangerZone` | server-safe | – | `SettingsPanel` is a padded card. `SettingsWithToc` is a 13rem sticky right TOC; danger entries are red. `DangerZone` is a red-edged card of rows. **Unused** here. | – |
| `SearchBar` | server-safe | `placeholder`, `value?`, `reload` (aria label) | A GET `<form role=search>` in a rounded-xl recessed box: `Input type=search name=q` with a SearchIcon, and a ghost icon submit (RotateCwIcon). Works without JS. Server-side filtering uses `lib/search.matches`. | nodes, admins |
| `SecretValue` | client | `value`, `label?` | See below. | ActionForm (secret), nodes (signing key) |
| `TextField` | server-safe | `name`, `label`, `info?` (node next to the label), `hint?`, `fieldClassName?`, plus Input props | `Field` (`min-w-48 flex-1`), label row, Input (`id` defaults to `name`), `FieldDescription` hint with `aria-describedby`. | everywhere |
| `TextAreaField` | server-safe | `name`, `label`, `hint?`, plus Textarea props | Same pattern. | secrets, providers, idp |
| `CheckboxField` | server-safe | `name`, `label`, `hint?`, `id?`, `defaultChecked?`, `required?`, `value?` | Horizontal Field: Checkbox (submits `on`) plus label (font-normal) and hint. | login, nodes, pki, idp |
| `SelectField` | server-safe | `name`, `label`, `info?`, `hint?`, plus NativeSelect props | Field (`min-w-40 flex-1`) with a full-width native select of `<option>` children. | nodes, providers |
| `NativeSelect` (components/) | server-safe | – | `ui/native-select` with `w-full`. | field.tsx |
| `FormSwitch` | client | – | Kumo Switch that keeps its state and emits a hidden input when checked. **Unused**. | – |
| `FormSlider` | client | `name`, `label`, `min`, `max`, `step=1`, `defaultValue`, `disabled?`, `visibleLabel?` | Kumo Slider submitting `name`; full width when the label is visible, else `sm:w-64`. | setup keys (ttl_hours) |
| `FormTagInput` | client | – | Kumo TagInput. **Unused**. | – |
| `ProgressMeter` | client | `label`, `value`, `max`, `valueLabel?` | Kumo Meter. Used only by `QuickStart`, which is unused. | – |
| `UrlTabs` | client | Tabs props | `onValueChange` writes `?tab=` with `history.replaceState` (no navigation). | nodes |
| `CollapsibleSection` | client | `title`, `description?`, `action?`, `defaultOpen=true`, `children` | Base UI Collapsible; a chevron rotates -90° when closed; the content stays mounted (`keepMounted`, hidden when closed). **Unused**. | – |
| `PasskeyForm` | client | `mode: create\|get`, `start(fd) → Started`, `finish(ceremonyId, credential) → FormState`, `submit`, `children?` | See below. | login, login/passkey, setup, settings |
| `AuthPreferences` | client | – | Centered row: `NativeSelect` (h-8, min-w-28, xs, aria-label "Language") with English/Deutsch, which calls `setLocale` and then `router.refresh()`; and an outline `icon-sm` theme toggle (Sun icon in dark mode, Moon in light). | (auth) layout |
| `UserAvatar` | server-safe | `name`, `email`, `size? default\|sm\|lg`, `className?` | See below. | sidebar |
| `OpngwLogo` / `OpngwIcon` | server-safe | `size`, `className`, `alt`, `lightInk`, `darkInk` | Static `<img>` from `/brand`. The logo is `opngw-{ink}.png` (3446×614); sizes xs 13×73, sm 14px×78, md 22×124. The icon is `opngw-icon-{ink}.png` (707×448); sizes sm 16×25, md 20×32. Two images toggled by `dark:` unless the light and dark inks are the same. The icon is aria-hidden when `alt` is empty. | sidebar, auth layout, setup |
| `IdpForm` | async server | `view`, `save`, `remove`, `groups?`, `protocol?` | See §2.9. | sso |
| `SsoMembers` | async server | `base`, `idp`, `users`, `page` | See §2.9. | sso |
| `kumo.tsx` | client re-exports | – | `KumoTable` plus Header/Body/Row/Head/Cell, `KumoEmpty`, `KumoBadge`, split out so Server Components can use the compound parts. `KumoEmpty` and `KumoBadge` are unused. | DataTable |
| `AppSidebar`, `HeaderBreadcrumb`, `CommandSearch`, `ThemeProvider` | client | – | See §1. | – |

**`ActionForm` behavior**
- `useActionState` wraps the action. On `ok` without a secret or download it shows `toast.success(success ?? "Saved")` (unless `success === false`) and calls `onSuccess`.
- It renders:
  - The children.
  - A submit wrapper: a `ConfirmButton` if `confirm` is set, else a `SubmitButton`.
  - The error as a destructive `Alert role=alert`.
  - A download as an `Alert` with DownloadIcon, title `common.downloadOnce` and an outline sm Button rendered as `<a download href="data:{type};base64,…">{name}`.
  - A secret as an `Alert` titled `common.copyOnce` ("Copy it now – it is shown only once.") holding a `SecretValue`.
- Without JS the form still submits, but without the confirm dialog.

**`CreateDialog` behavior**
- Trigger, one of:
  - Default: a primary Button with PlusIcon and the trigger text.
  - `compact`: an outline sm Button, no icon.
  - `iconOnly`: an outline `icon-sm` Button with `title` and the trigger as sr-only text.
- The popup is **full-screen** (`fixed inset-0`, bg-background, fade animation), built on the Base UI Dialog.
- Layout: a scroll container holding a 3-column grid (`lg:grid-cols-[1fr_minmax(0,38rem)_1fr]`, max-w-6xl) with dashed guide lines (a vertical box border 38rem wide and a horizontal line at top-16, `border-kumo-line`).
  - Left: the title (sm medium, right-aligned, pt-24).
  - Middle: a card (rounded-xl, p-6/7) with an h2 title, the description and the `ActionForm` (gap-6).
  - Right (lg only): Kumo `TableOfContents`, sticky top-24. It lists the sections (scroll-spy via `useTableOfContentsActiveId`, offset 96, with smooth scroll on click) or custom steps.
- Without `sections` there is a single TOC entry, "details" = the title.
- Each section's `<section>` has an h3 (border-b) when there are sections.
- Close: a ghost `icon-sm` XIcon top-right (sr-only "Close", hardcoded).
- It closes on success (`onSuccess`), but **stays open** when the result carries a secret or download.

**`Pager` behavior**
- Renders nothing when there is only one page.
- `<nav aria-label="Pages">`:
  - Left: "{from}–{to} of {total}".
  - Right: a ghost `icon-sm` previous button (disabled at the bounds), page-number buttons (outline for the current one with `aria-current=page`, ghost otherwise), "…" gaps, and a next button.
- Shown numbers: the first, the last, and current ±1.
- Links: `?<params>&<name>=n`; page 1 omits the param. Uses `scroll={false}`.

**`SecretValue` behavior**
- `InputGroup` with a read-only `InputGroupTextarea` (mono xs, break-all, rows = clamp(lines, 1, 12), selects all on focus, aria-label = `label ?? "Secret value"`).
- A block-end addon holds a secondary sm "Copy" button. Clicking it copies with `navigator.clipboard.writeText`, shows the toast "Copied to the clipboard", and switches the icon to a check for 2 s.

**`PasskeyForm` behavior**
- `onSubmit` prevents the default and runs in a transition: `start(fd)`.
  - On error it shows the error.
  - If the result has a `redirect` (SSO), it calls `window.location.assign`.
  - If `PublicKeyCredential` is missing, it shows `auth.noPasskeySupport`.
  - Otherwise it calls `prompt(ceremony)`, which runs `createPasskey`/`getPasskey` (`lib/webauthn`) and then `finish(...)`, showing `result.error` if there is one.
- DOMException mapping:
  - `SecurityError` → `auth.ceremonyWrongOrigin`.
  - `InvalidStateError` → `auth.passkeyExists`.
  - Anything else → `auth.ceremonyCancelled`, and the ceremony is kept for a retry.
- The retry button, an outline "Use passkey now" (`auth.ceremonyRetry`), re-prompts inside the click with no server round trip (needed for Safari's user-gesture rule).
- UI: children, the submit Button (disabled and `aria-busy` while pending), a destructive Alert for the error, and the retry button.

**`UserAvatar` behavior**
- Initials (the first letters of the first two words, upper case) on a colour from an 8-entry palette (sky, violet, emerald, amber, rose, indigo, teal, fuchsia, all -600).
- The colour is picked by a 31-hash of the lower-cased email. Rounded-lg, white text.
- No external avatar service is used.

**`NextSteps` and `QuickStart`** (unused)
- `NextSteps {title, steps[{href, icon, title, description}]}`: a Panel holding a list of link rows.
- `QuickStart {title, description, progress, footer?, steps[{id, title, done, content}]}`: a card with a `ProgressMeter` "done/total" and a `<details>` per step. Done steps get a green check and strike-through; the first open step is expanded.

---

## 4. `components/ui` (shadcn, `base-nova` style on Base UI, neutral base, CSS variables, lucide)

Files present:
- **Basics**: accordion, alert, alert-dialog, aspect-ratio, avatar, badge, breadcrumb, button, button-group, calendar, card, carousel, chart, checkbox, collapsible, combobox, command, context-menu, dialog, direction, drawer, dropdown-menu, empty, field, hover-card, input, input-group, input-otp, item, kbd, label, menubar, native-select, navigation-menu, pagination, popover, progress, radio-group, resizable, scroll-area, select, separator, sheet, sidebar, skeleton, slider, sonner, spinner, switch, table, tabs, textarea, toast, toggle, toggle-group, tooltip.
- **AI/chat-kit components** (present, unused): attachment, bubble, code-block, marker, message, message-scroller, questionnaire, trace.

Actually used by app code: alert, alert-dialog, avatar, badge, breadcrumb, button, card, checkbox, collapsible, dialog (via Base UI directly in CreateDialog), dropdown-menu, field, input, input-group, kbd, native-select, radio-group, separator, sidebar (and its internals sheet, skeleton, tooltip, input), sonner, spinner, tabs, textarea, tooltip.

Local customisations, which map shadcn APIs onto Kumo:
- **button**:
  - A Base UI `Button` styled with Kumo's `buttonVariants`, keeping the shadcn variant and size names. `render` still works.
  - Variant mapping: default→primary, outline, secondary, ghost, destructive. `link` is custom (`text-kumo-link`, underline on hover).
  - Size mapping: default→base, xs, sm, lg. The `icon*` sizes map to the same size with `shape: "square"`.
  - Default and destructive get a vertical gradient (brand or danger mixed with 15% white) and Kumo emphasis variables.
  - Extra classes: `cursor-pointer`, `disabled:cursor-not-allowed`, svg size-4.
- **badge**:
  - Kumo badge classes: rounded-full, px-2 py-0.5, text-xs/4, medium.
  - Variants:

    | Variant | Classes |
    |---|---|
    | default | `bg-kumo-info-tint text-kumo-info` |
    | secondary | `bg-kumo-fill text-kumo-badge-neutral-subtle` |
    | destructive | danger tint |
    | outline | `border-kumo-fill bg-kumo-base` |
    | ghost | – |
    | link | – |
    | **success** | added: success tint |
    | **warning** | added: warning tint |

  - Built with `useRender` (Base UI).
- **alert**: adds the `info` variant (`border-kumo-info/20 bg-kumo-info-tint text-kumo-default`, svg `text-kumo-info`). Default = `bg-card`. Destructive = `bg-card text-destructive`.
- **input / textarea / native-select**: use Kumo's `inputVariants`. `aria-invalid` gives `ring-kumo-danger`. The textarea uses `field-sizing-content`, min-h-16.
- **tabs**: the list (default variant) is `bg-kumo-recessed ring-kumo-hairline` with h-9 and p-[3px]. The active trigger is `bg-kumo-base` with `ring-kumo-line` and shadow-sm. A `line` variant uses an underline. This is the same segmented look used by `IdpForm` and `ChannelSwitch`.
- **sonner**: theme from next-themes; lucide icons for success/info/warning/error/loading; popover colours via CSS variables; toast class `cn-toast`.
- **sidebar**: stock shadcn (cookie `sidebar_state`, 7 days; widths 16rem, 18rem mobile, 3rem icon; shortcut ⌘/Ctrl+B; uses `hooks/use-mobile`, breakpoint 768 via `useSyncExternalStore`).
- **Other files**: `cn` comes from the `cn` package (`lib/utils.ts` re-exports it).

Theme (`app/globals.css`):
- Imports, in order: Kumo `@source` and `@import "@cloudflare/kumo/styles/tailwind"`, then tailwindcss, tw-animate-css, shadcn/tailwind.css.
- `dark` custom variant: `&:is(.dark *)`.
- All shadcn variables are mapped to Kumo tokens (Kumo switches light/dark itself via `light-dark()` and `data-mode`):

  | shadcn variable | Kumo token |
  |---|---|
  | background | canvas |
  | card, popover | base |
  | primary | brand (foreground white) |
  | secondary | fill |
  | muted | recessed |
  | muted-foreground | subtle |
  | accent | tint |
  | destructive | danger |
  | border | hairline |
  | input | line |
  | ring | focus |
  | sidebar (and its variables) | base, etc. |
  | chart-1 … chart-5 | brand, success, warning, info, danger |

- `--radius` is 0.5rem, with the scale sm 0.6, md 0.8, lg 1, xl 1.4, 2xl 1.8, 3xl 2.2, 4xl 2.6.
- Fonts: `--font-heading` is the sans font; `--font-mono` is Geist Mono.
- Base styles: `body > *` gets `isolation: isolate` (Kumo portals). The Next dev overlay script is fixed to the bottom-right.
- `@utility link-cell` (medium weight, underline at 30% currentColor, offset 4) is unused in this app.
- Unused hooks and libs: `hooks/use-highlighted-code.ts` and `lib/highlighter.tsx` (shiki with github-light/dark themes, lazy languages; used only by ui/code-block).

---

## 5. Cross-cutting

### 5.1 i18n (`lib/i18n/`)
- `index.ts`:
  - `LOCALES = ["en","de"]`, `LOCALE_COOKIE = "opngw_locale"`, `MESSAGES = {en, de}`.
  - `translator(messages)` replaces `{name}` placeholders (`replaceAll`).
  - `isLocale`.
  - `MessageKey = keyof typeof en`, so `en.ts` is the reference. `de.ts` is typed as `Messages` (all keys required).
- `server.ts` (server-only): `getLocale()` and `getT()`.
- `client.tsx`: `I18nProvider({locale})` memoises `{locale, t}`; `useI18n()` throws outside the provider.
- **Keys** form a flat namespace: `app.*`, `common.*` (save, saved, cancel, confirmTitle, copy, copied, secret, delete, name, email, role, saving, copyOnce, downloadOnce), and `nav.*`, `search.*`, `auth.*`, `setup.*`, `console.platform`, `orgs.*`, `nodes.*`, `setupKeys.*`, `pki.*`, `certs.expires`, `github.*`, `updates.*` (with `updates.channel.<ch>` and `updates.state.<state>`), `providers.*` (with `providers.field.*` and `providers.help.*`), `secrets.*`, `admins.*`, `sso.*` (with `sso.protocol.<p>`), `sessions.*`, `settings.*`, `recovery.*`, `audit.*`, `privacy.*`, `pager.*`, `appAuth.*`, `error.title`.
- **Hardcoded English** (not translated):
  - Metadata titles.
  - "CA" and "Subject" table headers (pki).
  - "JSON" toggle; "Docs" pill; "Close" sr-only; "↻" button.
  - The `requirePlatformAdmin` error; the bindAll conflict message; the `errorMessage` fallback.
  - "Open the app" and "Continue" on the meta-refresh pages.
  - Placeholders.

### 5.2 Main types (`lib/types.ts`)
- **Identity**:
  - `OrgRole` = owner|admin|compliance|member.
  - `TenantRole` = admin|editor|operator|viewer|auditor.
  - `User {id, email, display_name, super_admin, platform_admin, sso_idp_id|null, created_at}`.
  - `Organization {id, name, slug, created_at}`.
  - `Tenant {id, organization_id, name, slug, created_at}`.
  - `Me {user, organizations[{organization, role, tenants: MeTenant[{tenant, role}]}]}`.
  - `Member<R>`.
- **Infrastructure**:
  - `Node {id, name, role: gateway|edge|runner|storage|database, created_at, last_seen_at, software_version, reported_version, report_ok, report_error, region, approved, rotate_requested, token_issued_at}`.
  - `SetupKey {id, name, role, region, expires_at, max_uses, uses, requires_approval, revoked_at, created_at, state: active|expired|used_up|revoked}`.
  - `Rollout`.
- **PKI**: `PkiInfo` (see §2.4), plus `CertificateInfo`, `PublicCertificate` and `AcmeServerInfo` (unused).
- **SSO**:
  - `IdentityProvider {id, tenant_id|null, name, config: oidc{issuer, client_id, scopes, groups_claim} | saml{entity_id, sso_url, certificates, email_attribute, name_attribute, groups_attribute}, has_secret, enforce_new, created_at, updated_at}`.
  - `IdpView`.
- **Audit**: `AuditRecord` (unused); `AuditVerification`.
- **Updates**:
  - `Release {version, name, notes (Markdown), published_at, url, prerelease}`.
  - `UpdateChannel` = final|beta.
  - `UpdateJob {id, version, channel, state: pending|running|succeeded|failed, requested_by, requested_at, started_at, finished_at, message, log}`.
  - `Updates` (see §2.7).
- **Forms and auth**:
  - `Ceremony {ceremony_id, options}`.
  - `FormState {ok?, error?, secret?, download?{name, type, base64}}`.
- **Tenant-console leftovers**, unused here: `Pool`, `Api`, `Route`, `RouteAccess`, `RateLimit`, `ApiKey`, `Directory`, `Deployment`, `Changes`, `PendingChanges`, `HealthCheck`.
- **Page-local types**:
  - `InfrastructureProvider`, `PlatformSecret`, `ProviderCatalog` (provider-fields).
  - `PlatformSecret` with timestamps (secrets page).
  - `GitHubApp` (github).
  - `SessionInfo`, `PasskeyInfo` (settings).

### 5.3 `lib/control.ts` (server-only)
- **Environment**:
  - `OPNGW_CONTROL_URL` (default `http://127.0.0.1:8081`).
  - `OPNGW_PUBLIC_ORIGIN` (default `http://localhost:3001`), exported as `PUBLIC_ORIGIN`.
- **URL**: `${CONTROL_URL}/api${path}{?|&}api-version=1`.
- **Cookies**:
  - Toward control: `__Host-opngw_session`.
  - In the browser: `__Host-opngw_platform_session` when the public origin is https, else `opngw_platform_session`. The tenant console uses `opngw_session`, so both can run on one host.
- **`request()`**:
  - Forwards the browser session as `cookie: __Host-opngw_session=…`.
  - Sends `origin: PUBLIC_ORIGIN`, `accept: application/json`, and a JSON body with its content-type when there is a body.
  - Uses `cache: "no-store"`.
- **`parse()`**:
  - 204 → undefined.
  - Not ok → throws `ApiError(status, data.error ?? "error", data.message ?? statusText)`.
- **Exports**:
  - `control<T>(path, {method?, body?})`.
  - `controlText(path)` for raw text (the JSONL export).
  - `load<T>(path)`: like `control`, but a 401 calls `redirect("/login")`. Used by pages.
  - `controlSignIn<T>(path, body)` (POST): reads the `Set-Cookie` for the session name and its `Max-Age`, then sets the browser cookie (httpOnly, `secure` when using `__Host-`, sameSite **strict**, path `/`, the same maxAge).
- **SSO binding**:
  - Cookie `__Host-opngw_platform_sso` on https, else `opngw_platform_sso`. It is httpOnly, secure, sameSite **none**, maxAge 600.
  - `bindSso(state)` sets it; `takeSsoBinding()` reads and deletes it.
- **Helpers**:
  - `clearSession()` deletes the browser cookie.
  - `errorMessage(e)` returns the ApiError message or a generic fallback.
  - `fromConsole(req)` checks `Sec-Fetch-Site` = same-origin, or `Origin` = `PUBLIC_ORIGIN` when that header is absent.
- **Related libs**:
  - `lib/next.ts` (server-only): `safeNext()` accepts only `/…` paths (no `//` or `/\`, at most 2048 characters, no control characters). `rememberNext()` stores cookie `opngw_next` (httpOnly, secure, lax, 600 s). `takeNext()` is single use.
  - `lib/session.ts`: `getMe = cache(load("/me"))`. Also `getTenant`, `canWrite` and `canDeploy`, which are unused here.
  - `lib/paging.ts`: `PAGE_SIZE=25`, `pageOf`, `paginate` (clamps to the last page).
  - `lib/search.ts`: `matches(q, …values)` (case-insensitive substring; an empty query matches all).
  - `lib/webauthn.ts`: base64url ↔ ArrayBuffer conversion; `createPasskey` and `getPasskey` produce webauthn-rs JSON (`rawId`, `response.attestationObject`/`clientDataJSON`/`transports` or `authenticatorData`/`signature`/`userHandle`); `passkeysSupported()`.

### 5.4 `proxy.ts` (CSP)
- Runs per request:
  - nonce = base64 of `crypto.randomUUID()`.
  - https is detected from `nextUrl.protocol` or `x-forwarded-proto`.
- CSP directives:
  - `default-src 'self'`
  - `script-src 'self' 'nonce-…' 'strict-dynamic'`, plus `'unsafe-eval'` in development
  - `style-src 'self' 'nonce-…'`
  - `style-src-attr 'unsafe-inline'` (popover positioning)
  - `img-src 'self' blob: data:`
  - `font-src 'self'`
  - `connect-src 'self'`
  - `object-src 'none'`
  - `base-uri 'self'`
  - `form-action 'self' https://github.com` (GitHub manifest post)
  - `frame-ancestors 'none'`
  - `upgrade-insecure-requests`, only on https
- The nonce and CSP are set on the request headers (`x-nonce`, `Content-Security-Policy`) and on the response.
- Matcher: everything except `api`, `brand`, `_next/static`, `_next/image` and `favicon.ico`, and it skips prefetch requests (the `next-router-prefetch` header, or `purpose: prefetch`).
- Not excluded: `/providers/*.svg`, `/auth/*` routes, and `/github/created`.

### 5.5 `next.config.ts`
- `poweredByHeader: false`.
- `output: "standalone"` when `NEXT_OUTPUT=standalone` (container image).
- Headers on `/:path*`:
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
  - `X-Frame-Options: DENY`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`

### 5.6 Static assets
- `public/brand/`: `opngw-black.png`, `opngw-white.png`, `opngw-icon-black.png`, `opngw-icon-white.png`.
- `public/providers/`: `hetzner.svg`, `docker.svg`, `proxmox.svg` (Simple Icons, CC0, fill colours adjusted; README notes trademarks).

### 5.7 Notable gaps and quirks (for the rebuild)
- No page-level platform-admin check on `/`, `/updates`, `/audit` or `/privacy`. The API is authoritative.
- Missing confirmation dialogs: deleting a node, removing a platform admin, removing a passkey, revoking a session and generating recovery codes do not ask first.
- Legacy redirects: `/nodes?tab=pki` → `/pki`; `/admins?protocol|accounts` → `/sso`.
- `/github` performs a POST (`/platform/github/manifest`) during render whenever the app is not configured.
- The IdpForm protocol links reset the other query params (e.g. `accounts`).
- Organizations has no empty state, and tenant rows are not links.
- Hardcoded English strings are listed in §5.1.
- Unused but present:
  - Components: `CollapsibleSection`, `SettingsWithToc`, `DangerZone`, `SettingsPanel`, `QuickStart`, `NextSteps`, `FormSwitch`, `FormTagInput`, `KumoEmpty`, `KumoBadge`.
  - Many `ui/*` files.
  - The highlighter hook.
  - The tenant-domain types.
