# opngw tenant console — UI inventory

Source: `opngw-console` (Next.js 16.4.6, React 19.3.1, App Router, shadcn/ui on Base UI, Tailwind 4). Snapshot 2026-12-03, package version 0.1.5.
Purpose: the only reference for rebuilding the console from scratch. Every route, field, action, API call and component is listed.

Conventions used below:
- `load(path)` = GET via `lib/control.ts` that redirects to `/login` on 401; `control(path, {method, body})` = API call that throws `ApiError`. All API paths are relative to `${OPNGW_CONTROL_URL}/api` and get `api-version=1` appended.
- `t` = tenant id from the URL (`/t/[tenant]`). i18n keys are written as `ns.key`; English text quoted where useful.
- Permissions: `canWrite(entry)` = tenant role admin|editor; `canDeploy(entry)` = admin|operator; "admin" = tenant role `admin`. The control plane enforces RBAC; the UI only hides/disables.

## Contents

1. Shell
2. Routes (sidebar order, then settings, global, auth, route handlers)
3. Shared components
4. components/ui
5. Cross-cutting (i18n, types, control client, proxy/CSP, next.config)

## 1. Shell

### 1.1 Root layout (`app/layout.tsx`)
- Server component. Reads `x-nonce` request header (set by `proxy.ts`) and passes it to `ThemeProvider` (next-themes inline script needs the CSP nonce).
- `<html lang={locale} suppressHydrationWarning className="antialiased font-sans {geist vars}">`. Fonts via `next/font/google`: Geist (`--font-geist-sans`), Geist Mono (`--font-geist-mono`), self-hosted at build time.
- Imports `sonner/dist/styles.css` as a file (Sonner's runtime inline `<style>` is blocked by CSP) and `./globals.css`.
- Metadata: title default `"opngw console"`, template `"%s · opngw"`; `robots: {index:false, follow:false}`; favicon `/brand/opngw-icon-black.png` (light) / `/brand/opngw-icon-white.png` (dark) by `prefers-color-scheme`.
- Provider tree: `ThemeProvider` → `I18nProvider locale` → `TooltipProvider` → `{children}` + `<Toaster position="top-right" />` (sonner).
- Static assets: `public/brand/opngw-black.png`, `opngw-white.png` (wordmark 3446×614), `opngw-icon-black.png`, `opngw-icon-white.png` (707×448). `app/favicon.ico`.

### 1.2 Global providers
| Provider | File | Behaviour |
|---|---|---|
| `ThemeProvider` | `components/theme-provider.tsx` | next-themes, `attribute={["class","data-mode"]}`, `defaultTheme="system"`, `enableSystem`, `disableTransitionOnChange`. Includes `ThemeHotkey`: pressing **`d`** (no modifiers, not repeat, not in input/textarea/select/contentEditable, not defaultPrevented) toggles light/dark. Listener attached via ref callback on a hidden `<span>` (no useEffect). |
| `I18nProvider` | `lib/i18n/client.tsx` | Context `{locale, t}`; `useI18n()` throws outside provider. |
| `TooltipProvider` | `components/ui/tooltip` | Global tooltip delay context. |
| `Toaster` | `components/ui/sonner` | Toasts top-right (used by action forms / copy buttons). |

### 1.3 Auth redirects / session
- `lib/session.ts` `getMe = cache(() => load<Me>("/me"))` — once per request; `load` redirects to `/login` on 401. Every (console) page goes through the (console) layout which calls `getMe()`, so an expired session anywhere → `/login`.
- `getTenant(id)` → finds `{organization, entry: MeTenant}` in `me.organizations[].tenants[]`; `notFound()` if the user has no access.
- `canWrite(entry)`: role `admin` | `editor`. `canDeploy(entry)`: role `admin` | `operator`. Other role checks are inline (`entry.role === "admin"`, `"auditor"`, org role owner/admin).
- `app/(console)/page.tsx` (`/`): redirects to `/t/{first tenant id}` across all orgs, else `/settings`.
- Sign-in continuation: `lib/next.ts` `safeNext(value)` accepts only relative paths (`/…`, not `//` or `/\`, ≤2048 chars, no control chars); `rememberNext(next)` stores cookie `opngw_next` (httpOnly, secure, lax, 10 min) across IdP sign-in; `takeNext()` reads+deletes it.
- Session cookie: browser name `__Host-opngw_session` on https origins, `opngw_session` on http (localhost dev); forwarded to control as `__Host-opngw_session`. SSO state cookie `__Host-opngw_sso` / `opngw_sso` (SameSite=None, 10 min).
- Sign-out (`app/actions.ts`): `signOut()` → `POST /auth/logout` (errors ignored) → clear cookie → `redirect("/login")`. `signOutEverywhere()` → `POST /auth/logout-everywhere` → same. `setLocale(formData)` sets cookie `opngw_locale` (path `/`, lax, 1 year) if value is a valid locale.

### 1.4 (console) layout (`app/(console)/layout.tsx`)
- Server; `const me = await getMe()`.
- `SidebarProvider` → `AppSidebar me` + `SidebarInset`:
  - Header: `sticky top-0 z-20 h-14 border-b bg-background/90 backdrop-blur rounded-t-xl px-4 lg:px-6`, contains `SidebarTrigger` (-ml-1), vertical `Separator` (h-4, mr-2), `HeaderBreadcrumb me`.
  - `<main className="mx-auto flex w-full max-w-[1400px] flex-1 flex-col gap-6 px-4 py-6 lg:px-8 lg:py-8">`.
- `app/(console)/t/[tenant]/layout.tsx`: pass-through (returns children).
- `app/(console)/settings/layout.tsx`: see Settings routes (§2).

### 1.5 Navigation model (`lib/nav.ts`)
Single source for sidebar, breadcrumb and quick search. `tenantNav(base = "/t/{id}", admin: boolean): NavSection[]`:

| Section (key) | Item (key, icon) | href | Children (sub menu) |
|---|---|---|---|
| — (no label) | Overview `nav.overview` (LayoutDashboard) | `base` | — |
| | Applications `nav.applications` (Layers) | `base/applications` | — |
| Hosting `nav.hosting` | Registry `nav.registry` (Container) | `base/registry` | — |
| | Databases `nav.databases` (Database) | `base/databases` | tabs: `?tab=sqlite` (`databases.tabSqlite`), `?tab=postgres` (`databases.tabPostgres`) |
| | Storage `nav.storage` (HardDrive) | `base/storage` | pages: Buckets `nav.buckets` → `base/storage`; Access keys `nav.storageKeys` → `base/storage/keys` |
| | GitHub `nav.github` (GitBranch) | `base/github` | — |
| Gateway `nav.gateway` | Certificates `nav.certificates` (FileBadge) | `base/certificates` | tabs: `?tab=internal` (`certs.tabInternal`), `?tab=public` (`certs.tabPublic`) |
| Security `nav.security` | Firewall `nav.firewall` (ShieldAlert) | `base/firewall` | tabs: `?tab=rules` (`firewall.tabRules`), `?tab=lists` (`firewall.tabLists`), `?tab=managed` (`waf.tab`) |
| | Security events `nav.securityEvents` (Siren) | `base/security-events` | — |
| | API keys `nav.apiKeys` (KeyRound) | `base/api-keys` | — |
| | Identity `nav.identity` (ShieldCheck) | `base/directories` | pages: Directories `nav.directories` → `base/directories`; Realms `nav.realms` → `base/realms`; **admin only**: SSO `nav.sso` → `base/sso` |
| Observe `nav.observe` | Live `nav.live` (Activity) | `base/live` | — |
| | Traffic log `nav.trafficLog` (ScrollText) | `base/traffic` | — |
| | Audit `nav.audit` (History) | `base/audit` | — |
| Manage `nav.manage` | **admin only**: Members `nav.members` (Users) → `base/members`; Log exports `nav.logExports` (Send) → `base/log-exports` | | |
| | Retention `nav.retention` (ArchiveX) | `base/retention` | — |
| | Settings `nav.settings` (Settings) | `/settings` | — |

- Comment in source: applications route themselves (ADR-0054); no hand-made routes/pools/APIs in the console (ADR-0082).
- When the user has **no tenant**: sidebar shows only section Manage → Settings.
- A sub menu whose children all have `?tab=` is a **tab group** (children are tabs of one page); otherwise children are separate pages.
- `EXTRA_PAGES = { deploy: "deploy.title" }` — pages not in the sidebar but named in the breadcrumb (`/t/{id}/deploy`).
- `locate(sections, pathname, tab)` → `Place {section?, group?, page, tab?, rest[]}`: longest-path match; the overview (path with 3 segments) matches only exactly. For tab groups: with no rest, tab = child matching `?tab=` or first child; with rest, `rest[0]` is matched as the tab name (detail pages live under the tab, e.g. `/databases/postgres/<id>`), then dropped from rest.

### 1.6 Sidebar (`components/app-sidebar.tsx`, client)
- `<Sidebar collapsible="icon" variant="inset">` + `SidebarRail`.
- Current tenant = `params.tenant` match in all tenants, else first tenant. `admin = current.role === "admin"`.
- **Header**: `TenantSwitcher me current`, then `CommandSearch items`.
- **Content**: one `SidebarGroup` per section with `SidebarGroupLabel` (if labelled). Plain item → `SidebarMenuButton isActive tooltip render=<Link>` with icon + label. Item with children → `Collapsible` (defaultOpen when a child is active) with trigger button (icon, label, `ChevronRight` rotating 90° when open) and `SidebarMenuSub` of `SidebarMenuSubButton` links.
- Active logic `active(href, siblings)`: exact match for the tenant base, `/settings`, and for a parent path that has sibling sub-paths (e.g. `/storage` vs `/storage/keys`); else prefix match. For `?tab=` links: active when the current tab (`?tab=` param, else the first path segment below the page if it is a tab name, else first tab) equals the link's tab.
- **Footer user menu** (`DropdownMenu`, trigger `SidebarMenuButton size="lg"`): `UserAvatar` + display name + email + `ChevronsUpDown`. Content (min-w-60, align end, side top): avatar/name/email header; separator; Settings link (`/settings`); Theme toggle (`nav.theme`, Moon icon; toggles resolved light/dark); separator; label `nav.language` + items "Deutsch"/"English" (current disabled; calls `setLocale` then `router.refresh()`); separator; Sign out (`nav.signOut` → `signOut()`); Sign out everywhere (`nav.signOutEverywhere` → `signOutEverywhere()`).
- Search items: every nav link (title `Parent › Child` for children), section = section label or tenant name (or "opngw"); plus every other tenant `"{tenant} ({org})"` → `/t/{id}` under section `search.tenants`.

### 1.7 Tenant switcher (`components/tenant-switcher.tsx`, client)
- `Popover` triggered by `SidebarMenuButton size="lg" aria-label=nav.switchTenant`: square 8×8 `bg-sidebar-primary` tile with `Globe` icon, tenant name (fallback "opngw") and org name, `ChevronsUpDown`.
- Content (w-72): search input (autofocus, placeholder `tenants.search`) filtering by tenant name, org name (substring, case-insensitive) or tenant id prefix; list grouped by organization (org header only if >1 org); each tenant is a `Link` to `/t/{id}` with `Check` on the current one, `aria-current`; empty → `search.empty`. Footer link `tenants.all` → `/settings/tenants` with ArrowRight. Query resets on close.

### 1.8 Header breadcrumb (`components/header-breadcrumb.tsx`, client)
- `/settings*`: single crumb "Settings" (`nav.settings`).
- Tenant page: if path segment 3 is in `EXTRA_PAGES` → that label only. Else `locate(...)`: [section] › [group (link to group href unless it equals the page)] › page (link only if deeper) › tab (link only if detail below) › detail (`rest[0]` decoded; UUID-looking `^[0-9a-f]{8}-[0-9a-f]{4}-` → `nav.details`, otherwise the raw segment).
- Crumbs without `narrow` (section, group) hidden below `md`. Last crumb = `BreadcrumbPage`. No crumbs → renders nothing. Organization/tenant are not in the breadcrumb (shown by switcher).

### 1.9 Command search (`components/command-search.tsx`, client)
- Sidebar button (hidden when sidebar collapsed to icons): Search icon, `search.placeholder`, `Kbd` "⌘K" on Mac / "Ctrl K" otherwise (platform via `useSyncExternalStore`, server renders Ctrl).
- Global shortcut ⌘K/Ctrl+K toggles (document keydown listener attached by ref callback).
- `CommandDialog` with `Command shouldFilter={false}`; own filtering by title/section substring; grouped by section; `CommandEmpty` = `search.empty`; select → `router.push(href)` (a `newTab` variant exists in code via `window.open`, unused). Query resets on close.

### 1.10 Preferences components
- `UserAvatar({name, email, size?: "default"|"sm"|"lg", className})` (`components/user-avatar.tsx`): initials (first letters of up to 2 words, uppercased) on one of 8 colours (`bg-sky/violet/emerald/amber/rose/indigo/teal/fuchsia-600`) chosen by a 31-hash of the lowercased e-mail; rounded-lg; no external avatar service. Exports `initials()`.
- `LanguageSelect({locale})`, `ThemeSelect()` (`components/preferences.tsx`): NativeSelects used on `/settings`. Language → `setLocale` + `router.refresh()`. Theme options system/light/dark (`settings.themeSystem|Light|Dark`), value only after mount.
- `AuthPreferences` (`components/auth-preferences.tsx`): on auth pages; small NativeSelect English/Deutsch + outline icon button toggling theme (Sun in dark, Moon in light).
- `OpngwLogo({size: xs|sm|md, lightInk, darkInk, alt, className})`, `OpngwIcon({size: sm|md, ...})` (`components/brand-mark.tsx`): `<img>` of `/brand/*` with fixed aspect boxes, light/dark variants swapped via `dark:` classes.

### 1.11 (auth) layout (`app/(auth)/layout.tsx`)
- Full-height centered `<main>` with a radial primary-tinted gradient at the top; card `max-w-[400px]` with large radius (`calc(var(--radius)*2.2)`), soft shadow, all `form > button[type=submit]` full width. Footer strip inside card: `auth.securedBy` + `OpngwLogo size="sm"`. Below the card: `AuthPreferences`.

### 1.12 Error / not-found pages
- `app/(console)/error.tsx` (client): destructive `Alert` (max-w-xl) with title `error.title` and an outline small button "↻" calling `reset()`. No message shown.
- No custom `not-found.tsx`, `loading.tsx` or `global-error.tsx` anywhere: `notFound()` renders the Next default 404; no route-level loading UI.

## 2. Routes

Order: tenant pages in sidebar order (Overview → Hosting → Gateway → Security/Identity → Observe → Manage), then the deploy wizard, Settings, global pages, auth pages and route handlers. Settings is listed under 2 as well.

### Tenant layout

- File: `app/(console)/t/[tenant]/layout.tsx`. Pass-through (`return children`); no data, no checks. Tenant access is checked per page via `getTenant(tenant)` (404 via `notFound()` if the user has no entry for the tenant).
- Conventions used by every page below: `PAGE_SIZE = 25`; `?page=` is 1-based (`pageOf`, invalid → 1); list APIs take `q`, `offset=(page-1)*25`, `limit=25`. Dates use `Intl.DateTimeFormat(locale, …)`. Every server action returns `FormState` (`{ ok: true, secret? }` or `{ error }` from `errorMessage(error)`); `ActionForm`/`CreateDialog` render that (error alert; `secret` shown once with copy).

### Overview

- URL: `/t/[tenant]` (sidebar "Overview").
- Purpose: tenant home, hosting first: quick start until the first app is live, health KPIs, resource quick lists, gateway summary and next steps.
- Permissions: page visible to every member. `canWrite` (admin/editor) gates the "Hide guide" button in the quick start.
- Data (parallel):
  - `getTenant(tenant)` → `entry` (tenant name, role).
  - `GET /tenants/{t}/certificates` → `CertificateInfo[]`.
  - cookie `opngw_guide_{tenant}` == `"hidden"` → `guideDismissed`.
  - `GET /tenants/{t}/applications` → `{ applications: Application[], total }` (no paging params).
  - `GET /tenants/{t}/databases` → `{ databases: HostedDatabase[], total }`.
  - `GET /tenants/{t}/storage/buckets` → `{ buckets: StorageBucket[], total }`.
  - `GET /tenants/{t}/github` → `GitHubConnection`.
  - `GET /tenants/{t}/managed-routes` → `ManagedRoute[]`.
  - `GET /tenants/{t}/live?window=300` → `LiveSnapshot`.
- Header: `PageHeader` title = tenant name, description `overview.hint` ("Applications, data and the gateway of this tenant at a glance.").
- Quick start (`QuickStart` from components/panel; title `start.title` "Quick start", description `start.hint`, progress label `start.progress` "Progress"). Shown when not dismissed AND at least one step not done. Steps (accordion-like, each has `done` check, hint text and a button "Open" (`start.open`) linking to href; button variant `outline` when done, `default` otherwise):
  | id | title | done when | href |
  |---|---|---|---|
  | github | `start.github` "Connect GitHub" | `github.installations.length > 0` | `/t/{t}/github` |
  | app | `start.app` "Import an application" | `apps.total > 0` | `/t/{t}/applications` |
  | deploy | `start.deploy` "Deploy it" | any app with `latest_deployment.status === "succeeded"` | first app's page `/t/{t}/applications/{id}`, else applications list |
  | data | `start.data` "Add a database or storage" | `databases.total + buckets.total > 0` | `/t/{t}/databases` |
  - Footer (canWrite only): `ActionForm` action `hideGuide(tenant)` (t/[tenant]/actions.ts), submit `setup.hide` "Hide guide", `success={false}` (no success toast), variant ghost. Sets cookie `opngw_guide_{tenant}=hidden` (path `/`, sameSite lax, maxAge 1 year), `revalidatePath(/t/{t}, "layout")`.
- Health section: heading `overview.health` "Health" + link "Live view →" (`overview.openLive`) to `/t/{t}/live`. `KpiCards` with 4 cards built by `healthCards(snapshot)`:
  1. Verdict, label "Health": total requests (sum of `series[].requests`) 0 → value "No traffic" (`overview.noTraffic`), no tone. Else availability = `1 - error_rate`: ≥ 0.999 → "Healthy" tone success; ≥ 0.99 → "Degraded" tone warning; else "Unhealthy" tone danger. Hint `overview.availability` "{value} without server errors (5 min)" with percent (max 2 fraction digits).
  2. "Requests/s" (`live.rps`): `number.format(rps)` (max 1 fraction digit); hint "{count} requests in the window"; sparkline series = requests summed in buckets of 30 points.
  3. "Server errors" (`live.errorRate`): percent of `error_rate`; tone danger > 5 %, warning > 1 %, else default; sparkline = errors in buckets of 30.
  4. "Response time (p95)" (`live.latency`): `≤ {p95} ms` or `–` if null; hint `Median ≤ {p50} ms` when p50 present.
- Main area (`DetailLayout`, content + right rail):
  - Content: 3-column grid (lg) of `QuickList`s, each: header link (title + secondary `Badge` with total + chevron) to the list page; up to 5 rows (icon, truncated label, optional aside, chevron) linking to the item; empty text `overview.none` "Nothing here yet." with top border.
    - Applications (LayersIcon) → `/t/{t}/applications`; rows link `/t/{t}/applications/{id}`, aside `DeploymentStatusDot` (status of latest deployment or null, empty label).
    - Databases (DatabaseIcon) → `/t/{t}/databases`; rows `/t/{t}/databases/{id}` (SQLite only).
    - Buckets (`nav.buckets`, HardDriveIcon) → `/t/{t}/storage`; every row links to `/t/{t}/storage`.
  - Rail:
    - `Panel` "Gateway" (`overview.gateway`), header link to `/t/{t}/applications`; `SummaryRow`s: "Routes" = `managed.length`; "Ready containers" = sum of `managed[].targets`; "Certificates expiring in 30 days" = certificates not revoked with `not_after < now + 30 d`.
    - `NextSteps` "Next steps": WAF → `/t/{t}/firewall?tab=managed` (ShieldAlertIcon, "Fend off attacks with managed rules"); Identity → `/t/{t}/directories` (ShieldCheckIcon, "Protect routes with OAuth and OIDC"); Certificates → `/t/{t}/certificates` (FileBadgeIcon, "Encrypt the way to your targets"); Security events → `/t/{t}/security-events` (SirenIcon, `nav.securityEvents`, hint "Blocked and logged requests of the firewall.").

### Applications

- URL: `/t/[tenant]/applications?q=&page=`.
- Purpose: hosted applications (opngw.yaml) as cards; create from starter, import manifest, import from GitHub.
- Permissions: list for all; all create dialogs only if `canWrite`.
- Data:
  - `GET /tenants/{t}/applications?q=&offset=&limit=25` → `{ applications, total }`.
  - `GET /tenants/{t}/github` → `GitHubConnection`.
  - If `github.installations.length > 0`: `GET /tenants/{t}/github/repositories` → `GitHubRepository[]` (errors swallowed → `[]`).
- Header: title `apps.title` "Applications", description `apps.hint`. Buttons (canWrite), in order:
  1. Only if repositories > 0: CreateDialog primary "From a connected repository" (`apps.fromRepository`, desc `apps.fromRepositoryHint`), action `importRepository`, submit "Create" (`common.create`). Fields:
     | name | type | notes |
     |---|---|---|
     | pick | select, required | options `{full_name}`, value `"{installation_id} {html_url} {default_branch}"` |
     | path | text | label "Directory", hint `apps.pathHint`, placeholder `.` |
     | auto_deploy | checkbox | label "Deploy on every push to the branch", default checked |
  2. CreateDialog "Import from GitHub" (`apps.fromGitHub`; `secondary` when repositories exist, else primary), action `importRepository`. Fields: `repository` url required, pattern `https://github\.com/.+/.+`, placeholder `https://github.com/acme/shop`; `branch` text required default `main`; `path` (hint, placeholder `.`); `token` password, autocomplete off, label "Access token", hint `apps.tokenHint` (private repos only; stored sealed).
  3. CreateDialog secondary "Import opngw.yaml" (`apps.import`, desc `apps.importHint`), action `importApplication`. Field `manifest` textarea required, 14 rows, mono xs, spellcheck off, placeholder `version: 1\nname: shop\ncomponents:\n  …`.
  4. CreateDialog secondary "New application" (`apps.new`, desc "Start with one component; add more to the manifest later."), action `createApplication`. Fields: `name` text required maxLength 63 pattern `[a-z][a-z0-9\-]*` placeholder `shop`; `kind` select required options api/application/workflow (labels `apps.kind.{kind}`: API, Application, Workflow); `preset` select (label "Framework", hint `apps.presetHint`), first option "" = "Own Dockerfile", then optgroups per kind: application: nextjs, astro, vinext, angular, static; api: go, fastapi, hono, express; workflow: python, typescript.
- `SearchBar` (placeholder "Search applications", reload label `search.reload`) → `?q=`.
- Empty state (no apps): `EmptyState` LayersIcon, title "Deploy your first application", desc `apps.emptyHint`; if no GitHub installation and `github.install_url` set: outline button "Connect GitHub to pick a repository" → `/t/{t}/github`.
- Cards grid (sm 2 cols, xl 3), each a link to `/t/{t}/applications/{id}` (border highlights primary on hover):
  - name (bold, truncate) + `DeploymentStatusDot` (latest status; label `apps.status.{status}` or "Not deployed").
  - Hosts: unique host part (before first `/`) of all components' routes, joined " · ", else "No public domain".
  - One secondary `Badge` per component name.
  - Footer xs muted: `{environment} · {date time}` of latest deployment, else `environments.join(", ")`.
- `Pager` page/total, keeps `q`.
- Status labels: pending "Pending", building "Building", releasing "Release step", rolling_out "Rolling out", succeeded "Live", failed "Failed", superseded "Superseded". DeploymentStatusDot colours: building/pending/releasing/rolling_out = warning + pulse; succeeded = success; failed = destructive; superseded = muted; null = border.

#### applications/actions.ts (server actions)

| action | args | API | body | after success |
|---|---|---|---|---|
| createApplication | tenant, form | POST `/tenants/{t}/applications` | `{ starter: { name, kind, preset: preset \|\| null } }` | revalidate `/t/{t}/applications` (layout), redirect to `/t/{t}/applications/{newId}` |
| importApplication | tenant, form | POST `/tenants/{t}/applications` | `{ manifest }` (untrimmed, so problem line/col match) | same |
| updateManifest | tenant, id, form | PUT `/tenants/{t}/applications/{id}` | `{ manifest }` | revalidate layout, `{ok}` |
| deleteApplication | tenant, id | DELETE `/tenants/{t}/applications/{id}` | – | revalidate, redirect `/t/{t}/applications` |
| setSecret | tenant, id, form (environment, name, value) | PUT `…/applications/{id}/secrets/{env}/{name}` (URI-encoded) | `{ value }` (untrimmed) | revalidate app page |
| deleteSecret | tenant, id, environment, name | DELETE same path | – | revalidate app page |
| deploy | tenant, id, form | POST `…/applications/{id}/deployments` | `{ environment, images: { [component]: image } }` from fields `image.<component>` (trimmed, empty skipped) | revalidate |
| redeploy | tenant, id, deployment | POST `…/deployments/{dep}/redeploy` | – | revalidate |
| saveInputs | tenant, id, environment, form | for each non-empty field: `secret.<name>` → PUT `…/secrets/{env}/{name}`; `variable.<name>` → PUT `…/variables/{env}/{name}`; body `{ value }` | sequential calls, first error aborts | revalidate |
| importRepository | tenant, form | POST `/tenants/{t}/applications/import` | `{ repository, branch (default "main"), path ("." → ""), token, [installation_id: Number, auto_deploy: bool] }`. If `pick` = "inst url branch" it fills repository/installation and branch (if empty). installation_id/auto_deploy only when `installation` set; auto_deploy = checkbox "on" | revalidate, redirect `/t/{t}/applications/{created.id}` |
| setSource | tenant, id, form | PUT `…/applications/{id}/source` | `{ repository, branch \|\| "main", path ("."→""), token? }` (token omitted if empty → stored one kept) | revalidate |
| chooseSignIn | tenant, id, resource, form | PUT `…/applications/{id}/sign-in/{env}/{resource}` | `choice` = `"<directory>"` or `"<directory>/<client>"` → `{ directory, client? }` | revalidate |
| restorePostgres | tenant, id, resource, form | POST `…/applications/{id}/postgres/{env}/{resource}/restore` | `{ at: "<datetime-local>:00Z" }` (UTC) | revalidate |

### Application detail

- URL: `/t/[tenant]/applications/[application]?tab=&page=&logs=&tail=`.
- Purpose: one hosted app: status, components, bindings, containers, deployments/builds, logs, variables & secrets, settings (sign-in, Postgres restore, repository, manifest, delete).
- Permissions: `writable = canWrite` gates Deploy dialog, input forms, redeploy, secret set/delete, sign-in choice, source form, manifest edit (else read-only `<pre>`), danger zone. `canDeploy` (admin/operator) gates Postgres point-in-time restore.
- Data:
  - `GET /tenants/{t}/applications/{id}` → `Application` (404 → `notFound()`).
  - `GET …/{id}/deployments?offset=&limit=25` → `{ deployments: ApplicationDeployment[], total }`.
  - `GET …/{id}/secrets` → `ApplicationSecret[]`.
  - `GET …/{id}/inputs` → `ApplicationInputs` (`environment`, `missing[]{kind: secret|variable, name, description}`, `variables[]{name, value, default, description}`, `secrets[]{name, source}`, `sign_in[]{resource, directory?, client?, wanted, domain}`).
  - `GET …/{id}/source` → `ApplicationSource` or null on 404.
  - Only if `inputs.sign_in.length > 0`: `GET /tenants/{t}/realms` → `Realm[]`, then per realm `GET /tenants/{t}/realms/{realm}/clients` filtered `kind === "web"`.
  - Only if `?logs=<component>` matches a component: `GET …/{id}/logs?component=&tail=min(tail||200, 1000)` → `{ lines[]{replica, stream, time, text} }`; error caught → `{ lines: [], error: message }`.
  - If any deployment: `GET …/{id}/deployments/{first.id}` → latest `ApplicationDeployment` with `containers` and `builds`.
- Derived: "live" deployments = newest succeeded deployment per environment; any other succeeded is shown as `superseded`. Domains = unique routes not starting with `*.`, trailing `/` removed.
- Tabs (`UrlTabs`, `?tab=`): `overview` (default), `deployments`, `logs`, `environment`, `settings`. If `tab` invalid and `logs` param present → `logs`. Tab labels: Overview, Deployments, Logs, "Variables & secrets" (with destructive `Badge` count of `inputs.missing` when > 0), Settings.
- Header: title app name, description `environments.join(", ")`. canWrite: CreateDialog "Deploy" (`apps.deploy`, desc `apps.deployHint`), action `deploy`, submit "Deploy". Fields: `environment` select (default first env); per non-workflow component a text field `image.<component>` label "Image of {component}", placeholder `ghcr.io/acme/app@sha256:…`, mono, spellcheck off.
- Tab overview:
  - If `inputs.missing` non-empty: `SettingsSection` "Needed before the first deployment" (`apps.missingHint` with environment). canWrite: `ActionForm` `saveInputs(env = inputs.environment)` submit "Save"; per missing item: secret → `secret.<name>` password required autocomplete off; variable → `variable.<name>` text required; label = description ?? name, hint = name. Read-only: comma list of names.
  - Content: if latest deployment: bar with status dot + label, environment, date/time (right), message in destructive xs on its own line.
  - Panel "Components" (`DataTable bare`), components without `postgres`: Name (`code`), Type (`apps.kind.{kind}`), Port (or `–`), Routes (joined ", " or `–`), Bindings (outline badges or `–`). Empty `apps.empty`.
  - Panel "Bindings" (only if `app.resources` non-empty): Name (mono link to resource page: bucket → `/storage`, oidc → `/directories`, else `/databases`), Resource (`apps.resource.{kind}`: Bucket/SQLite/PostgreSQL/MySQL/Sign-in (OIDC) + secondary version badge), Provided by ("External" if provider external else "opngw"), Used by (outline badges or muted "Not used yet").
  - Panel "Containers" (if latest.containers non-empty): Component (code), Replica, State, Version ("This deployment" if `current` else "Previous"), Detail (`Exit code {code}` if exit_code not null, else message or `–`).
  - Panel "Recent deployments" (header link `?tab=deployments`): first 5: Started (date time), Environment, Status (dot with shown status). Empty "Not deployed yet.".
  - Rail: Panel "Configuration": Status = `StatusPill` (tone map: building/pending/releasing/rolling_out warning, succeeded success, failed danger, superseded neutral; no deployment → neutral "Not deployed"); Environments; Repository = `owner/repo@branch` (github prefix stripped) or "Manifest only"; if source: "Deploy on every push…" pill success "on"/neutral "off". Panel "Domains": list of `https://{domain}` external links (new tab) or "No public domain". `NextSteps`: (if no source) "Connect a repository" → `?tab=settings` (GitBranchIcon); "Variables and secrets" → `?tab=environment` (KeyRoundIcon); "Read the logs" → `?tab=logs` (ScrollTextIcon).
- Tab deployments:
  - Section "Deployments" (`apps.deploymentsHint`): DataTable columns Deployment (last 8 chars of id, bold code + environment muted), Status (dot + optional message), Images (`component: shortImage` joined ", "; shortImage = last path segment, digest shortened to `name@<12 hex>`), Started (date time, nowrap), action: canWrite && status ≠ pending → `ActionForm redeploy` "Deploy again", confirm `apps.redeployConfirm` ("Deploy this manifest and these images again (rollback)?"), RotateCcwIcon, sm outline. `Pager` with `tab=deployments`.
  - Section "Builds" (if latest.builds non-empty, `apps.buildsHint`): per build `<details>`: summary = component code + Badge (failed → destructive, succeeded → default, else outline; label `apps.build.{status}`: Queued/Building/Built/Failed) + error text; body `<pre>` max-h-96 with `log` or `–`.
- Tab logs: if no deployments → "Not deployed yet.". Else section "Logs" (`apps.logsHint`): GET form (hidden `tab=logs`): select `logs` (label "Component", non-workflow components, default current or first), select `tail` ("Lines per container", 100/200/500/1000, default `?tail` or 200), plain submit button "Show logs". Error → destructive text. Lines → `<pre>` max-h 32rem: `YYYY-MM-DD HH:MM:SS #<replica>[ !| ] text` (`!` for stderr); none → "No output yet.".
- Tab environment:
  - Missing inputs section (same as overview).
  - If `inputs.variables` non-empty: section "Variables" (`apps.variablesHint`). canWrite: ActionForm `saveInputs` with `variable.<name>` text fields (label name, hint description, default value, placeholder default). Read-only: table Name | Value (value ?? default ?? `–`).
  - Section "Secrets" (`apps.secretsHint`), action (canWrite): CreateDialog secondary "Set secret" (`apps.setSecretHint`), action `setSecret`: `environment` select (default first), `name` required pattern `[A-Za-z0-9_\-]{1,128}` placeholder `database-url`, `value` textarea required 3 rows mono autocomplete off. Table: Environment, Name (code), Source (`apps.source.{generated|computed|input}` = "Generated by opngw"/"Computed"/"Provided", looked up in `inputs.secrets`, default input), Changed (date time), canWrite delete `ActionForm deleteSecret` "Delete secret" with confirm `apps.deleteSecretConfirm`, Trash2Icon, sm outline. Empty "No secrets yet.".
- Tab settings (`SettingsWithToc`, label "Settings"; TOC: each sign-in `sign-in-{resource}` "Sign-in ({name})", each postgres component `postgres-{name}` "PostgreSQL {name}", `repository` "Repository", `manifest` "Manifest (opngw.yaml)", `danger` "Delete application" (danger, canWrite only)):
  - Sign-in sections (`apps.signInHint`): status text: directory+client → "Directory {directory}, application {client}"; directory only → `apps.signInNoClient`; domain → "The first deployment creates the directory “{wanted}” on {domain}"; else "The first deployment uses the directory “{wanted}”". canWrite and directories exist: CreateDialog compact "Choose directory" (desc `apps.signInConfirm`), action `chooseSignIn(resource)`, submit "Save": `environment` select (default `inputs.environment`), `choice` select: per realm option `{realm.id}` "{directory}: register a new application" then per web client `{realm.id}/{client.id}` "{directory}: {client}"; default current binding.
  - Postgres sections (`apps.postgresHint`): canDeploy and environments exist: CreateDialog compact "Restore to a point in time" (desc `apps.postgresRestoreConfirm`), action `restorePostgres(component)`: `environment` select, `at` datetime-local required label "Time (UTC)".
  - Repository: description `apps.sourceHint` (with repository) or `apps.noSource`. canWrite: ActionForm `setSource` submit "Save repository": `repository` url required (default current), `branch` required default current or `main`, `path` (hint), `token` password (hint "A token is stored; leave empty to keep it." if `has_token` else `apps.tokenHint`).
  - Manifest (desc `apps.importHint`): canWrite: ActionForm `updateManifest` submit "Save manifest", textarea `manifest` required 24 rows mono default current manifest; else `<pre>`.
  - Danger zone (canWrite): `DangerZone` row "Delete application" / `apps.deleteHint`, ActionForm `deleteApplication` destructive with confirm "The application and its manifest are deleted. This cannot be undone." → redirect to list.

### Registry

- URL: `/t/[tenant]/registry?q=&page=&repository=`.
- Purpose: organization-wide container image registry (ADR-0077): repositories list, or tags of one repository; sign-in/push instructions.
- Permissions: not role-gated in UI by tenant role; API returns `can_push` / `can_delete` (organization-level) which gate push panel and delete buttons.
- Data:
  - `getTenant` → `organization` (id, slug).
  - `GET /registry` → `{ host: string | null }`. null → only header + EmptyState ContainerIcon "No registry on this installation" (`registry.notConfiguredHint`).
  - `GET /organizations/{org}/registry/repositories?{q,offset,limit}` (or `?limit=1` when `repository` set) → `{ repositories: RegistryRepository[]{path, image}, total, can_push, can_delete }`; API error ≥ 500 → `null` (shows destructive Alert "The registry does not answer right now."), other errors rethrown.
  - If repository selected and list ok: `GET /organizations/{org}/registry/tags?q=&offset=&limit=&repository=` → `{ tags: RegistryTag[], total }`.
- Header: title = repository path when selected, else "Registry" + description `registry.hint`.
- Login target: `http://{host}` if host is localhost/127.0.0.1, else host. Example image `{host}/{orgSlug}/{repository ?? "shop/api"}`.
- Rail:
  - Panel "Connection": Host (code), Namespace (`{slug}/`), "Your access" `StatusPill` success "Pull and push" if can_push else neutral "Pull" (only if list loaded).
  - Panel "Sign in": text `registry.signInBrowser`, command `opngw registry login {loginTarget}`; text `registry.signInToken`, command `echo "$OPNGW_TOKEN" | docker login {host} -u token --password-stdin`.
  - Panel "Push an image" (can_push): `docker tag shop-api {example}:1.0`, `docker push {example}:1.0`.
  - Each command: muted box, `code` break-all + `CodeBlockCopyButton` (copies value).
- Content, repository list mode: `SearchBar` "Search repositories"; if empty and no `q`: EmptyState "No images yet" (`registry.emptyHint`); else DataTable Repository (link `?repository={path}`, class `link-cell`) | Image (muted code). Pager keeps `q`.
- Content, tags mode: back link "All repositories" (`?`, ArrowLeftIcon); Panel "Tags" DataTable bare: Tag (code medium), Digest (first 19 chars muted + copy button copying `{host}/{slug}/{repository}@{digest}`), Size (compact byte unit, `en` locale e.g. "12MB"), Platforms (joined or `–`), Created (date time or `–`), action (can_delete): ActionForm `deleteManifest` "Delete", confirm `registry.deleteConfirm`, Trash2Icon. Empty "No tags.". Pager keeps `repository`.
- Action `deleteManifest(tenant, organization, repository, digest)` (registry/actions.ts): DELETE `/organizations/{org}/registry/manifests?repository=&digest=`; revalidate `/t/{t}/registry`.

### Databases

- URL: `/t/[tenant]/databases?tab=sqlite|postgres&q=&page=` (sidebar children: SQLite, PostgreSQL tabs).
- Purpose: SQLite databases (ADR-0064/0065) and managed PostgreSQL (ADR-0068/0080/0081), one tab each; only the open tab's list is loaded.
- Permissions: `canWrite` gates create dialogs and SQLite delete.
- Tabs: `UrlTabs serverNavigation` (switching navigates, so server reloads data); default `sqlite`. `TabOnly` shows the matching create button only on its tab.
- Data:
  - tab sqlite: `GET /tenants/{t}/databases?q=&offset=&limit=25` → `{ databases: HostedDatabase[], total }`.
  - tab postgres: `GET /tenants/{t}/postgres?q=&offset=&limit=25` → `{ instances: PostgresInstance[], total }`.
- Header: "Databases", `databases.hint`. Create dialogs (canWrite):
  - SQLite tab: "New SQLite database" (`databases.newSqliteHint`), action `createDatabase`: `name` required maxLength 63 pattern `[a-z0-9]([a-z0-9-]*[a-z0-9])?` placeholder `shop`; `max_megabytes` number min 1 max 10240 label "Size limit (MiB)" hint "Default 1024 MiB, at most 10240 MiB.".
  - Postgres tab: "New PostgreSQL database" (`databases.newPostgresHint`), action `createPostgres`: `name` (same rules); `version` select default `18`, options PostgreSQL 18/17/16.
- SQLite tab: SearchBar (`search.table` "Search…"); DataTable: Name (link `/t/{t}/databases/{id}`, link-cell), ID (code), Size limit (`{max_bytes/MiB, 1 decimal} MiB`), Created (date medium), action (canWrite) ActionForm `deleteDatabase` "Delete database" confirm `databases.deleteConfirm`, Trash2Icon. Empty "No databases yet.". Pager keeps tab,q.
- PostgreSQL tab: SearchBar; DataTable: Name (`resource`, link `/t/{t}/databases/postgres/{encodeURIComponent(id)}`), Application (link to app + environment muted, or muted "Standalone"), Version, Status (`InstanceStatus`), Latest backup (date time of `backups.latest_base_backup_at` or `–`). Empty `databases.emptyPostgres`. Pager keeps tab,q.
- `InstanceStatus` (databases/instance-status.tsx, server component): `!deployed` → neutral pill "Not deployed"; `state === "running"` → success "Running"; else warning pill with raw `state` or "Unknown".

#### databases/actions.ts (server actions)

All non-redirecting ones use `run()` → revalidate `/t/{t}/databases` (layout), `{ ok: true }`.

| action | API | body / notes |
|---|---|---|
| createDatabase(tenant, form) | POST `/tenants/{t}/databases` | `{ name (trim), max_bytes: mb>0 ? mb*1024*1024 : null }` |
| deleteDatabase(tenant, id) | DELETE `/tenants/{t}/databases/{id}` | – |
| createToken(tenant, db, form) | POST `/tenants/{t}/databases/{db}/tokens` | `{ name }` → returns `{ ok, secret: token_secret }` (shown once) |
| deleteToken(tenant, db, token) | DELETE `…/tokens/{token}` | – |
| restoreDatabase(tenant, db, form) | POST `…/databases/{db}/restore` | `{ at: "<at>:00Z" }` |
| createPostgres(tenant, form) | POST `/tenants/{t}/postgres` | `{ name, version (default "18") }` |
| startExport(tenant, instance) | POST `/tenants/{t}/postgres/{instance}/exports` | – |
| restorePostgresInstance(tenant, app, env, resource, form) | POST `/tenants/{t}/applications/{app}/postgres/{env}/{resource}/restore` | `{ at }` |
| restoreStandalone(tenant, instance, form) | POST `/tenants/{t}/postgres/{instance}/restore` | `{ at }` |
| setPostgresAllow(tenant, instance, form) | PATCH `/tenants/{t}/postgres/{instance}` | `{ allow: string[] }` split on whitespace/commas |
| revealPostgresUrl(tenant, instance, role app\|owner) | POST `/tenants/{t}/postgres/{instance}/connection` → `PostgresConnection` | returns `{ ok, secret: url \| owner_url }`; no URL → error "no postgres_domain is configured"; no revalidate (audited by API) |
| deletePostgres(tenant, instance, form) | DELETE `/tenants/{t}/postgres/{instance}` | body `{ confirm }` (typed name); revalidate, redirect `/t/{t}/databases?tab=postgres` |

### SQLite database detail

- URL: `/t/[tenant]/databases/[database]`.
- Purpose: one SQLite database: query endpoint, tokens, point-in-time restore.
- Permissions: `canWrite` gates new token, revoke, restore.
- Data: `GET /tenants/{t}/databases/{id}` → `HostedDatabase` (404 → notFound); `GET /tenants/{t}/databases/{id}/tokens` → `DatabaseToken[]`.
- Header: title database name, description `databases.queryHint` ("Send statements with a token of this database to the query API."). canWrite: CreateDialog "New token" (`databases.newTokenHint`), action `createToken`: `name` required maxLength 100 placeholder `web`. Result secret (token) shown once in dialog.
- Content: Panel "Query API": code block `POST /v1/databases/{id}/query`. Panel "Tokens" DataTable bare: Name (medium), Created (date time), action (canWrite) ActionForm `deleteToken` "Revoke" confirm `databases.revokeConfirm`, BanIcon. Empty "No tokens yet.".
- Rail: Panel "Configuration": ID (code), Size limit (`Math.round(max_bytes/MiB)`), Created. Panel "Restore to a point in time": text "Last restored to {date}" if `restored_to`, else "Backups of every commit are kept for seven days."; canWrite: CreateDialog compact "Restore to a point in time" (desc `databases.restoreConfirm`), action `restoreDatabase`: `at` datetime-local required "Time (UTC)".

### PostgreSQL instance detail

- URL: `/t/[tenant]/databases/postgres/[instance]?page=&download=` (instance id URI-encoded in path; decoded for API, re-encoded). Breadcrumb puts it under the PostgreSQL tab.
- Purpose: managed PostgreSQL instance: connection info, reveal URLs, allowed networks, export/import jobs, backups + PITR, delete (standalone only).
- Permissions: `canDeploy` (admin/operator) gates import, export, restore, reveal URLs, job downloads. `canWrite` gates allow-list edit and Delete (danger zone).
- Data: `GET /tenants/{t}/postgres/{id}` → `PostgresInstance` (404 → notFound); `GET …/{id}/jobs?offset=&limit=25` → `{ jobs: PostgresJob[], total }`.
- Auto-refresh: when any job is `pending`/`running` (`busy`) the page renders `<meta http-equiv="refresh" content="5">` (no JS polling).
- Header: title `resource`; description `postgres.hintApp` "PostgreSQL {version} of {application} ({environment})." or `postgres.hintStandalone` "PostgreSQL {version}, standalone."; badge `InstanceStatus`. Actions (canDeploy && deployed && !busy): `PostgresImport` client component (action `/t/{t}/databases/postgres/{id}/import`, resource name) and ActionForm `startExport` "Export" with success text "Export started".
  - `PostgresImport` (client): outline sm button "Import" (UploadIcon) → Dialog title "Import", desc `postgres.importHint`; destructive Alert `postgres.importWarning`; fields `dump` file required accept `.dump,.sql,.backup` (hint "Up to 10 GiB."), `confirm` text required label "Type {name} to confirm"; submit destructive "Replace database". Uploads via XMLHttpRequest POST `{action}?confirm=&file_name=` with `content-type: application/octet-stream` and the raw file; `ProgressMeter` "Uploading…" with `x.x / y.y MiB`; dialog cannot close while uploading; 2xx → close + `router.refresh()`; 413 → "The file is larger than 10 GiB."; other → JSON `message` or statusText; network error → `postgres.importFailed`.
- Alerts: `?download=failed` → destructive "The export could not be downloaded; it may have expired."; `!deployed` → info Alert `postgres.notDeployedHint`.
- Content:
  - Panel "Connection": Host = endpoint ? (endpoint.host ? `host:port` code : muted `postgres.noDomain`) : `{resource}:5432` (internal); Database; Application role (`user`); Owner role (`owner_user`). If app-bound: hint `postgres.connectionHint` (secrets `{name}-url`, `{name}-owner-url`). If endpoint (standalone): hint `postgres.standaloneHint`; canDeploy && host: two outline sm ActionForms `revealPostgresUrl(app)` "Show application URL" and `revealPostgresUrl(owner)` "Show owner URL" (URL returned as one-time secret).
  - Panel "Allowed networks" (endpoint only): text = `allow.join(", ")` or "Every address may connect (with the password)."; canWrite: ActionForm outline `setPostgresAllow` submit "Save" with textarea `allow` label "Networks (CIDR)" hint "One per line, e.g. 203.0.113.0/24. Empty allows every address." default one per line, mono.
  - Panel "Exports and imports" DataTable bare: Job ("Export"/"Import" + muted "SQL" or "custom" format), Status (`StatusPill` pending/running warning, succeeded success, failed danger; labels Waiting/Running/Done/Failed; message below, destructive when failed), File (`file_name` or `–`, size `x.x MiB` if bytes), Requested (date time + `requested_by`), action: canDeploy && `downloadable` → outline sm button link "Download" (DownloadIcon) to `/t/{t}/databases/postgres/{id}/download/{job.id}`, title "Available until {date}" if `expires_at`. Empty "No exports or imports yet.". Pager.
  - Danger zone (endpoint i.e. standalone, && canWrite): row "Delete database" / `postgres.deleteHint`; CreateDialog compact "Delete database" with `confirm` text required label "Type {resource} to confirm", action `deletePostgres` → redirect to Postgres tab.
- Rail: Panel "Configuration": Application (app-bound only; link to app + `· {environment}`), Version "PostgreSQL {v}", Privileges ("Explicit (from migrations)" if `grants === "explicit"` else "Default (application role)"), ID (code). Panel "Backups": Latest backup (date time or `–`), Restorable from (`oldest_restorable_at` or `–`), hint `postgres.restoreHint`; canDeploy: CreateDialog compact "Restore to a point in time" (desc `apps.postgresRestoreConfirm`), action `restorePostgresInstance(app.id, environment, resource)` if app-bound else `restoreStandalone(id)`; field `at` datetime-local required "Time (UTC)".

### PostgreSQL export download (route handler)

- `GET /t/[tenant]/databases/postgres/[instance]/download/[job]` (route.ts).
- Rejects with 403 (empty body) unless `fromConsole(request)` (same-origin check, lib/control).
- Proxies `GET /tenants/{t}/postgres/{instance}/exports/{job}/download` via `controlFetch` (with session).
- Non-OK → 303 redirect to `{PUBLIC_ORIGIN}/t/{t}/databases/postgres/{instance}?download=failed`.
- OK → streams body; headers `content-type: application/octet-stream`, `cache-control: no-store`, `x-content-type-options: nosniff`, plus upstream `content-disposition` and `content-length` if present. Console keeps no copy.

### PostgreSQL import upload (route handler)

- `POST /t/[tenant]/databases/postgres/[instance]/import?confirm=&file_name=` (route.ts), called by `PostgresImport` via XHR.
- `fromConsole` check, else 403 JSON `{ message: "forbidden" }`.
- Streams request body to `POST /tenants/{t}/postgres/{instance}/imports?confirm=&file_name=` with `content-type: application/octet-stream`.
- Returns upstream status + body, `content-type` from upstream (default `application/json`), `cache-control: no-store`.

### Buckets (Storage)

- URL: `/t/[tenant]/storage?q=&page=` (sidebar Storage → "Buckets").
- Purpose: S3-compatible object storage buckets (ADR-0060/0061).
- Permissions: `canWrite` gates create/delete.
- Data: `GET /tenants/{t}/storage/buckets?q=&offset=&limit=25` → `{ buckets: StorageBucket[], total }`.
- Header: title "Buckets" (`storage.title`), desc `storage.hint`. canWrite: CreateDialog "New bucket" (desc `storage.bucketNameHint`), action `createBucket`: `name` required minLength 3 maxLength 63 pattern `[a-z0-9]([a-z0-9-]*[a-z0-9])?` placeholder `media`.
- SearchBar; DataTable: Name (code medium), Created (date medium), action (canWrite) ActionForm `deleteBucket` "Delete bucket" confirm "Delete the bucket with all its objects? This cannot be undone.", Trash2Icon. Empty "No buckets yet.". Pager keeps q.
- No link to bucket detail (none exists).

### Storage access keys

- URL: `/t/[tenant]/storage/keys?q=&page=`.
- Purpose: S3 access keys; secret shown once.
- Permissions: `canWrite` gates create/revoke.
- Data: `GET /tenants/{t}/storage/keys?q=&offset=&limit=25` → `{ keys: StorageKey[], total }`; `GET /tenants/{t}/storage/buckets?limit=100` (bucket choices).
- Header: "Access keys", desc `storage.keysHint`. canWrite: CreateDialog "New access key" (`storage.newKeyHint`), action `createKey`: `name` required maxLength 100 placeholder `uploads`; checkbox `write` "Write access" (hint `storage.writeHint`); one checkbox per bucket, `name="buckets"`, `value={bucket.name}`, id `bucket-{id}`, label bucket name (none checked → all buckets presumably, per API).
- SearchBar; DataTable: Name (medium), Access key ID (code `id`), Buckets ("All buckets" if `all_buckets`; else code list joined ", "; empty → "None (its buckets were deleted)"), Access (Badge default "Read and write" if write, secondary "Read only"), Created (date), action (canWrite) ActionForm `deleteKey` "Revoke" confirm `storage.deleteKeyConfirm`, Trash2Icon. Empty "No access keys yet.". Pager keeps q.

#### storage/actions.ts

`run()` revalidates `/t/{t}/storage` (layout).
| action | API | body |
|---|---|---|
| createBucket(tenant, form) | POST `/tenants/{t}/storage/buckets` | `{ name }` |
| deleteBucket(tenant, name) | DELETE `/tenants/{t}/storage/buckets/{name}` | – |
| createKey(tenant, form) | POST `/tenants/{t}/storage/keys` → `StorageKeyCreated` | `{ name, write: write==="on", buckets: getAll("buckets") }`; returns secret `AWS_ACCESS_KEY_ID={id}\nAWS_SECRET_ACCESS_KEY={secret}` shown once |
| deleteKey(tenant, id) | DELETE `/tenants/{t}/storage/keys/{id}` | – |

### GitHub

- URL: `/t/[tenant]/github?installation=&code=` (GitHub App setup callback lands here via `/github/setup`).
- Purpose: install the GitHub App, confirm an installation for this tenant, list/disconnect connected accounts (ADR-0059).
- Permissions: `canWrite` gates Install button, confirm form, disconnect.
- Data: `GET /tenants/{t}/github` → `GitHubConnection { install_url, installations[]{installation_id, account, created_at} }`.
- Header: "GitHub", desc `github.hint`. canWrite && `install_url`: primary button (anchor) "Install the GitHub App" → `install_url`.
- If no `install_url`: muted text `github.notConfigured`.
- Pending confirmation: when `?installation` matches `^\d+$` and `?code` present, and canWrite: SettingsSection "Finish connecting" (`github.confirmHint` with installation id), ActionForm `bindInstallation(tenant, installation, code)` submit "Connect".
- Section "Connected accounts" (`github.installationsHint`): DataTable Account (medium), Connected (date), action (canWrite) ActionForm `unbindInstallation` "Disconnect" confirm `github.disconnectConfirm`, Trash2Icon, sm outline. Empty "No GitHub account connected yet.".
- Actions (github/actions.ts):
  - `bindInstallation(tenant, installation, code)`: POST `/tenants/{t}/github/installations` `{ installation_id: Number, code }`; revalidate `/t/{t}` layout; redirect `/t/{t}/github` (clears query).
  - `unbindInstallation(tenant, installationId:number)`: DELETE `/tenants/{t}/github/installations/{id}`; revalidate `/t/{t}` layout.

### Deploy a repository (wizard)

- URL: `/t/[tenant]/deploy?repository=&branch=&path=` (not in sidebar; named in breadcrumb via `EXTRA_PAGES.deploy` → `deploy.title`). Reached from the tenant-less `/deploy` picker (one-click deploy button).
- Purpose: import a repository's opngw.yaml as an application; the app page then asks for missing inputs and deploys.
- Permissions: `canWrite` shows the form; otherwise text "Your role cannot create applications in this tenant." (`deploy.readOnly`).
- Data: `GET /tenants/{t}/github` → `GitHubConnection`; if installations: `GET /tenants/{t}/github/repositories` → `GitHubRepository[]` (errors not caught here). `repository` param has trailing `.git` stripped; `installed` = repository whose `html_url` equals it case-insensitively.
- Display: PageHeader "Deploy a repository" + `deploy.hint`; SettingsSection titled with the repository URL or "Repository"; SettingsPanel with ActionForm `importRepository` (applications/actions.ts) submit "Import and continue":
  | name | type | default | rules |
  |---|---|---|---|
  | repository | url | repository param | required, pattern `https://github\\.com/.+/.+` (note: doubly escaped in source) |
  | branch | text | `?branch` ?? installed.default_branch ?? `main` | required |
  | path | text | `?path` ?? "" | hint `apps.pathHint` |
  | installation | hidden | installed.installation_id | only if installed |
  | auto_deploy | checkbox | checked | only if installed |
  | token | password | – | only if not installed; autocomplete off, hint `apps.tokenHint` |
- Success: redirect to new application page.

### Certificates

- **URL**: `/t/[tenant]/certificates` — `app/(console)/t/[tenant]/certificates/page.tsx`
- **Purpose**: internal mTLS CA certificates, public ACME certificates + DNS providers, internal ACME server (EAB binding keys).
- **Search params**: `tab` = `internal` (default) | `public` | `acme-server` (unknown values fall back to `internal`; note the validation list only contains `internal`/`public`, so `?tab=acme-server` in the URL falls back to `internal` on load — the tab is only reachable by clicking); `page` (internal table pager); `public` (public table pager, param name `public`).
- **Tabs**: `UrlTabs` (client-side, `replaceState`, `key={tab}`), `TabOnly` shows each tab's header button only while that tab is open. Tab triggers: `certs.tabInternal` "Internal CA", `certs.tabPublic` "Public (ACME)", `certs.tabAcmeServer` "ACME server" (only when `ready`).
- **Permissions**: `writable = canWrite(entry)` (admin|editor) gates every create/revoke/delete button. No page-level guard beyond `getTenant` (404 if tenant not accessible).
- **Data** (parallel):
  - `GET /tenants/{t}/certificates` → `CertificateInfo[]`
  - `GET /pki` → `PkiInfo` (`authorities[]` with `id`, `pem`; `acme` bool)
  - `GET /tenants/{t}/public-certificates` → `PublicCertificate[]`
  - `GET /tenants/{t}/acme-server` → `AcmeServerInfo` (`directory: string|null`, `eab_keys[]`)
  - `GET /tenants/{t}/dns-providers` → `DnsProvider[]`
  - Derived: `ready = pki.authorities.length > 0`; `root = authorities.find(id==="root")`; dates via `Intl.DateTimeFormat(locale,{dateStyle:"medium"})`; `SOON_MS` = 30 days.
- **Header**: `PageHeader` title `certs.title` "Certificates", description `certs.hint` ("Certificates for targets (server) and API consumers (client) from the tenant mTLS CA. Private keys are shown once and never stored.").

#### Tab `internal`
- `SettingsSection` "Internal CA" / `certs.internalHint` ("Server and client certificates from the tenant CA for mTLS between gateways and your targets.").
- If `!ready`: muted text `certs.notSetUp` "The certificate authority is not set up yet."
- `PagedTable` (param `page`, keeps `tab=internal`), empty `certs.empty` "No certificates yet.". Columns:
  | Column | Content |
  |---|---|
  | Common name | `common_name`, font-medium |
  | DNS names / IP addresses | `<code text-xs>` names joined by space, or `–` |
  | Profile | `profile` raw (`server`/`client`) |
  | Expires | medium date of `not_after`; badge: `revoked_at` → `destructive` "revoked"; else if expires within 30 days → `secondary` "expires soon" |
  | (actions) | if writable and not revoked: icon `ActionForm` (BanIcon, tooltip "Revoke") → `revokeCertificate` (no confirm) |
- If `root` exists: `SettingsSection` `certs.root` "Root CA (trust anchor for targets and clients)" / `certs.rootHint` with `SecretValue` showing root PEM (copyable).
- **Header button (internal tab, `ready && writable`)**: `CreateDialog` trigger/title/submit `certs.issue` "Issue certificate", action `issueCertificate`:
  | Field | Type | Rules / default |
  |---|---|---|
  | `profile` | select | `server` (default, "Server (target)") / `client` ("Client") |
  | `common_name` | text | required, maxLength 64, placeholder `orders` |
  | `names` | text | hint "space separated", placeholder `orders.internal 10.0.0.7` |
  | `validity_days` | number | min 1, max 397, default 90 |
  | `csr` | textarea (mono xs) | hint "without CSR a key pair is generated and shown once" |
  | `pkcs12_password` | password | autoComplete new-password, minLength 8, optional |
  - `issueCertificate(tenant)` (`t/[tenant]/actions.ts`): `POST /tenants/{t}/certificates` body `{profile, common_name, names: split on whitespace/comma, validity_days: Number||null, csr||null, pkcs12_password||null}`; response `{chain_pem, private_key_pem|null, pkcs12_base64|null}` → returns `secret` = chain PEM + private key + `"PKCS#12 (base64):\n…"` joined by newlines → shown once in `SecretValue` alert ("Copy it now – it is shown only once."), dialog stays open. `revalidatePath('/t/{t}','layout')`.
- `revokeCertificate(tenant, serial)`: `POST /tenants/{t}/certificates/{serial}/revoke`; toast "Saved".

#### Tab `public`
- `SettingsSection` `public.title` "Public certificates (ACME)" / `public.hint`.
- If `!pki.acme`: muted `public.disabled` "No [acme] section in control.toml: the ACME client is disabled."
- `PagedTable` (param `public`, keeps `tab=public`), empty "No public certificates yet.". Columns:
  | Column | Content |
  |---|---|
  | Host names | `<code>` hosts joined by space |
  | Validation | `HTTP-01` / `TLS-ALPN-01` / `DNS-01`; with DNS provider: `DNS-01 · {providerName or "?"}` |
  | Status (literal "Status") | Badge: `failed`→destructive, `valid`→secondary, else (`pending`)→outline; label `public.{status}` (pending/valid/failed); `last_error` in xs muted text below |
  | Expires | medium date of `not_after` or `–` |
  | (actions) | writable: icon delete (Trash2) → `deletePublicCertificate` (no confirm) |
- **Header button (public tab, `pki.acme && writable`)**: `CreateDialog` "Request certificate", description `public.challengeHint`, action `requestPublicCertificate`:
  | Field | Type | Rules |
  |---|---|---|
  | `hosts` | text | required, hint "space separated", placeholder `api.example.com *.apps.example.com` |
  | `challenge` | select | `http-01` default "HTTP-01 (port 80)", `tls-alpn-01` "TLS-ALPN-01 (port 443)", `dns-01` "DNS-01 (DNS provider, wildcards)" — disabled when no DNS providers |
  | `dns_provider_id` | select (only if providers exist) | `""` "–" default, then providers by name |
  - `POST /tenants/{t}/public-certificates` body `{hosts[], challenge||"http-01", dns_provider_id||null}`.
- `deletePublicCertificate`: `DELETE /tenants/{t}/public-certificates/{id}`.
- **DNS providers section** `dns.title` "DNS providers" / `dns.hint`; section action (if `pki.acme && writable`): secondary `CreateDialog` "New DNS provider", submit "Create", action `createDnsProvider`:
  | Field | Type | Rules |
  |---|---|---|
  | `name` (id `dns-name`) | text | required, maxLength 64, placeholder `cloudflare-prod` |
  | `kind` | select | `cloudflare` (default, "Cloudflare (API token, Zone → DNS → Edit)") / `webhook` ("Webhook (URL allowed by the operator)") |
  | `url` | url | hint `dns.urlHint` (POST {url}/present and /cleanup), placeholder `https://dns-hook.example.com/acme` |
  | `secret` | password | autoComplete off; "API token / bearer token" |
  | `propagation_seconds` | number | min 0, max 600, placeholder 30, hint default 30 |
  - `POST /tenants/{t}/dns-providers` body `{name, kind, url||null, secret, propagation_seconds: ""→null else Number}`.
  - Table (`DataTable`, unpaged), empty "No DNS providers yet.": Name (bold) | Provider (`Cloudflare`/`Webhook`) | Webhook URL (`<code>` or `–`) | Propagation wait (`{n} s`) | delete icon → `deleteDnsProvider` (`DELETE /tenants/{t}/dns-providers/{id}`).

#### Tab `acme-server` (only when `ready`)
- `SettingsSection` `acmeServer.title` "Internal ACME server (targets)" / `acmeServer.hint`.
- If `directory`: "Directory URL: `<code select-all>`"; else muted `acmeServer.noUrl` "Set pki.public_url in control.toml to enable the ACME server."
- `DataTable`: Name (bold) | Key id (EAB kid) (`<code>`) | delete icon → `deleteEabKey` (`DELETE /tenants/{t}/acme-server/eab-keys/{id}`). Empty "No binding keys yet."
- **Header button (`writable && directory`)**: `CreateDialog` "Create binding key", description `acmeServer.hint`, field `name` (required, max 64, placeholder `orders team`, label "Name of the binding key"). `createEabKey`: `POST /tenants/{t}/acme-server/eab-keys` `{name}` → `{key:{id}, hmac_key, directory}`; returns secret text:
  ```
  Directory: {directory or "<directory URL>"}
  EAB kid: {id}
  EAB HMAC key: {hmac}

  certbot certonly --standalone --server {dir} --eab-kid {id} --eab-hmac-key {hmac} -d <target name>
  ```
- All tenant actions (`run` helper): on error return `{error: errorMessage(e)}` → destructive Alert under the form; on success `revalidatePath('/t/{t}', 'layout')` and toast "Saved" (dialog closes unless a secret is returned).

### Firewall

- **URL**: `/t/[tenant]/firewall` — `firewall/page.tsx`
- **Purpose**: custom firewall rules (ordered), named lists, managed WAF rules + spam protection + exceptions. Changes live on save (ADR-0082).
- **Search params**: `tab` = `rules` (default) | `lists` | `managed`; `page` (rules pager); `lists` (lists pager).
- **Permissions**: `writable = canWrite(entry)`: create dialogs, row actions, managed-form controls (`disabled={!writable}`; note the honeypot tag input is not disabled and the Save button is always shown — the control plane rejects).
- **Data**: `GET /tenants/{t}/firewall/rules` → `FirewallRule[]`; `GET /tenants/{t}/firewall/lists` → `RuleList[]`; `GET /tenants/{t}/firewall/waf` → `WafSettings` (`mode`, `disabled[]`, `exceptions[]`, `spam{enabled,honeypots,duplicates,bursts}`, `updated_at`).
- **Header**: "Firewall" / `firewall.hint` ("Custom rules run in order on every request of this tenant's routes. They go live on all gateways when saved."). Tabs: "Rules", "Lists", "Managed rules".
- **Action description helper** (`describe`): block → `Block ({status})`; set_header → `Set request header: {name}`; skip → "Skip further rules"; challenge → "Challenge (proof of work in the browser)"; rate_limit → `Rate limit: {requests}/{window_seconds}s {keys or ip.src, comma-joined}`; default → "Log only".

#### Tab `rules`
- Section "Rules" / `firewall.rulesHint` ("Evaluated top to bottom…first matching block, challenge or skip ends the evaluation.").
- `PagedTable` (param `page`, keeps `tab=rules`), empty "No rules yet. Requests pass unless a rule matches.". Columns:
  | Column | Content |
  |---|---|
  | `#` | 1-based position in the full rule list (muted; continues across pages) |
  | Description | `description` or `–`, bold; outline badge "disabled" when `!enabled` |
  | Condition | `<code xs break-all>` expression |
  | Action | Badge `destructive` for block, `secondary` otherwise; text from `describe` |
  | (actions) | writable: Power icon ActionForm "Disable"/"Enable" → `setRuleEnabled(tenant, rule, !enabled)`; Trash icon → `deleteRule` (no confirms) |
- **New rule** (`TabOnly rules`, writable): `CreateDialog` "New rule", submit "Create", action `createRule`:
  | Field | Type | Rules / default |
  |---|---|---|
  | `description` | text | maxLength 200, placeholder "Admin area only from the office" |
  | `expression` | textarea mono | required; hint `firewall.expressionHint` (full field/operator reference: ip.src, ip.country, ip.asn, ip.as_org, bot.score, bot.verified, bot.name, tls.ja4, http.method/host/path/query/uri/user_agent/content_length, http.header["name"], http.cookie["name"], http.arg["name"], api.version, auth.method/subject/client_id/key_id; operators == != < <= > >= contains starts_with ends_with matches in {…} in $list and/or/not; functions lower() len() url_decode()); placeholder `http.path starts_with "/admin" and not ip.src in $office` |
  | `action` | select | `block` (default), `challenge`, `log`, `skip`, `set_header`, `rate_limit` |
  | `status` | number | 400–599, default 403 (block) |
  | `header_name` | text | placeholder `x-risk` (set header) |
  | `header_value` | text | (set header) |
  | `requests` | number | min 1, placeholder 10 (rate limit) |
  | `window_seconds` | select labelled "per" | `1` second, `60` minute (default), `3600` hour, `86400` day |
  | `keys` | text | hint `firewall.keysHint` (comma-separated, default ip.src, 429 above limit), placeholder `ip.src, http.arg["user"]` |
  - All fields always visible (no conditional show/hide by action).
  - `createRule`: `POST /tenants/{t}/firewall/rules` body `{description, expression, action}` where action = `{type:"block",status:Number||403}` | `{type:"set_header",name,value}` | `{type:"skip"}` | `{type:"challenge"}` | `{type:"rate_limit",requests:Number||0,window_seconds:Number||60,keys:split(",")trim}` | default `{type:"log"}`.
  - `setRuleEnabled`: `PUT /tenants/{t}/firewall/rules/{id}` body `{description, expression, action, position, enabled}` (full rule resent).
  - `deleteRule`: `DELETE /tenants/{t}/firewall/rules/{id}`.

#### Tab `lists`
- Section "Lists" / `firewall.listsHint`.
- `PagedTable` (param `lists`, keeps `tab=lists`), empty "No lists yet.": Name (`<code>` `$name`) | Items (count) | Items (`<code>` first 5 joined by space + ` …` if more) | delete icon → `deleteRuleList` (`DELETE /tenants/{t}/firewall/lists/{id}`).
- **New list** (`TabOnly lists`, writable): `CreateDialog` "New list": `name` (id `list-name`, required, `pattern="[a-z0-9_]{1,64}"`, hint "a-z, 0-9 and _; use as $name in conditions", placeholder `office`); `items` textarea mono required (hint: separated by spaces or new lines, e.g. 10.0.0.0/8; placeholder `198.51.100.0/24\n2001:db8::/32`). `createRuleList`: `POST /tenants/{t}/firewall/lists` `{name, items: split on whitespace/comma}`.

#### Tab `managed`
- Muted intro `waf.hint` (inspects path, args, cookies, headers, bodies ≤128 KiB; monitor vs block 403).
- One `ActionForm` for the whole tab (`key={waf.updated_at}` to remount after save), submit "Save", action `saveManaged`. Contains three `CollapsibleSection`s:
  1. **Rulesets** (`waf.rulesTitle` / `waf.rulesHint`), `SettingsCard` rows:
     - Mode (`waf.modeHint`): `NativeSelect name="mode"` (`monitor` "Monitor (log only)", `block` "Block", `off` "Off"), default `waf.mode`.
     - One row per category `sqli, xss, cmdi, lfi, ssrf, protocol` (label `waf.category.{c}`, description `waf.categoryHint.{c}`): `FormSwitch name="category" value={c}`, checked unless in `waf.disabled`.
  2. **Spam protection** (`spam.title` / `spam.hint`), rows:
     - "Check request bodies for spam" (`spam.enabledHint` "Off by default…"): `FormSwitch name="spam_enabled"` default `spam.enabled ?? false`.
     - "Honeypot fields": `FormTagInput name="honeypots"`, placeholder `website`, default `spam.honeypots ?? []` (Enter adds a field).
     - "Identical bodies per path" (`spam.duplicatesHint` "Allowed within 10 minutes; 0 = off."): `FormSlider name="duplicates"` 0–100, default `min(spam.duplicates ?? 3, 100)`.
     - "Bodies per client and minute" (`spam.burstsHint`): `FormSlider name="bursts"` 0–500 step 5, default `min(spam.bursts ?? 10, 500)`.
  3. **Exceptions** (`waf.exceptions` / `waf.exceptionsHint`); section action (writable): secondary `CreateDialog` "New exception" (portal, so not nested in the form DOM) with `rule` (required, hint category or rule id e.g. `sqli.union`, placeholder `sqli`), `path_prefix` (placeholder `/search`), `location` (hint `arg:q, body:comment, cookie:prefs, header:referer, path`, placeholder `arg:q`) → `addWafException`.
     - `DataTable` Rule (`<code>`) | Path prefix (`<code>` or `–`) | Location (`<code>` or `–`) | delete: plain submit `Button` (ghost icon-sm, Trash2, tooltip "Delete") with `formAction={removeWafException(tenant, index)}` (submits the managed form to a different action; no toast/confirm). Empty "No exceptions."
  - `saveManaged`: read-modify-write via `putWaf`: `GET /tenants/{t}/firewall/waf`, then `PUT /tenants/{t}/firewall/waf` body `{mode, disabled: categories not checked, exceptions (unchanged), spam:{enabled: spam_enabled==="on", honeypots: values split on whitespace/comma, duplicates: Number||0, bursts: Number||0}}`.
  - `addWafException`: same GET+PUT appending `{rule, path_prefix||null, location||null}`.
  - `removeWafException(tenant, index)`: GET+PUT with exception at index removed; returns void.

### Security events

- **URL**: `/t/[tenant]/security-events` — `security-events/page.tsx`
- **Purpose**: list of firewall/WAF matches reported by gateways (kept 14 days), with summary charts and filters.
- **Permissions**: any tenant member (only `getTenant`). Read-only page.
- **Search params**: `action` (block|log|skip|set_header), `rule` (string, e.g. `managed:sqli` or rule id), `before_at` (epoch ms cursor). Values trimmed; empty omitted.
- **Data**: `GET /tenants/{t}/security-events?limit=100[&action][&rule][&before_at]` → `SecurityEvent[]`; `GET /tenants/{t}/firewall/rules` → map rule id → description (or id) for display.
- **Header**: "Security events" / `events.hint` (…no client address and no request content – use the request id to find the request).
- **Summary (only if events)**:
  - Card: heading `events.summary` "The {count} events shown, by action"; `ShareBar` of counts per action, sorted desc; colors block `--chart-5`, log `--chart-3`, skip `--chart-4`, set_header `--chart-1` (fallback `--chart-1`); label = action; value format `{count} · {percent (max 1 decimal)}`; each segment links to the filtered view `?action={a}` (keeps current filters, drops `limit`/`before_at`).
  - Grid (lg 2 cols): `TopList` "Rules" (via `topBy(events, e.rule)`, label = rule description, href `?rule={rule}`), `TopList` "Routes" (by `e.route`, no links). Empty `–`.
- **Filter form**: plain GET form (`action=""`, `key=query`), fields: `action` `NativeSelect` (`""` "all", block, log, skip, set_header); `rule` Input (placeholder `managed:sqli`, w-56); outline submit "Filter". Submitting drops `before_at`.
- **Table** (`DataTable`, unpaged), empty "No security events.". Columns:
  | Column | Content |
  |---|---|
  | Time | `dateStyle short, timeStyle medium` of `at` |
  | Action | Badge `destructive` if block, else `secondary`; raw action |
  | Rule | `<code>` rule description (title attr = raw rule id) |
  | Location | `<code>` `location` or `–` |
  | Request | muted `method` + `<code>` `route` |
  | Request id | Link to `/t/{t}/traffic?request_id={id}` showing last 12 chars, mono xs, title `traffic.open` |
- **Pagination**: if exactly 100 events: outline button "Older events" → `?{filters}&before_at={Date.parse(last.at)}` (time cursor because ids from different gateways/regions aren't comparable).

### API keys

- **URL**: `/t/[tenant]/api-keys` — `api-keys/page.tsx`
- **Purpose**: tenant API keys (sent as `X-Api-Key` or `Authorization: Bearer`).
- **Search params**: `q` (search on name, client-side filter of the full list via `matches`), `page`.
- **Permissions**: `canWrite` → create dialog, rotate, revoke. `entry.role === "admin"` → erase recorded data.
- **Data**: `GET /tenants/{t}/api-keys` → `ApiKey[]`.
- **Header**: "API keys" / `apiKeys.hint`.
- `SearchBar` (placeholder "Search…", reload "Reload"), then `PagedTable` (param `page`, keeps `q`), empty "No API keys yet.". Columns:
  | Column | Content |
  |---|---|
  | Name | bold |
  | ID | `<code>` id |
  | Scopes | `<code>` joined by space or `–` |
  | Expires | `dateStyle medium, timeStyle short` or "never" |
  | (actions, right-aligned) | writable: RefreshCw "Rotate" → `rotateApiKey`; Ban "Revoke" → `revokeApiKey` (no confirm). admin: Eraser "Erase recorded data" with confirm `apiKeys.eraseConfirm` ("Deletes this key's traffic records, usage statistics and quota counters… recorded in the audit log.") → `eraseCredentialData` |
- **New API key** (writable): `CreateDialog` "New API key", submit "Create", action `createApiKey`:
  | Field | Type | Rules |
  |---|---|---|
  | `name` | text | required, maxLength 100, placeholder `billing-service` |
  | `scopes` | `FormTagInput` | description "space separated, empty = no scope required", placeholder `orders:read` |
  | `expires_in_days` | number | min 1, hint "empty = no expiry" |
  - `POST /tenants/{t}/api-keys` body `{name, scopes[], expires_in_days: >0 ? n : null}` → `{key}`; secret shown once in the dialog.
- `rotateApiKey`: `POST /tenants/{t}/api-keys/{id}/rotate` body `{overlap_hours: 24}` → `{key}`; new key shown once inline under the row icon (ActionForm secret alert).
- `revokeApiKey`: `DELETE /tenants/{t}/api-keys/{id}`.
- `eraseCredentialData(tenant, credential)`: `DELETE /tenants/{t}/credentials/{encodeURIComponent(id)}/data`; revalidates layout.

### Token issuers (Directories)

- **URL**: `/t/[tenant]/directories` — `directories/page.tsx` (sidebar label `nav.directories` under "Identity")
- **Purpose**: OAuth 2.0/OIDC issuers whose JWT access tokens the gateway validates; optional opaque-token introspection.
- **Search params**: `q` (matches name or issuer), `page`.
- **Permissions**: `canWrite` → create + delete.
- **Data**: `GET /tenants/{t}/directories` → `Directory[]`.
- **Header**: `directories.title` "Token issuers" / "OAuth 2.0 / OIDC providers whose access tokens (JWT) the gateway validates."
- `SearchBar` + `PagedTable` (keeps `q`), empty "No token issuers yet.". Columns: Name (bold, + `secondary` badge "opaque tokens" when `introspection` set) | Issuer (`<code>`) | Audiences (`<code>` joined by space) | delete icon → `deleteDirectory` (`DELETE /tenants/{t}/directories/{id}`, no confirm).
- **New token issuer** (writable): `CreateDialog`, submit "Create", action `createDirectory`:
  | Field | Type | Rules |
  |---|---|---|
  | `name` | text | required, max 100, placeholder `corporate-idp` |
  | `issuer` | text | required, placeholder `https://login.example.com/` |
  | `jwks_uri` | url | required, placeholder `.../.well-known/jwks.json` |
  | `audiences` | text | required, hint "space separated, at least one", placeholder `api://orders` |
  | FieldSet "Opaque tokens (optional)" + hint (RFC 7662, secret sealed) | | |
  | `introspection_endpoint` | url | placeholder `https://login.example.com/oauth2/introspect` |
  | `introspection_client_id` | text | "Client id" |
  | `introspection_secret` | password | autoComplete off |
  - `POST /tenants/{t}/directories` body `{name, issuer, jwks_uri, audiences[], introspection: endpoint ? {endpoint, client_id, client_secret||null} : null}`.

### User directories (Realms) — list

- **URL**: `/t/[tenant]/realms` — `realms/page.tsx` (sidebar label `nav.realms`)
- **Purpose**: user directories (ADR-0048): people of tenant applications + hosted sign-in pages on own domain.
- **Permissions**: `canWrite` → "New user directory".
- **Data**: `GET /tenants/{t}/realms` → `Realm[]`.
- **Header**: `realms.title` "User directories" / `realms.hint`.
- **Table** (`DataTable`, unpaged), empty "No user directories yet.": Name (Link `link-cell` → `/t/{t}/realms/{id}`) | Domain of the sign-in pages (`<code>`) | Status: `domain_verified_at` → Badge `success` "verified", else `warning` "waiting for the TXT record".
- **New user directory**: `CreateDialog`, description `realms.newHint` ("The domain is the issuer of all tokens and cannot be changed later."), action `createRealm` (`realms/actions.ts`):
  | Field | Type | Rules |
  |---|---|---|
  | `name` | text | required, max 100, placeholder `customers` |
  | `domain` | text | required, hint "A host of its own, e.g. id.example.com, pointing at your gateways.", placeholder `id.example.com` |
  | `passwords` | checkbox | "Offer passwords next to passkeys", default checked |
  - `POST /tenants/{t}/realms` `{name, domain, passwords: on}` → `Realm`; then `redirect('/t/{t}/realms/{id}?tab=settings')`.
- Realm actions helper `run`: errors → form alert; success → `revalidatePath('/t/{t}/realms','layout')`, optional one-time secret.

### User directory — detail

- **URL**: `/t/[tenant]/realms/[realm]` — `realms/[realm]/page.tsx` + `directory-profile.tsx`
- **Search params**: `tab`, `q` (people/organizations search), `page`, `client` (look tab scope).
- **Tabs** (`UrlTabs serverNavigation` → `router.push('?tab=…')`, so the server loads per tab; tab bar horizontally scrollable). Order:
  - always: `applications` "Applications"
  - admin only: `people` "People", `invitations` "Invitations", `organizations` "Organizations", `roles` "Roles", `groups` "Groups", `attributes` "Profile attributes", `providers` "Identity providers"
  - always: `look` "Look", `settings` "Settings"
  - Invalid/forbidden tab → first (`applications`).
- **Permissions**: `admin = role==="admin"` (gates the admin tabs and realm deletion); `writable = canWrite` (client create/edit, verify domain, look tab, settings form, key rotation). Note: create buttons for organizations/roles/groups/attributes/providers/invite are shown whenever that tab is open (tabs only exist for admins).
- **Data**:
  - `GET /tenants/{t}/realms/{id}` via `control` → `Realm`; ApiError 404 → `notFound()`.
  - When tab is `applications`|`invitations`|`look`: `GET /tenants/{t}/realms/{id}/clients` → `RealmClient[]`.
  - Per tab loads listed below.
- **Header**: title `realm.name`, description `realm.issuer`. Buttons:
  - If domain verified: outline link button "Open sign-in page" (ExternalLink icon) → `{issuer}/sign-in` in new tab.
  - `applications` + writable: `CreateDialog` "New application" → `createClient` with `ClientFields`.
  - `organizations`: `CreateDialog` "New organization", field `name` (required, max 100, placeholder `Muster GmbH`) → `createOrganization` (redirects to the new org page).
  - `roles`: `CreateDialog` "New role" → `saveRole(…, null)` with `RoleForm`.
  - `groups`: `CreateDialog` "New group", field `name` (required, max 63, hint "Use lowercase letters, digits and hyphens.") → `createGroup`.
  - `attributes`: `CreateProfileAttribute`.
  - `providers`: `CreateIdentityProvider`.
  - `people`/`invitations`: `CreateDialog` "Invite person", description `realms.inviteMailHint` (if `realm.mail`: "The person gets a mail with a link that is valid for 7 days.") else `realms.inviteHint` ("The link is shown once and valid for 7 days…"), action `inviteToRealm(…, null)`, fields `InviteFields`.
- **Domain verification banner** (every tab when `!domain_verified_at`): `SettingsSection` "Prove the domain" / "The sign-in pages are reachable once the domain is proven."; action (writable): outline sm ActionForm "Verify" → `verifyRealmDomain` (`POST …/realms/{id}/verify-domain`). Body card: BadgeCheck icon + "Create this TXT record:", `<code>` `record_name`, `SecretValue` of `record_value`, muted `realms.dnsHint` ("Also point the domain at your gateways and request a public certificate for it (Certificates).").

#### `ClientFields` (create + edit application)
| Field | Type | Rules / default | Notes |
|---|---|---|---|
| `name` | text | required, max 100, placeholder `Manduo` | |
| `kind` | select (create) / hidden (edit) | `web` default; options `web` "Web application (server)", `spa` "Browser application", `native` "Mobile or desktop app", `service` "Service (no people)"; hint: web/service get a secret, others PKCE | |
| `redirect_uris` | textarea mono, 3 rows | one per line, compared exactly; placeholder `https://app.example.com/auth/callback` | hidden for `service` (edit only; on create always shown) |
| `logout_uris` | textarea mono, 2 rows | "Addresses after signing out" | not for service |
| `home_url` | url | "Address of the application" — "Where invited people go." | not for service |
| `organizations` | select | `none` (default) "Not used" / `optional` "If the person belongs to one" / `required` "Required"; hint about `org_id` claim | not for service |
| `scopes` | text | space separated; placeholder `orders:read orders:write`; "API scopes" | |
- Body (`clientInput`): `{name, kind, redirect_uris: split whitespace, logout_uris, scopes, home_url||null, organizations||"none"}`.

#### Tab `applications`
- `DataTable`, empty "No applications yet.": Name (bold) | Kind (`realms.kind.{kind}`) | "Client ID" (`<code select-all>`) | API scopes (`<code>` or `–`) | actions (writable): Pencil `CreateDialog` icon "Edit" (title = client name, submit "Save") → `updateClient` (`PUT …/clients/{id}`); if `has_secret`: KeyRound `CreateDialog` icon "New secret" (no fields, description "The current secret stops working at once. The new one is shown once.") → `newClientSecret` (`POST …/clients/{id}/secret` → secret shown once); Trash ActionForm confirm `realms.client.deleteConfirm` → `deleteClient` (`DELETE …/clients/{id}`).
- `createClient`: `POST /tenants/{t}/realms/{r}/clients` → `{client, secret|null}`; secret shown once if present.

#### `InviteFields`
- Loads `GET …/realms/{r}/clients` itself.
- `email` (email, required, id `invite-email`); `client_id` select "Application" (`""` "–" + non-service clients); `MailFields` (only if `realm.mail`): `language` select (`de` "Deutsch", `en` "English", default current locale, label "Language of the mail"), `show` checkbox "Show the link instead of sending a mail".
- `inviteToRealm(tenant, realm, organization)`: `POST …/invitations` body `{email, client_id||null, organization_id, roles: getAll("roles"), language, mail: show !== "on"}` → `{link, mailed}`; if not mailed → link shown once as secret.

#### Tab `people` (admin)
- Data: `GET …/roles` → `RealmRole[]`; `GET …/groups` → `string[]`; `GET …/users?q=&offset=(page-1)*25&limit=25` → `{users, total}` (server-side paging and search); `GET …/attributes` → `RealmAttribute[]`; `GET …/providers` → `RealmProvider[]`. Then per user (N+1): if any directory-kind roles: `GET …/users/{u}/roles` → `{roles}`; if any groups: `GET …/users/{u}/groups` → `string[]`.
- `SearchBar` placeholder "Search name or e-mail", keeps `tab=people`.
- `DataTable`, empty "No people found.". Columns:
  | Column | Content |
  |---|---|
  | Name | `display_name` bold + destructive badge "disabled" if `disabled_at`; below `CopyId` of user id (label "Copy the person's id (sub)") |
  | E-mail | `email` |
  | Sign-in | comma-joined: "passkeys: {n}" if passkeys>0; "password and code" if password+totp, "password" if password only; else `–` |
  | Last sign-in | `dateStyle medium, timeStyle short` or `–` |
  | actions (right) | see below |
- Row actions (in order):
  1. `PersonProfile` (if attributes exist): Tags icon `CreateDialog` "Profile attributes"; loads `GET …/users/{u}/attributes` → values map; per field: boolean → select (`""` "Not set", `true` "Yes", `false` "No"); integer → number input; text → text input (max 500). Action `setProfileAttributes`: skips empty; integer must be safe integer else error `realms.attribute.invalidInteger`; `PUT …/users/{u}/attributes` body `{key: value}`.
  2. `PersonProviders` (if providers exist): loads `GET …/users/{u}/providers` → `RealmProviderLink[]`. If unlinked providers available: Fingerprint `CreateDialog` "Link external identity" with `provider` select + `subject` (required, max 255, "Subject (sub) confirmed by the provider") → `linkRealmProvider` (`PUT …/users/{u}/providers/{provider}` `{subject}`). For each link: Fingerprint ActionForm "Unlink external identity", confirm "Unlink {subject} from {provider} and end the federated sessions?" → `unlinkRealmProvider` (`DELETE …/users/{u}/providers/{p}`).
  3. Groups (if groups exist): Users icon `CreateDialog` "Groups" with one checkbox per group (`name="groups"`, value group, checked if member) → `setUserGroups` (`PUT …/users/{u}/groups` `{groups[]}`).
  4. Roles (if directory roles exist): Tags icon `CreateDialog` "Roles", description "Roles that count everywhere in this directory.", `RoleFields` (checkbox per role `name="roles"` value role id, hint description or permissions) → `setUserRoles` (`PUT …/users/{u}/roles` `{roles[]}`).
  5. If not disabled: LifeBuoy `CreateDialog` "Help to regain access", description "{email} gets a link to set a new password or passkey, valid for 24 hours.", submit "Create link", `MailFields` → `recoverRealmUser` (`POST …/users/{u}/recovery` `{language, show}` → `{link|null}`; link shown once).
  6. If `totp`: ShieldOff ActionForm "Remove second factor", confirm → `removeRealmUserTotp` (`DELETE …/users/{u}/totp`).
  7. Download ActionForm "Export data" (`success={false}`) → `exportRealmUser` (`GET …/users/{u}/export`) → download `person-{u}.json` (pretty JSON, offered once).
  8. LogOut ActionForm "Sign out everywhere", confirm → `signOutRealmUser` (`POST …/users/{u}/sign-out`).
  9. Ban/Check ActionForm "Disable"/"Enable" (confirm only when disabling) → `setRealmUserDisabled` (`PUT …/users/{u}` `{display_name, disabled}`).
  10. Trash ActionForm "Delete", confirm "The account and everything of it is deleted. This cannot be undone." → `deleteRealmUser` (`DELETE …/users/{u}`).
- `Pager` (total from API, keeps `tab=people`, `q`).

#### Tab `invitations` (admin)
- Data: `GET …/invitations` → `RealmInvitation[]` (client-side `paginate`).
- `DataTable`, empty "No open invitations.": E-mail | Application (client name or `–`) | Valid until (medium date `expires_at`) | Trash ActionForm "Withdraw" (no confirm) → `withdrawInvitation` (`DELETE …/invitations/{encoded email}[?organization_id=…]`).
- `Pager` keeps `tab=invitations`.

#### Tab `organizations` (admin)
- Data: `GET …/organizations?q=&offset&limit=25` → `{organizations, total}`.
- `SearchBar` "Search organizations" (keeps tab). `DataTable`, empty "No organizations yet. Organizations are your customers, with their own members and roles.": Name (Link → `/t/{t}/realms/{r}/organizations/{id}`; destructive "disabled" badge) | Members (count) | ID (`<code select-all>`). `Pager`.

#### Tab `roles` (admin)
- Data: `GET …/roles`. `PagedTable` (keeps `tab=roles`), empty "No roles yet. A role is a name for permissions.": Name (bold + secondary badge "manages members" if `manage_members`; description muted below) | Given (`realms.role.kind.{kind}`: "in an organization" / "everywhere in the directory") | Permissions (`<code>` or `–`) | Pencil `CreateDialog` "Edit" (`RoleForm role`) → `saveRole(…, id)`; Trash with confirm "Nobody has this role any more. It counts from the next token on." → `deleteRole` (`DELETE …/roles/{id}`).
- `RoleForm`: `name` (required, max 50, hint "As in tokens: lower-case letters, digits, - and _.", placeholder `clerk`); `description` (max 200); `kind` select on create (`organization` default / `directory`; hint "Roles of the directory are for your own staff and count everywhere.") or hidden on edit; `permissions` textarea mono 4 rows (one per line, placeholder `invoices:read`); `manage_members` checkbox "May manage the organization" (not for directory roles).
- `saveRole`: `POST …/roles` or `PUT …/roles/{id}` body `{name, description, kind, permissions: split whitespace, manage_members}`.

#### Tab `groups` (admin)
- Data: `GET …/groups` → `string[]`. `DataTable` Name | Trash ActionForm confirm "Delete {group} and remove all of its memberships?" → `deleteGroup` (`DELETE …/groups/{encoded}`). Empty "No groups yet."
- `createGroup`: `POST …/groups` `{name}`.

#### Tab `attributes` (admin) — `ProfileSchema` / `CreateProfileAttribute`
- Data: `GET …/attributes`. `DataTable` Name (label) | Key | Type (`realms.attribute.{kind}`: Text / Integer / Yes or no) | Pencil `CreateDialog` (only `label`, required, max 80) → `saveProfileAttribute(…, field)`; Trash confirm "Delete this attribute and its values from every profile?" → `removeProfileAttribute` (`DELETE …/attributes/{key}`). Empty "There are no custom profile attributes yet."
- Create "Add attribute" (submit "Save"): `key` (required), `label` "Name" (required, max 80), `kind` select (text/integer/boolean). `saveProfileAttribute`: `PUT …/attributes/{encoded key}` `{label, kind}` (kind fixed on edit).

#### Tab `providers` (admin) — `ExternalProviders` / `CreateIdentityProvider`
- Data: `GET …/providers`. `DataTable` Name | OIDC issuer | Trash confirm "Remove this provider, its account links, and its federated sessions?" → `removeRealmProvider` (`DELETE …/providers/{id}`). Empty "There are no external identity providers yet."
- Create "Add OIDC provider", description "Register this callback URL with the provider: {issuer}/federation/callback", submit "Save": `name` (required, max 60), `issuer` (url, required, max 1024), `client_id` (required, max 255), `client_secret` (password, max 2048, optional), `sign_up` checkbox "Allow new accounts when directory sign-up is enabled". `createRealmProvider`: `POST …/providers` `{name, issuer, client_id, client_secret|undefined, sign_up}`.

#### Tab `look`
- Not writable → text "You can only view this."
- Scope picker (if non-service clients exist): `SettingsSection` "Sign-in appearance" / "Customize the directory defaults or choose a specific application."; GET form with hidden `tab=look`, select `client` "Applies to" (`""` "Directory defaults" + clients), outline submit "Edit appearance".
- If a client selected: `GET …/clients/{client}` → `RealmClient` (its branding/assets); else realm's.
- `BrandingForm` (`key=appearance.id`, `inherit` when client chosen → muted "What is not set here comes from the directory."), submit "Save appearance", two-column card layout:
  - **Layout and theme**: `title` (max 60, "Name", hint shown instead of directory name), `layout` select (`""` Default / `center` / `left` "Left, picture on the right" / `right`), `theme` select (`""` Default / `system` / `light` / `dark`), `radius` number 0–32.
  - **Colors** (hint: button text auto black/white): for each `primary` (#1a73e8, "Buttons"), `primary_dark` (#8ab4f8), `background` (#f5f5f5, "Page"), `background_dark` (#171717): color input + checkbox `{name}_on` "use" (checked if set).
  - **Pictures** (PNG/JPEG/WebP/ICO ≤512 KiB): `logo`, `logo_dark`, `background`, `favicon` → file input `{kind}_file` (accept image/png,jpeg,webp,x-icon; hint "uploaded – choose a file to replace it" if set) + checkbox `{kind}_remove` "remove" when set.
  - **Texts** (Empty = standard text): fieldset per language Deutsch/English: `heading_{de|en}` (max 80), `text_{de|en}` textarea (max 300, 3 rows).
  - **Links**: `imprint`, `privacy`, `terms`, `support` (url, placeholder `https://`).
  - `saveBranding(tenant, realm, client|null)`: `PUT …/branding` or `…/clients/{c}/branding` body `Branding {title, primary…(only if _on), radius, layout, theme, texts:{en:{heading,text},de:{…}}, links:{…}}` (empty → undefined); then per picture: non-empty file → `controlUpload(PUT-ish) …/assets/{owner}/{kind}` with raw bytes; else if `{kind}_remove` → `DELETE …/assets/{owner}/{kind}` (owner = client id or realm id).

#### Tab `settings`
- **Connect applications** (`realms.endpointsHint`: OIDC auth code + PKCE): `<dl>` Issuer = `realm.issuer`; Discovery = `{issuer}/.well-known/openid-configuration`; Audience = `realm.audience` (each `<code select-all>`).
- **Settings** (writable): ActionForm "Save" → `updateRealm` (`PUT /tenants/{t}/realms/{r}` `{name, audience, passwords, sign_up, require_mfa}`): `name` (required, max 100), `audience` (required, max 256, hint "Changing it affects tokens issued from now on."), checkboxes `passwords` "Offer passwords next to passkeys", `require_mfa` "Require multi-factor sign-in for applications" (+hint), `sign_up` "People can create accounts themselves" (hint differs on `realm.mail`: mail-confirm text vs "Needs a mail server ([mail] of the control plane)…").
- **Signing key** (writable) `realms.keyHint` (ES256; old key stays published): outline ActionForm "Rotate key", confirm "New tokens are signed with a new key at once." → `rotateRealmKey` (`POST …/rotate-key`).
- **Delete user directory** (admin): destructive ActionForm, confirm = `realms.deleteHint` → `deleteRealm` (`DELETE …/realms/{r}`) → `redirect('/t/{t}/realms')`.

### User directory — organization

- **URL**: `/t/[tenant]/realms/[realm]/organizations/[organization]` — `organizations/[organization]/page.tsx`
- **Permissions**: admin only (`notFound()` otherwise).
- **Search params**: `q`, `page` (members, server-side).
- **Data**: `control GET …/realms/{r}/organizations/{id}` (404 → notFound); `GET …/realms/{r}` → `Realm`; `GET …/roles` (filtered to `kind === "organization"`); `GET …/organizations/{id}/members?q&offset&limit=25` → `{members, total}`; `GET …/invitations` (filtered to `organization_id === id`).
- **Header**: title org name, description realm name; `CopyId` org id ("Copy the organization's id (org_id)"); destructive badge "disabled" if disabled; `CreateDialog` "Invite person" (mail/link description as on realm page) with `email` (required), `RoleFields` (org roles; if none: "No roles for organizations yet. Create them under Roles."), `MailFields` → `inviteToRealm(tenant, realm, orgId)`.
- `SearchBar` "Search name or e-mail". `DataTable` members, empty "No members yet.": Name (bold) | E-mail | Roles (comma-joined role names or `–`) | Tags `CreateDialog` "Roles" (title = member name, `RoleFields` chosen) → `setMember` (`PUT …/organizations/{o}/members/{user}` `{roles[]}`); Trash "Remove" confirm `realms.org.removeConfirm` → `removeMember` (`DELETE …/members/{user}`). `Pager` keeps `q`.
- **Invitations** section: `DataTable` E-mail | Roles | Valid until | Trash "Withdraw" → `withdrawInvitation(…, email, orgId)`. Empty "No open invitations."
- **Settings** section: ActionForm "Save" → `updateOrganization` (`PUT …/organizations/{o}` `{name, disabled}`): `name` (required, max 100), checkbox `disabled` "Disabled" (hint "Nobody gets tokens for this organization.").
- **Delete organization**: destructive ActionForm, confirm `realms.org.deleteHint` → `deleteOrganization` (`DELETE`) → `redirect('/t/{t}/realms/{r}?tab=organizations')`.
- `createOrganization` (from realm page): `POST …/organizations` `{name}` → redirect to `/t/{t}/realms/{r}/organizations/{id}`.

### Single sign-on (tenant)

- **URL**: `/t/[tenant]/sso` — `sso/page.tsx` (sidebar entry only for admins)
- **Purpose**: connect the tenant's identity provider (OIDC or SAML 2.0) for console sign-in of tenant members; group→role mapping; SCIM provisioning; per-account enforcement.
- **Permissions**: admin only (`notFound()` otherwise).
- **Search params**: `protocol` (`oidc`|`saml`, segmented switch links `?protocol=…`), `accounts` (accounts table pager), `groups` (SCIM groups pager).
- **Data**: `base = /tenants/{t}`; `GET {base}/idp` → `IdpView` (`idp|null`, `redirect_uri`, `saml{entity_id, acs_url, metadata}`, `certificates[]`); `GET {base}/members` → `Member<TenantRole>[]`; if idp: `GET {base}/idp/groups` → `GroupRole[]`, `GET {base}/idp/scim` → `ScimView` (`base_url|null`, `users`, `groups[{name,members}]`, `tokens[]`).
- **Header**: "Single sign-on" / `sso.tenantHint`. Buttons:
  - If idp: `CreateDialog` "Map group": `group` (required, max 256, hint "Exactly as in the token: the name, or with Entra ID the object id."), `role` select "Tenant role" (admin/editor/operator/viewer/auditor, default `viewer`) → `addGroupRole(base)`.
  - If `scim.base_url`: secondary `CreateDialog` "New SCIM token", description `scim.newHint`: `name` (id `scim-name`, required, max 100, default idp name), `expires_in_days` select "Valid for" 90/180/365 days (default 365) → `createScimToken` (`POST {base}/idp/scim/tokens` `{name, expires_in_days}` → `{secret}` shown once).
- **`IdpForm`** (card): segmented links OIDC / SAML 2.0 (`?protocol=`; active = query or saved protocol).
  - SAML info: "Entity ID of opngw (audience)" `<code>`, "Assertion consumer service URL (POST)" `<code>`, link "Download metadata of opngw" (data URL, file `opngw-saml-metadata.xml`).
  - OIDC info: "Redirect URI to register at the identity provider: `<code>`".
  - ActionForm (keyed by protocol), submit "Save" (existing) or "Connect identity provider"; hidden `protocol`.
    - Common: `name` (required, max 64, placeholder `Entra ID`); `enforce_new` checkbox "Enforce for new accounts…".
    - SAML: `saml_metadata` textarea (required if no saved SAML config; hint differs); when saved SAML config: `entity_id` (required), `sso_url` (url, required), `certificates` textarea (required; PEM-ish base64 in 64-char lines, blank-line separated; hint lists subject – valid until – SHA-256 fingerprint prefix); `email_attribute` (required, default `email`), `name_attribute` (required, default `displayName`), `groups_attribute` (required, default `groups`; shown because `groups` prop true).
    - OIDC: `issuer` (url, required, hint single-tenant issuer, never "common"), `client_id` (required), `client_secret` (password; hint "stored – leave empty to keep it" or "optional for public clients (PKCE is always used)"), `scopes` (default `openid email profile`), `groups_claim` (required, default `groups`).
  - `saveIdp(base)` (`lib/sso-actions.ts`): `PUT {base}/idp` body `{name, config, saml_metadata (saml only), client_secret: saml ? "" : secret||undefined, enforce_new}`; config SAML = `{protocol:"saml", entity_id, sso_url, certificates: split on blank lines, email_attribute, name_attribute, groups_attribute}`, OIDC = `{protocol:"oidc", issuer, client_id, scopes[], groups_claim}`.
  - If idp: ghost sm ActionForm "Disconnect", confirm "Disconnect the identity provider? Bound accounts fall back to passkeys." → `deleteIdp` (`DELETE {base}/idp`).
- **`GroupRoles`** (if idp): section "Roles by group" / `groups.hint` (first match wins; unmapped people lose role). `DataTable` Group (`<code>`) | Tenant role | ArrowUp "Move up" (not on first) → `moveGroupRoleUp`; Trash confirm "People who only have this group lose their role at the next sign-in." → `removeGroupRole`. Empty "No groups mapped; roles are managed on the members page." All group mutations re-read `GET {base}/idp/groups` and `PUT {base}/idp/groups` with the full array.
- **`ScimProvisioning`** (if scim): section "Provisioning (SCIM 2.0)" / `scim.hint`. "SCIM URL for the identity provider: `<code>`" or `scim.noUrl`; muted "{users} people and {groups} groups provisioned."; tokens `DataTable`: Token (name) | Expires (destructive badge "expired" if past, else medium date) | Last used (date+time or `–`) | Ban "Revoke" confirm → `revokeScimToken` (`DELETE {base}/idp/scim/tokens/{id}`); empty "No tokens.". If groups: `PagedTable` (param `groups`) Group | Members.
- **`SsoMembers`** (if idp): section "Accounts" / "Enforce sign-in through the identity provider per member or for everyone."; section action: outline sm "Enforce for all" with confirm → `bindAll` (`POST {base}/idp/bind` `{all:true}` → `{bound, conflicts}`; conflicts returned as a "secret" text "Already bound to another identity provider: …"). `PagedTable` (param `accounts`): Name | E-mail | Sign-in badge (super_admin → outline "super admin – never forced"; bound to this idp → default "single sign-on"; other idp → destructive "other identity provider"; none → secondary "passkey") | action: bound here → LockOpen "Release" → `unbindUser` (`DELETE {base}/idp/bindings/{user}`); unbound → Lock "Enforce" → `bindUser` (`POST {base}/idp/bind` `{user_id}`); super admin / other idp → none.
- sso-actions `run`: success → `revalidatePath('/', 'layout')`.

### Live

- **URL**: `/t/[tenant]/live` (`app/(console)/t/[tenant]/live/page.tsx`); metadata title "Live". Sidebar: Observe › Live (`ActivityIcon`).
- **Purpose**: real-time metrics of the tenant (ADR-0041), refreshed every 2 s.
- **Permissions**: any tenant role (`getTenant` → 404 if not a member). No write actions.
- **Data**: `load<LiveSnapshot>(/tenants/{tenant}/live?window=60)` as the initial value (SSR). `LiveSnapshot = { at, window, rps, error_rate, client_error_rate, p50_ms|null, p95_ms|null, series[{at (unix s), requests, errors}], routes: LiveGroup[], nodes: LiveGroup[] }`; `LiveGroup = { key, rps, error_rate, p95_ms|null }`.
- **Layout**: `PageHeader` title `live.title` ("Live"), description `live.hint`; body = `<LiveDashboard tenant initial>`.
- **Client component `LiveDashboard`** (`components/live-dashboard.tsx`, "use client"):
  - Stream store: module-level `Map<tenant, {source: EventSource, value, listeners}>`; one `EventSource("/t/{tenant}/live/stream")` per tenant, shared by subscribers, closed when the last unsubscribes. `onmessage` parses JSON `LiveSnapshot`, notifies. Read via `useSyncExternalStore(subscribe, () => stream.value ?? initial, () => initial)` (no useEffect).
  - Formatters (locale): number max 1 fraction digit; compact notation; percent max 1 fraction digit; time `timeStyle: medium`. `ms(v)` = `"–"` if null else `"≤ {n} ms"`.
  - **KpiCards** (4):
    1. `live.rps` "Requests/s": value `number(rps)`; hint `live.total` "{count} requests in the window" (count = compact sum of series.requests); sparkline = series.requests bucketed per 10 s (sums).
    2. `live.errorRate` "Server errors": `percent(error_rate)`; hint `live.errorCount` "{count} server errors" (compact sum of series.errors); tone danger >5 %, warning >1 %, else default; sparkline = bucketed errors.
    3. `live.clientErrorRate` "Client errors": `percent(client_error_rate)`; tone warning if >20 %.
    4. `live.latency` "Response time (p95)": `ms(p95_ms)`; hint `"{live.p50} {ms(p50_ms)}"`.
  - **Chart section** (bordered card, `h2` `live.requests` "Requests per second, last {window} s"): recharts stacked `BarChart` h-60 in `ChartContainer`; data per series point `{at: time(at*1000), ok: requests-errors, errors}`; config `ok` "Requests" `var(--chart-1)`, `errors` "Server errors" `var(--chart-5)` (top radius 3); `barCategoryGap=1`; CartesianGrid horizontal only; XAxis `at` minTickGap 48, no tick/axis lines; YAxis integers, width 36; ChartTooltip + ChartLegend; animations off.
  - **Two TopLists** (grid lg:2 cols):
    - `live.routes` "Busiest routes": rows from `routes` — label = key, value = rps, display `"{rps}/s"`, aside `"{percent(error_rate)} · {ms(p95)}"`, tone danger >5 % / warning >1 %; each row links to `/t/{tenant}/traffic?route={key}`; empty `live.quiet` "No requests in the last minute."; footer `live.groupHint` "Requests/s · server errors · p95".
    - `live.nodes` "Gateways": same rows from `nodes`, no links, empty `live.quiet`.

### Live stream (route handler)

- **URL**: `GET /t/[tenant]/live/stream` (`live/stream/route.ts`).
- Opens `controlSocket(/tenants/{tenant}/live/ws?window=60)` (management API WebSocket, snapshot every 2 s, authenticated with the session by `lib/control`) and relays each message as SSE `data: {json}\n\n`.
- Closes the stream on socket close/error; closes the socket on request abort / stream cancel.
- Response headers: `Content-Type: text/event-stream`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`.
- No explicit role check (control plane authorizes the socket).

### Traffic log

- **URL**: `/t/[tenant]/traffic`; metadata "Traffic log". Sidebar: Observe › Traffic log (`ScrollTextIcon`).
- **Purpose**: newest requests first (ADR-0036); filters live in the URL (plain GET form) so views are shareable.
- **Query params** (filters): `status` (`2xx|3xx|4xx|5xx`), `route` (route prefix), `request_id`, `credential` (API key/OAuth client id), `before_at` (ms epoch time cursor). All trimmed; empty ignored. Page size `PAGE = 100`.
- **Permissions**: any role. Auditors don't load API keys (see key ids only, credential filter hidden). Erase action: `entry.role === "admin"` and a `credential` filter is set.
- **Data**:
  - `load<TrafficEntry[]>(/tenants/{tenant}/traffic?limit=100&status=&route=&request_id=&credential=&before_at=)`.
  - `load<ApiKey[]>(/tenants/{tenant}/api-keys)` unless role `auditor` (→ `[]`). Map id → name.
  - `TrafficEntry = { id, at, request_id, route, version, method, status, duration_us, auth: ""|"api_key"|"oauth", credential, client, upstream }`.
- **Header action** (admin + credential filter): `ActionForm` → `eraseCredentialData(tenant, credential)` (`t/[tenant]/actions.ts`): `DELETE /tenants/{tenant}/credentials/{encodeURIComponent(credential)}/data`; submit `apiKeys.eraseData` "Erase recorded data"; confirm `apiKeys.eraseConfirm`; variant outline; on success `revalidatePath(/t/{tenant}, "layout")`, error → form error.
- **Summary block** (only if entries > 0):
  - Card: `h2` `traffic.summary` "The {count} requests shown"; right: `p50 {x} ms · p95 {y} ms` (`percentileMs` over `duration_us`, `–` if none).
  - `ShareBar` of status classes (`statusShares`: 2xx/3xx/4xx/5xx with counts>0, colors `--chart-2/4/3/5`); each share links to the current filter with `status=<class>` (limit/before_at dropped); format `"{count} · {percent}"`.
  - Grid lg:2: `TopList` `traffic.topRoutes` "Routes" (top 8 routes by count, link to `route=` filter, empty "–"); `TopList` `traffic.topClients` "Clients" (top 8 `client` values, no links).
- **Filter form** (`<form action="">` GET, keyed by query string so it resets):
  | Label | name | control | default |
  |---|---|---|---|
  | `traffic.status` "Status" | `status` | NativeSelect: "" = `traffic.allStatuses` "all", 2xx, 3xx, 4xx, 5xx | current |
  | `traffic.route` "Route prefix" | `route` | Input w-56, placeholder `api.example.com/orders` | current |
  | `traffic.credential` "API key" (only if keys loaded and non-empty) | `credential` | NativeSelect: "" = "all", then key id→name | current |
  | `traffic.requestId` "Request id" | `request_id` | Input w-80 mono xs | current |
  Buttons: submit `traffic.filter` "Filter" (outline); `traffic.reset` "Reset" (ghost link to `?`) shown when any filter except `before_at` set.
- **Table** (`DataTable`), empty `traffic.empty` "No requests in the traffic log.":
  | Column | Content |
  |---|---|
  | `traffic.at` "Time" | `dateStyle short, timeStyle medium`, nowrap |
  | `traffic.status` "Status" | Badge with status code; variant by class: 2→secondary, 3→outline, 4→outline, 5→destructive, else outline |
  | `traffic.request` "Request" | muted method + `<code>route</code>`, xs |
  | `traffic.duration` "Duration" | `{duration_us/1000} ms` (1 decimal), tabular |
  | `traffic.caller` "Credential" | if credential: key name (only when auth=api_key and known) above `<code>` id (xs muted); else muted `traffic.none` "none" |
  | `traffic.client` "Client network" | `<code>` client |
  | `traffic.upstream` "Target" | `<code>` upstream or "–" |
  | `traffic.requestId` "Request id" | link `?request_id=<id>` showing last 12 chars, mono xs muted, title = full id |
- **Pagination**: if `entries.length === 100`, outline button link `traffic.older` "Older requests" → same filters + `before_at = Date.parse(last.at)` (time cursor because ids of different gateways/regions aren't comparable).

### Audit log

- **URL**: `/t/[tenant]/audit`. Sidebar: Observe › Audit (`HistoryIcon`). No metadata title.
- **Query**: `before` (digits only; seq cursor). Page size 50.
- **Permissions**: any role sees the page; control plane enforces read rights (load errors → `[]`).
- **Data**: `load<AuditRecord[]>(/tenants/{tenant}/audit?limit=50&newest=true[&before=N])` `.catch(() => [])`. `AuditRecord = { seq, id, at, actor_user_id, action, subject, before, after, hash }`.
- **Header**: `audit.title` "Audit log", `audit.hint`; `ActionForm` → `exportAudit(tenant, entry.tenant.slug)`: `controlText(GET /tenants/{tenant}/audit/export)` → returns `{ok, download: {name: "opngw-audit-{slug}.jsonl", type: "application/x-ndjson", base64}}` (ActionForm triggers browser download); submit `audit.export` "Export (JSON Lines)", `success={false}` (no success message), outline.
- **Table**: columns `audit.at` "Time" (short/medium), `audit.action` "Action" (`<code>`), `audit.subject` "Object" (`<code>` xs), `#` (`<code>` seq, muted, `title=hash`). Empty `audit.empty` "No entries.".
- **Pagination**: `audit.newest` "Newest entries" (link `?`) when a cursor is set; `audit.older` "Older entries" (link `?before={records[49].seq}`) when 50 rows returned. Both outline Buttons with `nativeButton={false}`.

### Tenant members

- **URL**: `/t/[tenant]/members`; metadata "Members". Sidebar: Manage › Members (`UsersIcon`, admin only).
- **Purpose**: tenant RBAC. Org owners/admins have access via the org (implicit admin); others via a direct tenant role.
- **Permissions**: `entry.role !== "admin"` → `notFound()`. Own row editable only if the user is also org owner/admin (tenant admins can't change their own role).
- **Query**: `page` (PagedTable).
- **Data**: `load<Member<TenantRole>[]>(/tenants/{tenant}/members)`, `load<Member<OrgRole>[]>(/organizations/{org}/members)` (org = `entry.tenant.organization_id`), plus `getMe()`.
  - `viaOrg` = org members with role owner/admin; `direct` = tenant members not in viaOrg; `candidates` = org members that are not owner/admin and not yet tenant members.
- **Header action** (only if candidates > 0): `CreateDialog` trigger/title/submit `members.add` "Add member", description `members.addHint`; action `addTenantMember(tenant)` (`settings/actions.ts`): `PUT /tenants/{tenant}/members/{user}` body `{role}`; fields:
  - `user` SelectField `members.person` "Person", required, options `"{display_name} ({email})"`.
  - `role` SelectField `common.role`, default `viewer`, options TENANT_ROLES (`admin, editor, operator, viewer, auditor`) labelled `roles.tenant.<r>`.
  - `run()` → `revalidatePath("/", "layout")`.
- **PagedTable** columns: `members.person` "Person", `common.role`, `members.access` "Access", "" (actions). Empty "–".
  - Person cell: bold display_name (+ muted " (you)" `members.you` for self), muted email.
  - viaOrg rows: Badge default `roles.tenant.admin`; access muted `"{members.viaOrg} ({roles.org.<role>})"` ("Through the organization (Owner)"); no actions.
  - direct rows: Badge default if admin else secondary, `roles.tenant.<role>`; access muted `members.direct` "Tenant role"; actions if editable:
    - `CreateDialog` icon `UserCogIcon`, trigger `members.changeRole` "Change role", title `"Change role: {name}"`, action `setTenantRole(tenant, user)` → `PUT /tenants/{tenant}/members/{user}` `{role}`; field `role` SelectField default current role.
    - `ActionForm` `removeTenantMember(tenant, user)` → `DELETE /tenants/{tenant}/members/{user}`; submit `members.remove` "Remove", icon `UserMinusIcon` (no confirm).
- **Section** `members.roles` "Roles" / `members.rolesHint` "What each tenant role may do.": DataTable `common.role` | `members.access` listing each TENANT_ROLE with `roles.tenant.<r>` (medium) and `roles.tenant.<r>.hint` (muted).

### Log export

- **URL**: `/t/[tenant]/log-exports`; metadata "Log export". Sidebar: Manage › Log export (`SendIcon`, admin only).
- **Purpose**: destinations receiving tenant logs (ADR-0040): webhook, syslog, OTLP, with delivery status.
- **Permissions**: `entry.role !== "admin"` → `notFound()`.
- **Data**: `load<LogExport[]>(/tenants/{tenant}/log-exports)`. `LogExport = { id, tenant_id, name, kind: webhook|syslog|otlp, endpoint, streams: (traffic|security_events|audit)[], enabled, created_at, last_success_at, last_error }`.
- **Header**: `exports.title` "Log export", `exports.hint`. `CreateDialog` trigger/title `exports.new` "New destination", description `exports.newHint`, submit `common.create`; action `createLogExport(tenant)`:
  | Field | name | type | rules/default |
  |---|---|---|---|
  | `common.name` | `name` | text | required, maxLength 100, placeholder "SIEM" |
  | `exports.kind` "Kind" (hint `exports.kindHint`) | `kind` | select webhook/syslog/otlp (`exports.kind.<k>`: "Webhook", "Syslog", "OpenTelemetry (OTLP)") | default webhook |
  | `exports.endpoint` "Endpoint" (hint) | `endpoint` | text | required, placeholder `https://logs.example.com/opngw` |
  | per stream | `streams` (multi) | checkbox id `stream-<s>`, label `exports.stream.<s>` ("Traffic log", security events, "Audit log") | `traffic` checked |
  | `exports.token` "Token (OTLP)" (hint) | `token` | password, autocomplete off | optional → null if empty |
  - API: `POST /tenants/{tenant}/log-exports` body `{name, kind, endpoint, streams[], token|null}` → `{secret|null}`; if secret (webhook signing key) returned → `{ok, secret}` shown once by the dialog; `revalidatePath(/t/{tenant}/log-exports)`.
- **Table**, empty `exports.empty` "No destinations: logs stay in opngw.":
  | Column | Content |
  |---|---|
  | `common.name` | bold name + `<code>` endpoint (xs muted) |
  | `exports.kind` | `exports.kind.<kind>` |
  | `exports.streams` "Data" | outline Badge per stream |
  | `exports.status` "Status" | Badge: disabled → outline `exports.paused` "paused"; enabled+last_error → destructive `exports.failing` "failing"; else success `exports.active` "active". Then last_error (truncate max-w-64, destructive, title=full). Then muted `exports.lastSuccess` "Last delivery {at}" (short/medium) or `exports.nothingSent` "Nothing sent yet". |
  | actions | `ActionForm` `setLogExportEnabled(tenant, id, !enabled)` → `PUT /tenants/{tenant}/log-exports/{id}` `{enabled}`, label `exports.pause`/`exports.resume`, icon `PowerIcon`; `ActionForm` `deleteLogExport(tenant, id)` → `DELETE …/log-exports/{id}`, label `common.delete`, confirm `exports.deleteConfirm`, icon `Trash2Icon`. Both revalidate `/t/{tenant}/log-exports`. |

### Data retention

- **URL**: `/t/[tenant]/retention`; metadata "Data retention". Sidebar: Manage › Retention (`ArchiveXIcon`, all roles).
- **Purpose**: retention periods (ADR-0038) and evidence of deletions (from audit log).
- **Permissions**: admin edits; admin + auditor see deletions; other roles see periods read-only.
- **Data**: `load<Retention>(/tenants/{tenant}/retention)` (`{traffic_days, security_event_days, usage_days}`); if admin or auditor: `load<AuditRecord[]>(/tenants/{tenant}/audit?action=retention.delete&newest=true&limit=100)`.
- **Header**: `retention.title` "Data retention", `retention.hint`.
- **Section** `retention.periods` "Periods" / `retention.periodsHint`:
  - Admin: `ActionForm` (card styled) → `setRetention(tenant)`: `PUT /tenants/{tenant}/retention` body `{traffic_days, security_event_days, usage_days}` as Numbers; `revalidatePath(/t/{tenant}/retention)`; submit `common.save`. Three number TextFields in grid sm:3, required, default current, hint `retention.range` "{min}–{max} days":
    | name | label key | min | max |
    |---|---|---|---|
    | `traffic_days` | `retention.traffic_days` | 1 | 90 |
    | `security_event_days` | `retention.security_event_days` | 1 | 365 |
    | `usage_days` | `retention.usage_days` | 30 | 400 |
  - Others: DataTable `retention.data` "Data" | `retention.days` "Days" (tabular).
- **Section** `retention.deletions` "Deletions" / `retention.deletionsHint` (admin/auditor): DataTable columns `retention.at` "Time" (short/medium), `retention.kind` "Data" (`after.kind` ∈ traffic_log/security_events/version_usage → `retention.kind.<k>`, else raw or "–"), `retention.before` "Older than" (`<code>` after.before or "–"), `retention.deleted` "Records deleted" (number of `after.deleted`, default 0). Empty `retention.noDeletions` "Nothing has expired yet.".

### Settings shell (layout)

- **File**: `app/(console)/settings/layout.tsx`. Every `/settings/*` page renders as a full-screen modal over the console: `fixed inset-0 z-40 bg-black/30 (dark: /60) p-0 sm:p-3`, inner `role="dialog" aria-modal aria-label="Settings"`, rounded-xl + border on sm+, shadow-2xl. Left `SettingsNav`, right scroll area with centred column `max-w-4xl`, `px-4 pt-16 pb-10 sm:px-8 md:pt-10`.
- **Data**: `getMe()`.
- **`SettingsNav`** (client, `components/settings-nav.tsx`):
  - Groups: `settings.profile` "Profile" → General `/settings` (SlidersHorizontalIcon), `settings.security` "Sign-in & security" `/settings/security` (LockIcon), `sessions.title` "Active sessions" `/settings/sessions` (ClockIcon), `tokens.title` "API tokens" `/settings/tokens` (KeyRoundIcon). `settings.account` "Account" (only if user has any organization) → if user is owner/admin of any org: `settings.members` `/settings/members` (UsersIcon), `domains.title` `/settings/domains` (GlobeIcon); always `settings.tenants` `/settings/tenants` (BuildingIcon).
  - Mobile (<md): horizontal scrolling pill bar at top (`pr-12` for close button). Desktop: w-64 sidebar with group labels, active link `bg-sidebar-accent font-medium`, `aria-current="page"`; footer with `UserAvatar` + name + email.
  - Links use `replace` so closing returns to the console page that opened settings.
  - Close button (ghost icon-sm, XIcon, top-right, `aria-label common.close`): `router.back()` if history > 1 else `router.push("/")`. Escape key does the same, unless a `[data-slot=create-dialog]` is open (listener registered via ref callback on the button).

### Settings › General

- **URL**: `/settings`; metadata "Settings".
- **Data**: `getMe()`, locale.
- **Header**: `settings.title` "Settings", description = user email.
- **Section `settings.general`** (SettingsCard rows): `common.name` → display_name; `common.email` → email; `settings.organizations` → comma list `"{org name} ({roles.org.<role>})"` (or name alone if no role), "–" if none.
- **Section `privacy.title` "Your data"** / `privacy.hint`:
  - Row `privacy.export` "Download your data" (desc `privacy.exportHint`): `ActionForm` `exportMyData` (`settings/actions.ts`): `GET /me/export` → download `opngw-account.json` (`application/json`, pretty-printed); submit `privacy.download` "Download", `success={false}`, outline.
  - Row `privacy.erase` "Delete account" (desc `privacy.eraseHint`): `CreateDialog compact` trigger/title `privacy.erase`, description `privacy.eraseConfirm`, submit `privacy.eraseSubmit` "Delete account permanently"; field `email` (type email, required, placeholder = own email); action `eraseAccount`: `DELETE /me` body `{email}`; on success `clearSession()` + `redirect("/login")`; error → form.
- **Section `settings.preferences`**: row `nav.language` → `LanguageSelect locale` (client, sets locale cookie via `setLocale`); row `settings.appearance` "Appearance" → `ThemeSelect` (System/Light/Dark).

### Settings › Sign-in & security

- **URL**: `/settings/security`.
- **Data**: `load<PasskeyInfo[]>(/me/passkeys)` (`{id, name, created_at, last_used_at}`), `load<{remaining}>(/me/recovery-codes)`.
- **Header**: `settings.security`, description = email.
- **Section `settings.passkeys` "Passkeys"**:
  - DataTable: `settings.passkeyName` "Label" | `settings.lastUsed` "Last used" (dateStyle medium, or `common.never`) | delete `ActionForm` `removePasskey(id)` → `DELETE /me/passkeys/{id}` (icon Trash2Icon, label `common.delete`) — only rendered if more than one passkey exists (can't remove the last).
  - SettingsCard row `settings.addPasskey`: `PasskeyForm mode="create"` start `passkeyStart` (`POST /me/passkeys/start` `{name}` → `{ok, ceremony}`), finish `passkeyFinish(ceremonyId, credential)` (`POST /me/passkeys/finish` `{ceremony_id, credential}`), submit `settings.addPasskey`; field `name` (`settings.passkeyName`, required, maxLength 100, placeholder "MacBook"). PasskeyForm runs `navigator.credentials.create`; errors: SecurityError → `auth.ceremonyWrongOrigin`, InvalidStateError → `auth.passkeyExists`, else `auth.ceremonyCancelled` with retry button; unsupported → `auth.noPasskeySupport`.
- **Section `recovery.title` "Recovery codes"**: row label `recovery.remaining` "Unused codes: {count}", description `recovery.hint`; `ActionForm` `generateRecoveryCodes` → `POST /me/recovery-codes` → `{codes[]}`; returns `secret = codes.join("\n")` (shown once by ActionForm's secret display); submit `recovery.generate`, outline.
- All `settings/actions.ts` `run()` helpers: catch → `{error: errorMessage}`; success → `revalidatePath("/", "layout")`, `{ok: true}`.

### Settings › Active sessions

- **URL**: `/settings/sessions`.
- **Data**: `load<SessionInfo[]>(/account/sessions)` (`{id, created_at, last_seen_at, expires_at, persistent, current}`), `load<AppLogin[]>(/me/app-logins)` (`{id, label, created_at, last_used_at, expires_at, push, current}`).
- **Header**: `sessions.title`, description = email.
- **Section `sessions.title`** / `sessions.hint`: DataTable `sessions.started` | `sessions.lastSeen` "Last activity" | `sessions.expires` | `sessions.kind` "Type" | actions. Dates `dateStyle medium, timeStyle short`. Type = `sessions.persistent` "stay signed in" / `sessions.temporary` "temporary" + secondary Badge `sessions.current` "this device" for the current one. Action (not for current): `ActionForm` `revokeSession(id)` (`settings/actions.ts`) → `DELETE /account/sessions/{id}`, label `sessions.revoke` "Sign out", icon BanIcon.
- **Section `sessions.apps` "Mobile app"** (only if app logins exist) / `sessions.appsHint`: DataTable `sessions.device` (label) | `sessions.lastSeen` (last_used_at ?? created_at) | `sessions.expires` | `sessions.notifications` ("✓" if push else "–") | `ActionForm` `revokeAppLogin(id)` (`settings/sessions/actions.ts`) → `DELETE /me/app-logins/{id}`, revalidate `/settings/sessions`, label `sessions.revoke`, BanIcon.

### Settings › API tokens

- **URL**: `/settings/tokens`.
- **Data**: `load<ManagementToken[]>(/me/tokens)` (`{id, name, tenant_id, scopes[], created_at, expires_at, last_used_at, expired}`), `load<RegistryLogin[]>(/me/registry-logins)` (`{id, label, management_token_id, created_at, last_used_at, expires_at}`). Tenants list from `me` as `"{org} / {tenant}"`.
- **Header**: `tokens.title` "API tokens", description = email. `CreateDialog` (only if user has ≥1 tenant) trigger/title `tokens.new` "New token", description `tokens.hint`, submit `common.create`, action `createToken`:
  | Field | name | type | default |
  |---|---|---|---|
  | `common.name` | `name` | text, required, maxLength 100, placeholder "deploy pipeline" | |
  | `tokens.tenant` | `tenant_id` | select of tenants, required | first |
  | scopes | `scopes` (multi) | checkbox per scope, label `<code>{scope}</code>`, hint `tokens.scope.<scope>` | `config:read` checked |
  | `tokens.validFor` | `expires_in_days` | select 30/90/180/365 labelled `tokens.days` "{days} days" | 90 |
  Scopes: `config:read, config:write, config:deploy, audit:read, people:read, people:manage, registry:pull, registry:push`.
  API `POST /me/tokens` `{name, tenant_id, scopes[], expires_in_days:Number}` → `{secret}`; returns `{ok, secret}` (shown once); revalidate `/settings/tokens`.
- **Section `tokens.title`** / hint: DataTable `common.name` (bold) | `tokens.tenant` (label or raw id) | `tokens.scopes` (`<code>` space-joined) | `tokens.expires` (destructive Badge `tokens.expired` if expired, else date medium) | `tokens.lastUsed` (date or `tokens.never`) | `ActionForm` `revokeToken(id)` → `DELETE /me/tokens/{id}`, label `tokens.revoke`, BanIcon. Empty `tokens.empty` "No tokens yet.".
- **Section `registry.logins` "Registry logins"** / `registry.loginsHint`: DataTable `common.name` (label) | `registry.lastUsed` | `registry.expires` | `ActionForm` `revokeRegistryLogin(id)` → `DELETE /me/registry-logins/{id}`, label `registry.revoke`, confirm `registry.revokeConfirm` "Revoke this login? docker has to sign in again.", BanIcon. Empty `registry.noLogins`.

### Settings › Members (organization)

- **URL**: `/settings/members`; metadata "Members". Visible in nav only for org owners/admins.
- **Query**: `q` (search name/email via `matches`), `page-<orgSlug>` per org table.
- **Data**: for each managed org (role owner/admin): `load<Member<OrgRole>[]>(/organizations/{org}/members)`; and for each of its tenants `load<Member<TenantRole>[]>(/tenants/{tenant}/members)`.
- **Rules**: only owners may grant/change the owner role (`assignable(role)` = ORG_ROLES `owner, admin, compliance, member` minus owner unless caller is owner). Row changeable if not self and (member not owner or caller is owner). Owners/admins are implicit admins of all tenants.
- **Header**: `settings.members`, `settings.membersHint`. `CreateDialog` (if managed > 0) trigger/title `settings.inviteMembers` "Invite members", submit `settings.invite` "Invite", action `invite`:
  | Field | name | type | default |
  |---|---|---|---|
  | `common.email` | `email` | email, required | |
  | `settings.organization` | `organization` (OrganizationField; select or hidden if one) | managed orgs | |
  | `common.role` | `org_role` | select assignable org roles (if one managed org: per its role, else as owner) | `member` |
  | `nav.tenant` | `tenant_id` | select "" = `common.none`, optgroups per org with tenants | "" |
  | `settings.tenantRole` | `tenant_role` | select TENANT_ROLES | `viewer` |
  API `POST /organizations/{org}/invitations` `{email, org_role, tenant_id|null, tenant_role|null (only if tenant)}` → `{url}`; returns `{ok, secret: url}` (invite link shown once/copyable); revalidate `/settings`.
- **SearchBar**: placeholder `settings.searchEmail` "Search by name or e-mail…", value `q`, reload label `search.reload`.
- **Per org `SettingsSection` (title = org name)** with `PagedTable` (param `page-<slug>`, keeps other params): columns `common.name` | `common.role` | `settings.tenantAccess` "Tenant access" | actions; empty "–".
  - Name: bold display_name + muted email.
  - Role: Badge default if owner else secondary, `roles.org.<role>`.
  - Tenant access: owner/admin → muted `settings.allTenants` "All tenants as admin"; else outline Badges `"{tenant}: {roles.tenant.<role>}"` per granted tenant; none → muted `settings.noAccess` "No access".
  - Actions (if changeable):
    - `CreateDialog` icon UserCogIcon, trigger `members.changeRole`, title `"Change role: {name}"`, description `roles.org.<role>.hint`, action `setOrgRole(org, user)` → `PUT /organizations/{org}/members/{user}` `{role}`; field `role` select of assignable roles, default current.
    - If not implicit and org has tenants: `CreateDialog` icon ShieldIcon, trigger `settings.editAccess` "Edit access", description `settings.accessHint`, action `setTenantAccess(user, tenants[{id, role}])`; one SelectField per tenant `name="tenant:<id>"` label tenant name, options "" = `settings.noAccess` + TENANT_ROLES, default current or "". Server: for each changed tenant `PUT /tenants/{id}/members/{user}` `{role}` or `DELETE` when empty.
    - `ActionForm` `removeMember(org, user)` → `DELETE /organizations/{org}/members/{user}`, label `members.remove`, UserMinusIcon (no confirm).

### Settings › Domains

- **URL**: `/settings/domains`; metadata "Domains". Nav: org owners/admins only.
- **Purpose** (ADR-0043): prove org domains via DNS TXT; a verified domain with a home tenant enables just-in-time members via that tenant's IdP.
- **Data**: per managed org `load<OrgDomain[]>(/organizations/{org}/domains)` (`{organization_id, domain, record_name, record_value, tenant_id, tenant_role, created_at, verified_at}`).
- **Header**: `domains.title`, `domains.hint`. `CreateDialog` (managed > 0) `domains.add` "Add domain" / `domains.addHint`, action `addDomain`: fields `organization` (OrganizationField), `domain` (required, placeholder `example.com`); `POST /organizations/{org}/domains` `{domain}`.
- **Per org section** DataTable `domains.domain` | `domains.status` | `domains.home` "Home tenant" | actions; empty `domains.empty` "No domains.".
  - Domain: `<code>` bold.
  - Status: verified → success Badge `domains.verified`; else warning Badge `domains.pending` "waiting for the TXT record" + `domains.record` "Create this TXT record:" + `<code>` record_name + `SecretValue` (copyable) record_value.
  - Home: tenant name + muted `roles.tenant.<tenant_role>`, or muted `domains.noHome` "no just-in-time members".
  - Actions: unverified → `ActionForm` `verifyDomain(org, domain)` → `POST /organizations/{org}/domains/{domain}/verify`, label `domains.verify`, BadgeCheckIcon. Verified → `CreateDialog` icon UserPlusIcon trigger `domains.setHome` "Just-in-time members", title `"…: {domain}"`, description `domains.homeHint`, action `setDomainHome(org, domain)`: fields `tenant_id` (select "" = noHome + org tenants, default current) and `role` (`settings.tenantRole`, TENANT_ROLES, default current or viewer); `PUT /organizations/{org}/domains/{domain}/home` body `{tenant_id, role}` or `{tenant_id: null}`. Always `ActionForm` `removeDomain(org, domain)` → `DELETE /organizations/{org}/domains/{domain}`, confirm `domains.removeConfirm`, Trash2Icon.

### Settings › Tenants

- **URL**: `/settings/tenants`; metadata "Tenants". Query `transfer` ∈ `busy|passphrase|failed` → destructive Alert with `transfer.busy` / `transfer.wrongPassphrase` / `transfer.failed`.
- **Data**: `getMe()`, `load<string[]>(/regions)`.
- **Header**: `settings.tenants`, `settings.tenantsHint`. If user manages any org: `TenantImport` (client) and `CreateDialog` `settings.newTenant` "New tenant", action `createTenant`: fields `organization` (OrganizationField), `name` (required, max 100), `slug` (`settings.slug`, required, pattern `[a-z0-9-]{1,63}`); `POST /organizations/{org}/tenants` `{name, slug}`.
- **Per org section** (all orgs of the user): DataTable `common.name` (link `/t/{id}`, class `link-cell`) | `settings.slug` (`<code>`) | `common.role` (secondary Badge `roles.tenant.<role>` or "–") | `region.title` "Data region" (outline Badge region, or muted `region.none` "not pinned") | actions (org owner/admin only):
  - If no region and regions exist: `CreateDialog` icon MapPinIcon, `region.pin` "Pin to a region", description `region.pinHint`, submit `region.pinSubmit` "Pin permanently", action `setTenantRegion(org, tenant)` → `PUT /organizations/{org}/tenants/{tenant}/region` `{region}`; field `region` select required (id `region-<tenant>`). One-time (ADR-0042).
  - `TenantExport tenant name`.
- **`TenantExport`** (client, `components/tenant-transfer.tsx`): ghost icon button (DownloadIcon, tooltip `transfer.export`) opens Dialog `"Export: {name}"` / `transfer.exportHint`; plain HTML `<form method="post" action="/settings/tenants/{tenant}/export">` with `passphrase` (password, autocomplete new-password, required, minLength 12, maxLength 1024, hint `transfer.passphraseHint`); submit `transfer.download` "Download archive". Browser downloads the stream directly.
- **`TenantImport`** (client): outline button `transfer.import` "Import tenant" (UploadIcon) → Dialog with `transfer.importHint`; fields `org` (select required), `archive` (file, accept `.opngw-tenant`, required), `passphrase` (password, required, 12–1024), `name` (optional, max 100, hint `transfer.nameHint`), `slug` (optional, pattern `[a-z0-9-]{1,63}`, hint `transfer.slugHint`). On submit: `fetch(POST /settings/tenants/import?org=&name=&slug=)` with raw file body, headers `content-type: application/octet-stream`, `x-transfer-passphrase: encodeURIComponent(passphrase)` (not `x-opngw-*`, gateway strips those). Error → destructive Alert with `message` or statusText (network → `transfer.failed`); success → Alert `transfer.imported` (name, objects, backups from `data.objects`/`data.backup_files`) + `router.refresh()`. Button shows `transfer.importing` while pending, disabled.

### Tenant export (route handler)

- **URL**: `POST /settings/tenants/[tenant]/export` (`route.ts`).
- Rejects with 403 unless `fromConsole(request)` (`Sec-Fetch-Site: same-origin`, or `Origin === PUBLIC_ORIGIN` when the header is absent).
- Reads form `passphrase`; `controlFetch(POST /tenants/{tenant}/export, json {passphrase})` with the session.
- Not OK → 303 redirect to `{PUBLIC_ORIGIN}/settings/tenants?transfer=` `busy` (409) / `passphrase` (400) / `failed` (other).
- OK → streams body with `content-type: application/octet-stream`, `cache-control: no-store`, `x-content-type-options: nosniff`, copying `content-disposition` and `content-length`. Console keeps no copy.

### Tenant import (route handler)

- **URL**: `POST /settings/tenants/import?org=&name=&slug=`.
- 403 JSON `{message: "forbidden"}` unless `fromConsole`.
- Streams request body to `controlFetch(POST /organizations/{org}/tenants/import[?name=&slug=])` with `content-type: application/octet-stream`, `x-opngw-passphrase: <x-transfer-passphrase header>` (still percent-encoded).
- Returns control's status and body; `content-type` passthrough (default application/json), `cache-control: no-store`.

### Registry device login

- **URL**: `/registry/device?code=&done=` (`app/(console)/registry/device/page.tsx`); inside the console shell (signed-in).
- **Purpose**: verification_uri of `opngw registry login` device flow (ADR-0077, RFC 8628).
- **Header** always: `device.title` "Approve a registry login", `device.hint`.
- **States**:
  1. `done=approved|denied` → `EmptyState` icon CheckCircle2Icon / XCircleIcon, title `device.approved` "Approved. You can return to the terminal." / `device.denied`.
  2. No `code` → GET form (card, max-w-sm): label `device.enter` "Enter the code shown in the terminal", Input `code` required, autocomplete off, autocapitalize characters, placeholder `ABCD-EFGH`, mono uppercase; submit `device.lookup` "Continue".
  3. `code` → `load<RegistryDevice>(/registry/device/{code})` (404 → null). Null or status ≠ pending → EmptyState TerminalIcon `device.unknown`.
  4. Pending → `Panel` title `device.code`: big mono centred user_code (2xl, tracking-widest); `SummaryRow`s `device.client`, `device.requested` (created_at), `device.expires` (dates medium/short). Buttons: `ActionForm` `decide(user_code, "approve")` submit `device.approve`; `ActionForm` `decide(user_code, "deny")` submit `device.deny` outline; both `success={false}`.
- **Action `decide(code, decision)`** (`registry/device/actions.ts`): `POST /registry/device/{code}/{approve|deny}`; error → form; success → `redirect(/registry/device?code=…&done=approved|denied)`.

### Deploy link (tenant picker)

- **URL**: `/deploy?repository=&branch=&path=` (`app/(console)/deploy/page.tsx`).
- **Purpose**: target of "Deploy to opngw" buttons; pick a tenant.
- **Data**: `getMe()`; tenants filtered by `canWrite` (admin/editor), labelled `"{org} / {tenant}"`.
- Exactly one tenant → `redirect(/t/{id}/deploy?{non-empty params})`. Otherwise `PageHeader` `deploy.title` "Deploy a repository" / `deploy.pickTenant` "Choose the tenant to deploy into." and an underlined link list to `/t/{id}/deploy?{params}` (no empty state if zero).

### Console home

- **URL**: `/` (`app/(console)/page.tsx`): `getMe()`, redirect to the first tenant `/t/{id}` across orgs, or `/settings` if none.

### Auth layout

- **File**: `app/(auth)/layout.tsx` (wraps `/login`, `/invite/[token]`, `/app/authorize`). No session required.
- Centred `main` (`h-svh`, overflow-y-auto, px-4 sm:px-12) with a radial primary-tinted glow at top (h-72, 7 % primary). Card column `max-w-[400px]`: rounded `calc(var(--radius)*2.2)`, border, layered shadows (stronger in dark), forces `form>button[type=submit]` full width. Footer strip inside card: `auth.securedBy` "Secured by" + `OpngwLogo size="sm"` (opacity 85). Below card: `AuthPreferences` (language/theme switch).

### Login

- **URL**: `/login?error=&next=`; metadata "Sign in".
- `next` sanitized by `safeNext` (relative console path only; no `//`, `/\`, control chars, ≤2048).
- **Display**: wordmark images `/brand/opngw-black.png` (light) and `/brand/opngw-white.png` (dark), h-22px; h1 `auth.signInTitle` "Sign in"; description `auth.signInHint` "Sign in with your passkey."; `error=sso` → destructive `role=alert` text `sso.failed`.
- **Passkey form** (`PasskeyForm mode="get"`): hidden `next` if present; `email` (type email, autocomplete `username webauthn`, h-10, required, autofocus); `stay_signed_in` checkbox `auth.staySignedIn` "Stay signed in on this device (30 days)" default checked. Submit: KeyRoundIcon + `auth.continue` "Continue with passkey" (h-10, left-aligned).
  - `loginStart` (`(auth)/actions.ts`): `POST /auth/login/start` `{email, stay_signed_in: on}` → `{method:"passkey", ceremony_id, options}` or `{method:"sso", redirect, state}`. SSO: `bindSso(state)` (cookie `__Host-opngw_sso`/`opngw_sso`, httpOnly, secure, SameSite=None, 10 min), `rememberNext(next)` (cookie `opngw_next`, lax, 10 min) → client does `window.location.assign(redirect)`. Passkey: browser `navigator.credentials.get`.
  - `loginFinish(next, ceremonyId, credential)` → `controlSignIn(POST /auth/login/finish, {ceremony_id, credential})` (relays session cookie: httpOnly, SameSite=Strict, Max-Age from control) → `redirect(next ?? "/")`.
- **Recovery** (`<details>` "Sign in with a recovery code" `recovery.useCode`, chevron rotates): `ActionForm` `recoveryLogin`, submit `recovery.signIn` outline; fields `email` (id recovery-email, autocomplete username, required), `code` (`recovery.code`, autocomplete one-time-code, required, placeholder `XXXX-XXXX-XXXX-XXXX`), `stay_signed_in` checkbox (default off). → `controlSignIn(POST /auth/recovery, {email, code, stay_signed_in})` → `redirect("/settings")`.

### Invitation

- **URL**: `/invite/[token]`; metadata "Invitation".
- **Data**: `control<Preview>(GET /invitations/{token})` (`{organization_name, email, existing_user, expires_at}`); failure → Card MailIcon `error.notFound` + `invite.invalid` "This invitation is invalid or has expired.".
- **Display**: Card title MailIcon + `invite.title` "Join {organization}", description `invite.hint` "You were invited as {email}.".
  - Existing user: muted `invite.existing` "An account with this e-mail exists. Sign in, then accept the invitation." + `ActionForm` `inviteAccept(token)` submit `invite.accept`: `POST /invitations/{token}/accept`; 401 → `redirect(/login?next=/invite/{token})`; other error → form; success → `redirect("/")`.
  - New user: `PasskeyForm mode="create"` with `display_name` (Label `setup.displayName` "Your name", autocomplete name, required); `inviteStart(token)` → `POST /invitations/{token}/start` `{display_name}` → ceremony; `inviteFinish(token)` → `controlSignIn(POST /invitations/{token}/finish, {ceremony_id, credential})` → `redirect("/")`; submit `invite.create` "Create account with passkey".

### Mobile app authorize

- **URL**: `/app/authorize?redirect_uri=&code_challenge=&code_challenge_method=&state=&name=`; metadata "Sign in to the app" (ADR-0078).
- **Validation** (`params.ts` `appRequest`): `redirect_uri === "opngw://auth"`, `code_challenge_method === "S256"`, challenge `^[A-Za-z0-9_-]{43}$`, state 1–512 chars; `name` trimmed, max 100, default "opngw app". Invalid → Card `appAuth.invalidTitle` / `appAuth.invalid`.
- **Session**: `control<Me>(/me)`; 401 → `redirect(/login?next={encodeURIComponent("/app/authorize?…")})`.
- **Display**: SmartphoneIcon, h1 `appAuth.title` "Sign in to the opngw app", description `appAuth.question` (name, email). Plain `<form method="post" action="/app/authorize/decide">` with hidden `redirect_uri=opngw://auth`, `code_challenge`, `code_challenge_method=S256`, `state`, `name`; buttons `name="decision"` value `allow` (`appAuth.allow`) and `deny` (`appAuth.deny`, outline), h-10 full width. Footnote `appAuth.hint`.

### App authorize decision (route handler)

- **URL**: `POST /app/authorize/decide`.
- 403 text "forbidden" unless `fromConsole`; revalidates the form with `appRequest` (400 "invalid request").
- `decision=allow` → `control(POST /me/app-logins/authorize, {code_challenge, name})` → `{code}`; location `opngw://auth?code=&state=`; failure → `?error=server_error&state=`. Deny → `?error=access_denied&state=`.
- Responds with a tiny HTML page (`meta http-equiv=refresh` to the escaped location + "Open the app" link) instead of a redirect, because CSP `form-action 'self'` also covers redirects of form posts. Headers: `text/html; charset=utf-8`, `no-store`, `referrer-policy: no-referrer`.

### Mobile API proxy (route handler)

- **URL**: `GET|POST|PUT|PATCH|DELETE /api/v1/[...path]`.
- Forwards to `${OPNGW_CONTROL_URL ?? http://127.0.0.1:8080}/api/v1/{path segments encoded}{search}`; only headers `authorization`, `content-type`, `accept`; cookies never forwarded (ADR-0009).
- Without `Authorization: Bearer …` only `POST app/token` (code exchange) passes; else 401 JSON `{error: "unauthorized", message: "sign-in required"}`.
- Body max 1 MiB (413). `cache: no-store`, `redirect: manual`. Response: status + body + `content-type`, `cache-control: no-store`.

### GitHub webhook (route handler)

- **URL**: `POST /api/github/webhook` (ADR-0059). Body ≤5 MiB (413); forwards unchanged to `{CONTROL_URL}/api/v1/github/webhook` with `content-type: application/json` + `x-github-event`, `x-github-delivery`, `x-hub-signature-256`; control checks the signature. Returns only control's status (empty body).

### OIDC SSO callback (route handler)

- **URL**: `GET /auth/sso/callback?state=&code=`.
- `takeSsoBinding()` (single-use browser state cookie), `controlSignIn(POST /auth/sso/finish, {state, browser, code})`; `takeNext()`.
- Failure → `redirect("/login?error=sso")`. Success → HTML self-navigating page (meta refresh) to `next ?? "/"` (escaped `& " <`), because SameSite=Strict cookie would not be sent in the cross-site redirect chain. Headers: html, no-store, no-referrer.

### SAML ACS (route handler)

- **URL**: `POST /auth/saml/acs` (form fields `RelayState`, `SAMLResponse`).
- `takeSsoBinding()`; `controlSignIn(POST /auth/saml/finish, {state: RelayState, browser, response: SAMLResponse})`.
- Always answers with HTML meta-refresh page to `/` (ok) or `/login?error=sso`; link "Continue". (Does not use `next`.)

### GitHub App setup return (route handler)

- **URL**: `GET /github/setup?state=&installation_id=&code=`.
- Validates `state` = tenant UUID `^[0-9a-f-]{36}$`, installation `^\d{1,20}$`, code `^[0-9A-Za-z_-]{1,100}$`.
- HTML meta-refresh page to `/t/{tenant}/github?installation=&code=` (valid) or `/` — the person confirms the installation there (cross-site request carries no session).

### Root server actions (`app/actions.ts`)

- `setLocale(formData)`: `locale` validated by `isLocale` → cookie `LOCALE_COOKIE` (path /, lax, 1 year). Used by language selects/menus.
- `signOut()`: `POST /auth/logout` (errors ignored), `clearSession()`, `redirect("/login")`.
- `signOutEverywhere()`: `POST /auth/logout-everywhere` (errors ignored), `clearSession()`, `redirect("/login")`.

## 3. Shared components

Conventions used throughout:
- Server Components unless marked **client**. Server components get text via `await getT()` (and `getLocale()` for `Intl` formatting); client components via `useI18n().t`.
- All mutations are Server Actions with signature `(state: FormState, formData: FormData) => Promise<FormState>`, usually pre-bound with `.bind(null, tenant, id, …)`.
- `FormState` (lib/types.ts): `{ ok?: boolean; error?: string; secret?: string /* one-time value to show */; download?: { name; type; base64 } /* one-time file */ }`.
- `cn` comes from the npm package `cn` (shadcn's drop-in for clsx+tailwind-merge); `lib/utils.ts` is just `export { cn } from "cn"`. Some files import `from "cn"` directly.
- Usage paths below are relative to `app/(console)/` unless prefixed with `(auth)`/`components/`.

Documented elsewhere (§1 shell): `app-sidebar.tsx`, `tenant-switcher.tsx`, `header-breadcrumb.tsx`, `command-search.tsx`, `theme-provider.tsx`, `preferences.tsx`, `user-avatar.tsx`, `auth-preferences.tsx`, `brand-mark.tsx` — see §1.
`live-dashboard.tsx` — see Live route.

### ActionForm, SubmitButton (components/action-form.tsx) — **client**
The single form primitive for every Server Action.
- `ActionForm` props: `action: Action` (required); `submit: ReactNode` (button label, required); `children?` (fields); `pendingLabel?: string` (default `t("common.saving")`); `success?: string | false` (toast text, default `t("common.saved")`; `false` = no toast); `onSuccess?: () => void`; `variant?`, `size?` (Button variant/size of submit); `className?` (form class, default `"flex flex-col gap-4"`); `confirm?: string` (ask first); `icon?: ReactNode` (icon-only submit; `submit` must be a string and becomes tooltip/aria-label).
- Behaviour: `React.useActionState` wrapping `action`; initial state `{}`. After result: if `ok && !secret && !download` → `toast.success(success ?? "Saved")` (unless `success === false`) and `onSuccess()`. Toast is raised inside the action wrapper (no effect).
- Render order: `<form ref action>` → children → `<div>` with submit (ConfirmButton if `confirm`, else SubmitButton) → if `state.error`: `Alert variant="destructive" role="alert"` with the message → if `state.download`: `Alert` with `DownloadIcon`, title `common.downloadOnce`, an outline sm Button rendered as `<a download={name} href="data:{type};base64,{base64}">` labelled with the file name → if `state.secret`: `Alert` (full width) title `common.copyOnce` + `<SecretValue value=secret/>`.
- Works without JS (native form action), but then no confirm dialog.
- `SubmitButton` (exported): uses `useFormStatus().pending`; disabled + `aria-busy` while pending. Text mode: `<Spinner/>` + `pendingLabel ?? common.saving` while pending, else children. Icon mode: `IconTip(label=children)` around `Button variant="ghost" size="icon-sm"`, shows Spinner while pending.
- `ConfirmButton` (internal): `AlertDialog` (controlled `open`). Trigger = same visuals as SubmitButton (`type="button"`; icon mode ghost icon-sm inside IconTip). Content: title `common.confirmTitle`, description = `confirm` text; footer `AlertDialogCancel` (`common.cancel`) and `AlertDialogAction variant="destructive"` labelled with the submit label → closes and calls `form.requestSubmit()`.
- Used by: virtually every page with a mutation (settings/*, all t/[tenant]/* except live/security-events/sso-page-itself, registry/device, (auth)/login, (auth)/invite/[token]) and by components branding-form, create-dialog, group-roles, idp-form, scim-provisioning, sso-members.

### CreateDialog, FormSection (components/create-dialog.tsx) — **client**
"New …" button opening a full-screen setup-flow page (Kumo/Cloudflare style). Uses `@base-ui/react/dialog` primitives directly (not ui/dialog).
- `FormSection = { value: string; label: string; content: ReactNode }`.
- Props: `trigger: string` (button text); `title: string`; `description?: string`; `action`; `submit: string`; `children?` (fields of a single-section form); `sections?: FormSection[]` (multi-section form); `secondary?: boolean` (outline trigger instead of primary); `compact?: boolean` (small outline `size="sm"` trigger, no icon — for table rows); `icon?: ReactNode` (icon-only ghost icon-sm trigger with `trigger` as IconTip tooltip — row actions).
- Trigger: default `Button` (primary) with `PlusIcon` + text; `secondary` → `variant="outline"`; `compact` → outline sm without PlusIcon.
- Popup: `fixed inset-0 z-50 bg-background`, fade in/out, `data-slot="create-dialog"` (SettingsNav uses this to not close settings on Escape). Close button: ghost icon-sm `XIcon` top-right (sr-only "Close").
- Layout: scroll container; grid `lg:grid-cols-[1fr_minmax(0,38rem)_1fr]`, max-w-6xl, dashed vertical guide lines around the 38rem column and a dashed horizontal line at top-16 (decorative). Left aside: title (small, right-aligned on lg). Middle: card (`rounded-xl border bg-card p-6 shadow-xs`) with h2 title + description, then the form. Right: sticky table of contents (hidden < lg) — one link per section, active one has `border-primary` left bar + medium text; click smooth-scrolls; scroll listener (attached via ref callback) marks the section whose top is ≤ container top + 96px.
- Without `sections`: a single section `{value:"details", label:title}` with `children` (no h3 heading). With sections: each section gets an h3 (`border-b pb-2`) and anchors `${useId}-${value}`.
- Form: `ActionForm` with `onSuccess={() => setOpen(false)}`, `className="flex flex-col gap-6"` → closes after success with toast; stays open when the action returns `secret`/`download` (shown inline).
- Used by: settings, settings/domains, settings/tenants, settings/members, settings/tokens, t/[tenant]/{databases, databases/[database], databases/postgres/[instance], api-keys, certificates, realms, realms/[realm], realms/[realm]/directory-profile.tsx, realms/[realm]/organizations/[organization], storage, storage/keys, firewall, sso, applications, applications/[application], members, directories, log-exports}.

### Panel family (components/panel.tsx) — server
- `Panel({ title: string; chip?: ReactNode; href?: string; actions?: ReactNode; className?; bodyClassName?; children })`: card `rounded-xl border bg-card shadow-xs`, header bar (`min-h-12 border-b px-5 py-3`) with h2 (sm semibold), chip after title, right side `actions` and, if `href`, an `ArrowRightIcon` link (`aria-label=title`). Body div with `bodyClassName`.
- `SummaryRow({ label: string; children })`: row `flex justify-between border-b px-5 py-3 text-sm last:border-b-0`; muted label left, value right (truncate).
- `StatusPill({ tone: "success"|"warning"|"danger"|"neutral"; children })`: rounded-full pill with a dot (`bg-current`); colors `bg-success/10 text-success`, `bg-warning/10 text-warning`, `bg-destructive/10 text-destructive`, `bg-muted text-muted-foreground`.
- `NextSteps({ title; steps: { href; icon: LucideIcon; title; description }[] })`: Panel with divided list; each row is a Link (icon, title, description, arrow that nudges right on hover). Returns null for empty steps.
- `DetailLayout({ rail; children })`: grid `xl:grid-cols-[minmax(0,1fr)_20rem]`; main column of panels (gap-6), right `aside` rail.
- `QuickStart({ title; description; progress: string; footer?; steps: { id; title; done: boolean; content }[] })`: card with title (lg semibold), description, `ProgressMeter` (value = done count, max = steps, label `"{done} / {total}"`, max-w-sm); then `<ol>` of native `<details>` — first not-done step is `open`; summary shows numbered circle (done → filled `bg-success` with CheckIcon, title struck through & muted), chevron rotates when open; content indented `pl-14`. Optional footer bar (`bg-muted/40`, centered, e.g. a "Hide" button). No JS.
- Usage: Panel/SummaryRow/DetailLayout — t/[tenant] (overview), databases/[database], databases/postgres/[instance], applications/[application], registry (DetailLayout), registry/device (Panel, SummaryRow). StatusPill — databases/instance-status.tsx, databases/postgres/[instance], applications/[application], registry. NextSteps — overview, applications/[application]. QuickStart — overview only.

### Form controls (components/form-controls.tsx) — **client**
Wrappers that make base-ui controls submit through `FormData`.
- `FormSwitch({ name; value = "on"; defaultChecked = false; label (aria-label); disabled?; id? })`: controlled `Switch`; renders `<input type=hidden name value>` only while checked (checkbox semantics).
- `FormSlider({ name; label; min; max; step = 1; defaultValue: number; disabled?; visibleLabel? })`: `Slider` + hidden input with current value. `visibleLabel` → label row above (label left, value right, tabular-nums), full width; otherwise `sm:w-64` with value (w-10) to the right of the track.
- `FormTagInput({ name; label?; defaultValue?: string[]; placeholder?; description?; required?; visibleLabel = true })`: chip input. Typing whitespace or comma, Enter, or blur commits the draft (split on `[\s,]+`, trimmed, deduped). Backspace on empty draft removes the last tag. Each tag = mono chip (`bg-secondary`) with an × button and its own hidden input `name=tag` (multi-value field). `required` only enforced while no tags. Container mimics Input focus ring.
- `ProgressMeter({ label; value; max; valueLabel? })`: label + value (default `"{percent} %"`) above `Progress` (percent = round(value/max·100)).
- Usage: FormSwitch/FormSlider — t/[tenant]/firewall; FormTagInput — t/[tenant]/api-keys, firewall, components/api-fields; ProgressMeter — components/panel (QuickStart), components/postgres-import.

### Field helpers (components/field.tsx) — server-compatible
All built on ui/field (`Field`, `FieldLabel`, `FieldDescription`, `FieldContent`). `id` defaults to `name` (pass `id` when two forms on a page share a field name). Hint renders as `FieldDescription id="{id}-hint"` and is wired via `aria-describedby`.
- `TextField({ name; label; hint?; fieldClassName?; ...InputProps })`: Field `min-w-48 flex-1` + `Input`. All native input attributes pass through (type, required, pattern, min/max, maxLength, placeholder, defaultValue, accept, autoComplete…).
- `TextAreaField({ name; label; hint?; ...TextareaProps })`.
- `CheckboxField({ name; label: ReactNode; hint?; id?; defaultChecked?; required?; value? })`: horizontal Field, ui `Checkbox` (submits `on` or `value`), label `font-normal`, hint below. Multiple with same `name` + distinct `value` = multi-select.
- `SelectField({ name; label; hint?; className?; children (<option>s); ...NativeSelectProps })`: Field `min-w-40 flex-1` + `NativeSelect` (full width).
- `OrganizationField({ label; organizations: {id,name}[] })`: one org → hidden `organization` input; several → required `SelectField name="organization"`.
- Usage: TextField nearly every form page; TextAreaField — databases/postgres/[instance], certificates, realms/[realm], firewall, applications, applications/[application]; CheckboxField — settings/tokens, t/[tenant]/deploy, realms, realms/[realm](+directory-profile), organizations/[organization], storage/keys, applications, log-exports, (auth)/login; SelectField — settings/{domains,tenants,members,tokens}, databases, certificates, realms/[realm](+directory-profile), firewall, sso, applications, applications/[application], members, log-exports; OrganizationField — settings/domains, settings/tenants, settings/members.

### NativeSelect (components/native-select.tsx)
`NativeSelect(props of ui/native-select)` = ui NativeSelect with `w-full`. Used by field.tsx (SelectField), t/[tenant]/traffic, firewall, security-events (filter selects).

### DataTable (components/data-table.tsx) — server
- Props: `columns: string[]`; `rows: ReactNode[][]`; `empty: string`; `bare?: boolean`.
- Empty rows → `<EmptyState title={empty}/>` (bare: `rounded-none border-0 py-8 shadow-none`).
- Otherwise `overflow-x-auto` wrapper (non-bare: `rounded-xl border bg-card shadow-xs`) around ui `Table`. Header: `bg-muted/50`, no hover; `TableHead h-10 px-4 text-xs font-medium tracking-wide uppercase text-muted-foreground`. Cells `h-12 px-4`. Columns with empty string header are used for action columns (right-aligned flex in the cell).
- No sorting, no client state. Used by ~25 pages and by paged-table, group-roles, scim-provisioning, version-usage.

### PagedTable (components/paged-table.tsx) — server
- Props: DataTable props + `paged: { page: string | undefined; name?: string /* default "page" */; params?: Record<string,string|undefined> }`.
- Client-side (server-rendered) pagination of a fully loaded list via `paginate()` (lib/paging.ts: `PAGE_SIZE = 25`; `pageOf` parses a positive safe integer, else 1; page beyond end clamps to last). Renders DataTable + Pager (gap-3).
- Used by: settings/members, t/[tenant]/{api-keys, certificates, realms/[realm], firewall, members, directories}, components/scim-provisioning (`name="groups"`), components/sso-members (`name="accounts"`).

### Pager (components/pager.tsx) — server (async)
- Props: `page: number`; `total: number`; `size = PAGE_SIZE (25)`; `params?: Record<string,string|undefined>` (other query params preserved); `name = "page"`.
- Returns null if ≤1 page. Otherwise `<nav aria-label=pager.label>`: left text `pager.range` `{from, to, total}`; right: previous (ChevronLeft, ghost icon-sm, disabled at bounds), page numbers (first, last, current±1, `…` gaps), next. Current page = `variant="outline"` + `aria-current="page"`, others ghost sm. Links are `?{params}&{name}=n` (page 1 omits the param; empty → `"?"`), `scroll={false}`.
- Used directly (for server-paged lists with API totals) by t/[tenant]/{databases, databases/postgres/[instance], realms/[realm], organizations/[organization], storage, storage/keys, applications, applications/[application], registry}; and by PagedTable.

### SearchBar (components/search-bar.tsx) — server
- Props: `placeholder: string`; `value?: string` (current `q`); `reload: string` (aria-label of the button); `params?: Record<string,string>` (kept as hidden inputs, e.g. `tab`).
- GET `<form role="search">` (no action → same URL); muted rounded-xl container; `Input type="search" name="q"` with leading SearchIcon; submit button ghost icon `RotateCwIcon` (= reload/search). Submitting drops `page` (search starts on page 1). Filtering happens on the server. Works without JS.
- Used by: settings/members, t/[tenant]/{databases, api-keys, realms/[realm], organizations/[organization], storage, storage/keys, applications, registry, directories}.

### UrlTabs, TabOnly (components/url-tabs.tsx) — **client**
- `UrlTabs({ defaultValue; serverNavigation = false; ...TabsProps (except value/onValueChange) })`: ui `Tabs` keeping the active tab in `?tab=`.
  - Default mode: local state; on change `history.replaceState` with `tab` set (no navigation, other params kept) → breadcrumb/sidebar sub-item follow.
  - `serverNavigation`: value is always `defaultValue` (from server's searchParams); on change `router.push("?tab=<next>", { scroll:false })` (drops other params) so the server reloads data for the tab.
  - Provides the active value via context.
- `TabOnly({ value; children })`: renders children only while that tab is active (e.g. tab-specific header action).
- UrlTabs used by: t/[tenant]/{databases, certificates, realms/[realm], firewall, applications/[application]}; TabOnly by databases, certificates, firewall.

### Settings layout pieces (components/settings-list.tsx) — server
- `SettingsSection({ id?; title; description?; action?; children })`: `<section id class="scroll-mt-20">`; heading row (h2 base semibold + muted description) with `action` right-aligned; content below.
- `SettingsPanel({ children })`: `rounded-lg border bg-card p-4 sm:p-6`.
- `SettingsCard({ children })`: `divide-y rounded-lg border bg-card` (holds SettingsRows).
- `SettingsRow({ label; description?: ReactNode; children?; className? })`: label/description left, control right (`shrink-0`), stacked below `sm`.
- `SettingsWithToc({ toc: { id; label; danger? }[]; label (aria-label); children })`: grid `xl:grid-cols-[minmax(0,1fr)_13rem]`; sticky right TOC (`top-20`, hidden < xl) of anchor links; `danger` entries red.
- `DangerZone({ rows: { title; description; action }[] })`: red-edged card (`border-destructive/30`, `divide-destructive/20`); each row title/description left, action right.
- Usage: SettingsSection — settings/*, t/[tenant]/{databases/postgres/[instance], retention, deploy, certificates, realms/[realm], organizations/[organization], firewall, github, applications/[application], members} + components group-roles, scim-provisioning, version-usage, sso-members. SettingsCard/Row — settings, settings/security, firewall. SettingsPanel — deploy, realms/[realm], organizations/[organization], applications/[application] (+ sso-members). SettingsWithToc — applications/[application]. DangerZone — databases/postgres/[instance], applications/[application].

### SettingsNav (components/settings-nav.tsx) — **client**
Navigation of the `/settings` full-screen popup (used by `settings/layout.tsx`).
- Props: `me: Me`.
- Groups: **Profile** (`settings.profile`): General `/settings` (SlidersHorizontalIcon), Security `/settings/security` (LockIcon), Sessions `/settings/sessions` (ClockIcon, `sessions.title`), API tokens `/settings/tokens` (KeyRoundIcon, `tokens.title`). **Account** (`settings.account`, only if `me.organizations.length > 0`): Members `/settings/members` (UsersIcon) and Domains `/settings/domains` (GlobeIcon, `domains.title`) — only if user is `owner` or `admin` of some organization; Tenants `/settings/tenants` (BuildingIcon) always.
- Desktop (`md+`): left column w-64 `bg-sidebar border-r`, group labels, links (h-9, active `bg-sidebar-accent font-medium`, `aria-current="page"` on exact pathname match); footer with `UserAvatar` + display name + email. Mobile: horizontal scrolling top bar of all links.
- All links use `replace` so closing returns to the page the popup was opened from.
- Close button (ghost icon-sm XIcon, top-right): `router.back()` if history length > 1 else `router.push("/")`. Escape closes too (document keydown listener attached via the button's ref callback), except while a CreateDialog (`[data-slot=create-dialog]`) is open.

### SecretValue (components/secret-value.tsx) — **client**
- Props: `value: string`; `label?: string` (aria-label, default `common.secret`).
- ui `InputGroup` with read-only `InputGroupTextarea` (mono xs, `break-all`, rows = line count clamped 1–12, selects all on focus) and a block-end addon `InputGroupButton size="sm" variant="secondary"` "Copy" (`common.copy`): clipboard write → `toast.success(common.copied)`, icon switches Copy→Check for 2 s.
- Used by: ActionForm (one-time secrets), settings/domains (DNS verification record), t/[tenant]/certificates, realms/[realm].

### CopyId (components/copy-id.tsx) — server (renders client button)
- Props: `value: string`; `label: string` (aria-label of the button).
- `xs muted` row: mono value + `CodeBlockCopyButton` (ghost icon-xs, Copy→Check 2 s, sr-only live "Copied"; no toast).
- Used by: realms/[realm], realms/[realm]/organizations/[organization] (ids such as `sub`, `org_id`).

### EmptyState (components/empty-state.tsx) — server
- Props: `title: string`; `description?: ReactNode`; `icon?: LucideIcon = InboxIcon`; `className?`; `children?` (action).
- ui `Empty` on a dashed card (`rounded-xl border border-dashed bg-card/50`): `EmptyMedia variant="icon"` tile, `EmptyTitle`, optional `EmptyDescription`, optional `EmptyContent`.
- Used by: DataTable (all empty tables), t/[tenant]/applications, registry, registry/device.

### PageHeader (components/page-header.tsx) — server
- Props: `title: string`; `description?: ReactNode`; `docs?: string` (URL); `badge?: ReactNode`; `children?` (actions).
- Layout: `border-b pb-6`, stacked on mobile, row on `sm+` aligned to bottom. Left: h1 `text-2xl font-semibold tracking-tight`, then badge, then docs pill (`BookOpenIcon` + literal "Docs", opens new tab); description `max-w-3xl text-sm muted`. Right: actions (`flex-wrap gap-2`). Convention: at most one primary action; others outline.
- Used by every console page (settings/*, deploy, registry/device, all t/[tenant]/* pages).

### IconTip (components/icon-tip.tsx) — **client**
- Props: `label: string`; `children: ReactElement` (the icon button).
- ui `Tooltip` with `TooltipTrigger render={children} aria-label={label}` + `TooltipContent`. Used by action-form, create-dialog, tenant-transfer, t/[tenant]/firewall.

### RefBadge, RefList (components/ref-badge.tsx) — server
- `RefBadge({ href; children; mono? })`: Link styled as a small bordered muted badge, hover → primary border/text; `mono` for addresses.
- `RefList({ children })`: flex-wrap gap-1.
- **Unused** in app/ (left over from removed routes/pools pages).

### DeploymentStatusDot (components/deployment-status.tsx) — server
- Props: `status: DeploymentStatus | null`; `label: string`; `className?`.
- Dot + label. Tone: building/pending/releasing/rolling_out → `bg-warning` + `animate-pulse`; succeeded → `bg-success`; failed → `bg-destructive`; superseded → `bg-muted`; null → `bg-border`.
- Used by: t/[tenant] (overview), applications, applications/[application].

### CollapsibleSection (components/collapsible-section.tsx) — **client**
- Props: `title; description?; action?; defaultOpen = true; children`.
- ui `Collapsible` rendered as `<section>`; trigger = chevron (rotated −90° when closed) + title (base semibold) + description; `action` to the right. Content `keepMounted` + hidden when closed, so fields still submit with the surrounding form.
- Used by: t/[tenant]/firewall.

### AccessFields, SchemaFields (components/api-fields.tsx) — server
- `AccessFields({ directories: {id,name}[] })`: hint `access.denyHint`; `SelectField name="access"` default `api_key`, options `api_key`, (`oauth`, `both` only if directories exist), `public`; `SelectField name="directory_id"` (if directories) else hint `access.needDirectory`; `FormTagInput name="scopes"` (placeholder `users:read`); if directories: `FormTagInput name="permissions"` (placeholder `invoices:read`) and `CheckboxField name="organization"`.
- `SchemaFields({ id; mode = "monitor" })`: `SelectField name="mode"` (`monitor`, `block` = `apis.blockInvalid`, `off`); `TextField type=file name="file"` accept `.json,.yaml,.yml,application/json,application/yaml`; `TextAreaField name="document"` (8 rows, mono, OpenAPI placeholder).
- **Unused** in app/ (hand-made routes/APIs were removed, ADR-0082).

### BrandingForm (components/branding-form.tsx) — server
Sign-in page branding for a realm (or an application inheriting from it).
- Props: `branding: Branding`; `assets: string[]` (picture kinds that exist); `action`; `inherit?: boolean` (shows `brand.inherit` hint).
- `ActionForm` submit `brand.save`, two-column grid on xl, each group a `Card` (`BrandingSection`, `@container`):
  - General: `title` (text, max 60, hint), `layout` select (`""`=default, `center`, `left`, `right`), `theme` select (`""`, `system`, `light`, `dark`), `radius` number 0–32.
  - Colours: for each of `primary` (#1a73e8), `primary_dark` (#8ab4f8), `background` (#f5f5f5), `background_dark` (#171717): `type=color` input `name` + checkbox `{name}_on` ("use", checked if set). Unchecked = not set.
  - Pictures: for `logo`, `logo_dark`, `background`, `favicon`: file input `{kind}_file` (png/jpeg/webp/x-icon), hint `brand.pictureSet` if present, plus checkbox `{kind}_remove` when present.
  - Texts: fieldset per language `de` (Deutsch) / `en` (English): `heading_{code}` (max 80), `text_{code}` textarea (max 300, 3 rows).
  - Links: `imprint`, `privacy`, `terms`, `support` (type url, placeholder `https://`).
- Used by: t/[tenant]/realms/[realm].

### GroupRoles (components/group-roles.tsx) — server
- Props: `base: string` (`/tenants/<id>`); `roles: GroupRole[]`.
- SettingsSection `groups.title`; DataTable columns [group, tenant role, ""]: group as `<code>`, role `t("roles.tenant.<role>")`, actions: move up (ArrowUpIcon icon action, not on first row) → `moveGroupRoleUp`; delete (Trash2Icon, confirm `groups.removeConfirm`) → `removeGroupRole`. Empty `groups.empty`. First match wins (order matters).
- Used by: t/[tenant]/sso.

### IdpForm (components/idp-form.tsx) — server
Tenant identity-provider (OIDC or SAML) configuration.
- Props: `view: IdpView`; `save: Action`; `remove: Action`; `groups?: boolean` (ask for groups claim/attribute); `protocol?: string` (from `?protocol=`; default = saved protocol).
- Segmented control (two Links `?protocol=oidc|saml`, `aria-current`) styled like tabs.
- SAML info: own entity id, ACS URL (`select-all` code), link to download `opngw-saml-metadata.xml` (data URL). OIDC info: redirect URI.
- Save form (keyed by protocol; submit `common.save` if idp exists else `sso.connect`), hidden `protocol`:
  - Common: `name` (required, max 64, placeholder "Entra ID").
  - SAML: `saml_metadata` textarea (required only when no saved SAML config; hint kept/how), if saved config: `entity_id` (req), `sso_url` (url, req), `certificates` textarea (req, PEM bodies split into 64-char lines, blank-line separated; hint lists each cert `subject – valid until <date> – SHA-256 <first16>…`); `email_attribute` (req, default `email`), `name_attribute` (req, default `displayName`), `groups_attribute` if `groups` (default `groups`).
  - OIDC: `issuer` (url, req, placeholder `https://login.microsoftonline.com/<tenant-id>/v2.0`), `client_id` (req), `client_secret` (password, new-password; hint secret kept vs optional), `scopes` (default `openid email profile`), `groups_claim` if `groups` (req, default `groups`).
  - `enforce_new` checkbox.
- If idp exists: separate ActionForm "Disconnect" (`sso.disconnect`, ghost sm, confirm `sso.disconnectConfirm`) → `remove`.
- Used by: t/[tenant]/sso.

### Overview helpers (components/overview.tsx) — server
`DashboardSection({ title; more?: {href,label}; children })`, `QuickAction({ href; icon; label })`, `ResourceLink({ href; icon?; title; description })`, `MetricCard({ label; value; href? })`. **Unused** in app/ (superseded by panel.tsx).

### PasskeyForm (components/passkey-form.tsx) — **client**
WebAuthn ceremony driver.
- Props: `mode: "create" | "get"`; `start: (FormData) => Promise<{ok:true; ceremony} | {ok:true; redirect} | {ok:false; error}>`; `finish: (ceremonyId, credential) => Promise<FormState>`; `submit: ReactNode`; `children?` (fields, e.g. email/name).
- Submit (preventDefault, `useTransition`): calls `start(formData)`; error → Alert; `redirect` → `window.location.assign` (SSO-bound account); else checks `passkeysSupported()` (error `auth.noPasskeySupport`) and runs `createPasskey`/`getPasskey` then `finish`. Error mapping: `SecurityError` → `auth.ceremonyWrongOrigin`; `InvalidStateError` → `auth.passkeyExists`; other (cancel/timeout) → `auth.ceremonyCancelled` and keeps the ceremony for **retry**: an outline button `auth.ceremonyRetry` re-prompts directly in the click (Safari user-gesture requirement) without a new server round trip. `finish` error shown in destructive Alert. Success navigation is done by the server action (redirect).
- Used by: settings/security (add passkey), (auth)/login, (auth)/invite/[token].

### PostgresImport (components/postgres-import.tsx) — **client**
- Props: `action: string` (route handler URL, `…/databases/postgres/<instance>/import`); `resource: string` (name to type as confirmation); `disabled?`.
- Trigger: outline sm Button UploadIcon `postgres.import`. Dialog (cannot close while uploading): description, destructive Alert `postgres.importWarning`, `dump` file (accept `.dump,.sql,.backup`, required), `confirm` text (label `postgres.importConfirm {name}`, required). Submit (destructive) streams the raw file via `XMLHttpRequest POST {action}?confirm=…&file_name=…` with `content-type: application/octet-stream`; ProgressMeter shows `x.x / y.y MiB`. 2xx → close + `router.refresh()` (the import runs as a job the page polls/shows); 413 → `postgres.importTooLarge`; other → JSON `message` or statusText; network error → `postgres.importFailed`.
- Used by: t/[tenant]/databases/postgres/[instance].

### MailFields, RoleFields (components/realm-fields.tsx) — server
- `MailFields({ realm; id })`: only if `realm.mail` is configured: `SelectField name="language"` (de/en, default current locale) + `CheckboxField name="show"` (`realms.mailShow`: show link instead of sending mail).
- `RoleFields({ roles: RealmRole[]; chosen?: string[]; id })`: FieldSet legend `realms.tab.roles`, one `CheckboxField name="roles" value=role.id` per role (hint = description or permissions joined); none → muted `realms.role.none`.
- Used by: realms/[realm], realms/[realm]/organizations/[organization].

### ScimProvisioning (components/scim-provisioning.tsx) — server
- Props: `base`; `scim: ScimView`; `page` (`?groups=`).
- SettingsSection `scim.title`: SCIM base URL (code, select-all) or `scim.noUrl`; summary `scim.summary` with `{users}`/`{groups}` (string replace); DataTable tokens [name, expires (destructive badge `tokens.expired` if past, else medium date), last used (date+time or "–"), revoke icon action BanIcon confirm `scim.revokeConfirm` → `revokeScimToken`]; if groups: PagedTable (param `groups`) [group, members].
- Token creation lives on the SSO page (CreateDialog → `createScimToken`). Used by: t/[tenant]/sso.

### SsoMembers (components/sso-members.tsx) — server
- Props: `base`; `idp: IdentityProvider`; `users: User[]`; `page` (`?accounts=`).
- SettingsSection `sso.members` with action (in a SettingsPanel) "Enforce for all" (outline sm, confirm `sso.enforceAllConfirm`) → `bindAll`. PagedTable (param `accounts`) [name (medium), email, sign-in status, action]. Status badge: super admin → outline `sso.neverForced`; bound to this idp → default `sso.forced`; bound to another → destructive `sso.otherIdp`; else secondary `sso.passkey`. Action: bound here → LockOpenIcon `sso.release` (`unbindUser`); unbound → LockIcon `sso.enforce` (`bindUser`); super admin / other idp → none.
- Used by: t/[tenant]/sso.

### TenantExport, TenantImport (components/tenant-transfer.tsx) — **client**
- `TenantExport({ tenant; name })`: icon trigger (DownloadIcon, tooltip `transfer.export`) → Dialog "Export: {name}" with native `<form method="post" action="/settings/tenants/<tenant>/export">`: `passphrase` (password, required, 12–1024). Route handler streams the archive download.
- `TenantImport({ organizations })`: outline trigger UploadIcon `transfer.import` → Dialog: `org` select (required), `archive` file (accept `.opngw-tenant`, required), `passphrase` (password, 12–1024, required), `name` (optional, max 100), `slug` (optional, pattern `[a-z0-9-]{1,63}`). Submit: `fetch POST /settings/tenants/import?org=&name=&slug=` with raw file body, `content-type: application/octet-stream`, header `x-transfer-passphrase: encodeURIComponent(passphrase)` (not `x-opngw-*` — the gateway strips those). Error → JSON `message`/statusText or `transfer.failed`; success → Alert `transfer.imported {name, objects, backups}` + `router.refresh()`. Button label `transfer.importing` while pending.
- Used by: settings/tenants.

### VersionUsage (components/version-usage.tsx) — server
- Props: `usage: ApiUsage`; `versions: ApiVersion[]`; `now: number`.
- Section `usage.title`: table [version (`v{name}` + outline badge `versions.status.<liveStatus>` or `usage.removed`), requests, share bar (% of total), N-day trend mini bar chart (one bar per day, height relative to peak, min 8%), callers count, last request]; section `usage.callers`: [version, caller (anonymous / api key name or `usage.deletedKey` + id), kind `usage.kind.<kind>`, requests, last request]. `liveStatus` (lib/versions.ts): deprecated + sunset passed → `retired`.
- **Unused** in app/ (API pages removed).

### Analytics blocks (components/analytics/*)
- `KpiCards({ items: Kpi[] })` — **client** (kpi-cards.tsx). `Kpi = { label; value: ReactNode; hint?; tone?: "default"|"success"|"warning"|"danger"; series?: number[] }`. Grid `sm:2 xl:4` cols; card with muted label, 2xl value (tone colors: chart-2 success, chart-3 warning, chart-5 danger), hint, and a recharts `AreaChart` sparkline (h-10, monotone, 15% fill, no animation) if `series.length > 1`. Used by t/[tenant] overview and live-dashboard.
- `ShareBar({ shares: Share[]; format: (count, share) => string })` (share-bar.tsx). `Share = { key; label; count; color (CSS); href? }`. Stacked bar (`h-2.5`, flex-grow = count) + legend (dot, label, formatted value; link if href). Null if total 0. Used by traffic, security-events.
- `TopList({ title; rows: TopRow[]; empty; footer? })` (top-list.tsx). `TopRow = { key; label; value; display; aside?; href?; tone?: default|warning|danger }`. Card with header, rows with an inline proportional background bar (chart-1/15, chart-3/20, chart-5/20), mono label, optional aside, right-aligned display; rows link if href. Used by traffic, security-events, live-dashboard.
- lib/analytics.ts: `STATUS_COLORS` (2xx chart-2, 3xx chart-4, 4xx chart-3, 5xx chart-5); `statusShares(entries, href)` → Share per status class (non-zero only); `topBy(entries, field, { limit = 8, href?, format, tone? })` → TopRow[] by frequency; `percentileMs(durationsUs, p)` → ms or null. Used by traffic (all three) and security-events (`topBy`).

### lib/sso-actions.ts ("use server")
Server Actions for the identity provider; `base` = `/tenants/<id>` (or `/platform`). Helper `run(call, secret?)` → catches → `{error: errorMessage(e)}`; on success `revalidatePath("/", "layout")` and `{ok:true, secret}`.
- `saveIdp(base)` → `PUT {base}/idp` body `{ name, config, saml_metadata?, client_secret?, enforce_new }`; config SAML `{protocol:"saml", entity_id?, sso_url?, certificates: split on blank lines, email_attribute?, name_attribute?, groups_attribute?}` or OIDC `{protocol:"oidc", issuer, client_id, scopes: split on whitespace, groups_claim?}`; `client_secret` "" for SAML, undefined if blank (keep).
- `deleteIdp(base)` → `DELETE {base}/idp`.
- `bindAll(base)` → `POST {base}/idp/bind {all:true}`; returns conflicts as `secret` text "Already bound to another identity provider: …" (English literal).
- `bindUser(base, user)` → `POST {base}/idp/bind {user_id}`; `unbindUser(base, user)` → `DELETE {base}/idp/bindings/{user}`.
- `addGroupRole(base)` (fields `group`, `role`), `moveGroupRoleUp(base, group)`, `removeGroupRole(base, group)` → read `GET {base}/idp/groups`, modify, `PUT {base}/idp/groups` (full list).
- `createScimToken(base)` (fields `name`, `expires_in_days` number) → `POST {base}/idp/scim/tokens`, returns `secret`; `revokeScimToken(base, id)` → `DELETE {base}/idp/scim/tokens/{id}`.
- Used by t/[tenant]/sso and components group-roles, scim-provisioning, sso-members.

### lib/webauthn.ts (browser)
`passkeysSupported()` (`PublicKeyCredential in window`); `createPasskey(options)` / `getPasskey(options)`: decode base64url `challenge`, `user.id`, `excludeCredentials[].id` / `allowCredentials[].id`, call `navigator.credentials.create/get`, return webauthn-rs JSON (`id`, `rawId`, `type`, `extensions`, `response` with base64url `attestationObject`+`clientDataJSON`+`transports` or `authenticatorData`+`clientDataJSON`+`signature`+`userHandle`). Used by PasskeyForm.

### lib/highlighter.tsx, hooks/use-highlighted-code.ts
- `loadHighlighter(language)` — shiki core with JS regex engine (forgiving), themes github-light/github-dark (CSS vars `--shiki-light/--shiki-dark`, `dark:` switch), lazy languages bash, css, diff, html, javascript, json, jsx, markdown, python, sql, tsx, typescript, yaml (+ aliases js, md, py, sh, shell, shellscript, ts, yml, zsh; plus `ansi`). Returns `{ highlight(code, state?) → { lines: ReactNode[], state } }`; `highlightCode(code, lang)`.
- `useHighlightedCode(value, language)` — `useSyncExternalStore` over a module-level highlighter cache; incremental (streaming) line tokenization; returns line nodes (plain strings until loaded).
- Both come with the shadcn code-block registry item; **not used** by any page (the registry page uses ui/code-block without highlighting).

### hooks/use-mobile.ts
`useIsMobile()` — `useSyncExternalStore` on `matchMedia("(max-width: 767px)")`, false on server. Used only by ui/sidebar.

### Unused shared components (candidates to drop in the rebuild)
`ref-badge.tsx`, `api-fields.tsx`, `overview.tsx`, `version-usage.tsx`, `hooks/use-highlighted-code.ts` + `lib/highlighter.tsx`. `ProgressMeter` is only used inside components (QuickStart, PostgresImport).

## 4. components/ui

### Stack summary
- **components.json**: style `base-nova` (shadcn v4 on **Base UI**, not Radix), `rsc: true`, `tsx: true`, Tailwind v4 (no config file, css `app/globals.css`), `baseColor: neutral`, `cssVariables: true`, no prefix, `iconLibrary: lucide`, `rtl: false`, `menuColor: default`, `menuAccent: subtle`; aliases `@/components`, `@/lib/utils`, `@/components/ui`, `@/lib`, `@/hooks`.
- **package.json** (name `console`, version `0.1.5`, ESM): `next 16.4.6`, `react`/`react-dom 19.3.1`, `@base-ui/react ^1.9.0` (all primitives: `render` prop instead of `asChild`, `nativeButton={false}` for link-buttons, `data-open/closed` states), `@shadcn/react ^0.3.1` (message-scroller, questionnaire), `shadcn ^4.23.0` (provides `shadcn/tailwind.css`), `cn ^0.5.2` (class merge), `class-variance-authority`, `lucide-react ^1.77.0` (icons used everywhere; `@phosphor-icons/react` installed but unused), `recharts 3.8.0` (charts), `sonner ^2.0.8` (toasts), `next-themes ^0.4.6`, `cmdk` (command palette), `shiki ^4.6.0`, `date-fns`, `react-day-picker`, `embla-carousel-react`, `input-otp`, `react-resizable-panels`, `tw-animate-css`, `server-only`. Dev: tailwindcss 4 + `@tailwindcss/postcss`, eslint 9 + `eslint-config-next 16.4.6`, prettier + `prettier-plugin-tailwindcss`, TypeScript 5. Scripts: dev, build, start, lint, format, typecheck.
- **globals.css**: imports `tailwindcss`, `tw-animate-css`, `shadcn/tailwind.css`; `@custom-variant dark (&:is(.dark *))` (class-based dark mode via next-themes). `@theme inline` maps tokens; fonts `--font-sans: var(--font-geist-sans)…`, `--font-heading: var(--font-sans)`, `--font-mono: var(--font-geist-mono)…` (Geist via next/font). Radius `--radius: 0.625rem` with scale sm 0.6×, md 0.8×, lg 1×, xl 1.4×, 2xl 1.8×, 3xl 2.2×, 4xl 2.6×.
  - Light: neutral oklch shadcn palette, background `oklch(0.985 0 0)` (off-white; cards pure white), **primary = opngw blue `oklch(0.546 0.215 262.9)`**, secondary/muted/accent `oklch(0.967 0.001 286.375)`, muted-fg `oklch(0.552 0.016 285.938)`, destructive `oklch(0.577 0.245 27.325)`, border/input `oklch(0.92 0.004 286.32)`, ring `oklch(0.623 0.188 259.815)`.
  - **Custom tokens** (both modes, exposed as `--color-*`): `--success` (light `oklch(0.596 0.145 163.225)` / dark `oklch(0.696 0.17 162.48)`), `--warning` (`oklch(0.705 0.165 62.5)` / `oklch(0.769 0.188 70.08)`), `--info` (`oklch(0.623 0.188 259.815)` / `oklch(0.707 0.165 254.624)`).
  - Charts: chart-1 blue (data), chart-2 green (success), chart-3 amber (warning), chart-4 cyan (info), chart-5 red (errors).
  - Sidebar tokens: sidebar = background, sidebar-primary = primary, sidebar-accent `oklch(0.94 0.002 286.32)` (dark `0.235`).
  - Dark: background `oklch(0.145 0 0)`, card `0.185`, popover `0.205`, primary `oklch(0.623 0.188 259.815)`, muted `0.235`, secondary/accent `0.269`, border `oklch(1 0 0 / 10%)`, input `/15%`, ring `oklch(0.556 0 0)`.
  - Base layer: `* { border-border outline-ring/50 }`, `body { bg-background text-foreground }`, `html { font-sans }`.
  - Extras: Next dev overlay script pinned `position: fixed` bottom-right; custom utility **`link-cell`** (font-weight 500, underline at 30% currentColor, offset 4px, full color on hover) for row names linking to detail pages.

### Local customisations vs stock shadcn (base-nova)
| File | Customisation |
|---|---|
| `badge.tsx` | Added variants **`success`** (`bg-success/10 text-success dark:bg-success/20`, link hover `/20`) and **`warning`** (same with warning). Stock: default, secondary, destructive (`bg-destructive/10 text-destructive`), outline, ghost, link. Rendered via base-ui `useRender` (`render` prop). |
| `alert.tsx` | Added variants **`info`** (`border-info/30 bg-info/5 text-foreground`, icon `text-info`) and **`warning`** (`border-warning/30 bg-warning/5`, icon `text-warning`). Also exports `AlertAction` (absolute top-right). |
| `button.tsx` | Stock base-nova: variants default, outline, secondary, ghost, destructive (tinted `bg-destructive/10 text-destructive`, not solid), link; sizes default (h-8), xs (h-6), sm (h-7), lg (h-9), icon (size-8), icon-xs (6), icon-sm (7), icon-lg (9). No local changes. |
| `sonner.tsx` | Stock shadcn sonner wrapper (theme from next-themes, lucide icons, popover-colored). Mounted in root layout. |
| others | No local edits found (only badge and alert carry `// opngw:` markers). |

### Component list (exported parts; "used" = imported outside components/ui)
| File | Exports | Used by |
|---|---|---|
| accordion | Accordion, AccordionItem, AccordionTrigger, AccordionContent | unused |
| alert-dialog | AlertDialog, …Action, …Cancel, …Content, …Description, …Footer, …Header, …Media, …Overlay, …Portal, …Title, …Trigger (`AlertDialogAction` accepts Button `variant`) | action-form (ConfirmButton) |
| alert | Alert (default/destructive/info/warning), AlertTitle, AlertDescription, AlertAction | (console)/error.tsx, settings/tenants, databases/postgres/[instance], registry, tenant-transfer, postgres-import, passkey-form, action-form |
| aspect-ratio | AspectRatio | unused |
| attachment | Attachment, AttachmentGroup, AttachmentMedia, AttachmentContent, AttachmentTitle, AttachmentDescription, AttachmentActions, AttachmentAction, AttachmentTrigger — non-standard (shadcn chat/AI kit): file chip with sizes default/sm/xs, orientation horizontal/vertical | unused |
| avatar | Avatar, AvatarImage, AvatarFallback, AvatarGroup, AvatarGroupCount, AvatarBadge | user-avatar |
| badge | Badge, badgeVariants (+success, warning) | ~20 pages + scim-provisioning, sso-members, version-usage |
| breadcrumb | Breadcrumb, BreadcrumbList, BreadcrumbItem, BreadcrumbLink, BreadcrumbPage, BreadcrumbSeparator, BreadcrumbEllipsis | header-breadcrumb |
| bubble | Bubble parts — non-standard (chat kit): speech bubble with positioned badge (side top/bottom, align start/end) | unused |
| button-group | ButtonGroup, ButtonGroupSeparator, ButtonGroupText | unused (Button sizes react to `in-data-[slot=button-group]`) |
| button | Button, buttonVariants | widely |
| calendar | Calendar, CalendarDayButton (react-day-picker) | unused |
| card | Card, CardHeader, CardFooter, CardTitle, CardAction, CardDescription, CardContent | (auth)/login, (auth)/invite/[token], (auth)/app/authorize, branding-form |
| carousel | Carousel, CarouselContent, CarouselItem, CarouselPrevious, CarouselNext | unused |
| chart | ChartContainer, ChartTooltip, ChartTooltipContent, ChartLegend, ChartLegendContent, ChartStyle, `ChartConfig` (recharts) | live-dashboard, analytics/kpi-cards |
| checkbox | Checkbox | field.tsx |
| code-block | CodeBlock (variants default/destructive, size default/sm), CodeBlockHeader, CodeBlockTitle, CodeBlockActions, CodeBlockCopyButton (`value`, ghost icon-xs, Copy→Check 2 s, sr-only live region), CodeBlockContent, CodeBlockLine, CodeBlockFooter — non-standard (newer shadcn registry) | t/[tenant]/registry (push/login commands), copy-id |
| collapsible | Collapsible, CollapsibleTrigger, CollapsibleContent | app-sidebar, collapsible-section (and ui/trace) |
| combobox | Combobox, ComboboxInput, …Content, …List, …Item, …Group, …Label, …Collection, …Empty, …Separator, …Chips, …Chip, …ChipsInput, …Trigger, …Value | unused |
| command | Command, CommandDialog, CommandInput, CommandList, CommandEmpty, CommandGroup, CommandItem, CommandShortcut, CommandSeparator (cmdk) | command-search |
| context-menu | ContextMenu… (full set) | unused |
| dialog | Dialog, DialogClose, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogOverlay, DialogPortal, DialogTitle, DialogTrigger | tenant-transfer, postgres-import (create-dialog uses base-ui Dialog directly) |
| direction | DirectionProvider | unused |
| drawer | Drawer, DrawerPortal, DrawerOverlay, DrawerSwipeHandle, DrawerTrigger, DrawerClose, DrawerContent, DrawerHeader, DrawerFooter, DrawerTitle, DrawerDescription (base-ui drawer) | unused |
| dropdown-menu | DropdownMenu… (full set incl. Checkbox/Radio/Sub) | app-sidebar (user menu) |
| empty | Empty, EmptyHeader, EmptyTitle, EmptyDescription, EmptyContent, EmptyMedia (variant default/icon) | empty-state |
| field | Field (orientation vertical/horizontal/responsive), FieldLabel, FieldDescription, FieldError, FieldGroup, FieldLegend (variant legend/label), FieldSeparator, FieldSet, FieldContent, FieldTitle | field.tsx, realm-fields, api-fields, t/[tenant]/directories |
| hover-card | HoverCard, HoverCardTrigger, HoverCardContent (base-ui preview-card) | unused |
| input-group | InputGroup, InputGroupAddon (align inline-start/inline-end/block-start/block-end), InputGroupButton (sizes xs/sm/icon-xs/icon-sm, default ghost), InputGroupText, InputGroupInput, InputGroupTextarea | secret-value (and ui/combobox, ui/command) |
| input-otp | InputOTP, InputOTPGroup, InputOTPSlot, InputOTPSeparator | unused |
| input | Input (base-ui input) | traffic, security-events, registry/device, (auth)/invite/[token], form-controls, field, search-bar |
| item | Item (variant default/outline/muted; size default/sm/xs), ItemMedia (default/icon/image), ItemContent, ItemActions, ItemGroup, ItemSeparator, ItemTitle, ItemDescription, ItemHeader, ItemFooter | unused |
| kbd | Kbd, KbdGroup | command-search (⌘K hint) |
| label | Label | (auth)/invite/[token], form-controls (and ui/field) |
| marker | Marker — non-standard (chat kit): section/time marker line, variant default/border | unused |
| menubar | Menubar… (full set) | unused |
| message-scroller | MessageScrollerProvider, MessageScroller, MessageScrollerViewport, MessageScrollerContent, MessageScrollerItem, MessageScrollerButton (from `@shadcn/react/message-scroller`) — non-standard chat kit | unused |
| message | MessageGroup, Message, MessageAvatar, MessageContent, MessageFooter, MessageHeader — non-standard chat kit | unused |
| native-select | NativeSelect (size sm/default; chevron icon overlay), NativeSelectOption, NativeSelectOptGroup | components/native-select, preferences, auth-preferences |
| navigation-menu | NavigationMenu… | unused |
| pagination | Pagination… | unused (Pager is custom) |
| popover | Popover, PopoverContent, PopoverDescription, PopoverHeader, PopoverTitle, PopoverTrigger | tenant-switcher |
| progress | Progress, ProgressTrack, ProgressIndicator, ProgressLabel, ProgressValue | form-controls (ProgressMeter) |
| questionnaire | Questionnaire, …Actions, …Choice, …ChoiceDescription, …Choices, …Description, …Error, …Input, …Item, …Next, …Previous, …Progress, …Skip, …Submit, …Title (from `@shadcn/react/questionnaire`) — non-standard multi-step form | unused |
| radio-group | RadioGroup, RadioGroupItem | unused |
| resizable | ResizablePanelGroup, ResizablePanel, ResizableHandle | unused |
| scroll-area | ScrollArea, ScrollBar | unused |
| select | Select… (base-ui select) | unused (console uses native selects everywhere for no-JS forms) |
| separator | Separator | (console)/layout.tsx (header) (+ ui internals) |
| sheet | Sheet, SheetTrigger, SheetClose, SheetContent, SheetHeader, SheetFooter, SheetTitle, SheetDescription | ui/sidebar (mobile) |
| sidebar | SidebarProvider, Sidebar, SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupAction, SidebarGroupContent, SidebarGroupLabel, SidebarHeader, SidebarInput, SidebarInset, SidebarMenu, SidebarMenuAction, SidebarMenuBadge, SidebarMenuButton, SidebarMenuItem, SidebarMenuSkeleton, SidebarMenuSub, SidebarMenuSubButton, SidebarMenuSubItem, SidebarRail, SidebarSeparator, SidebarTrigger, useSidebar | (console)/layout.tsx, app-sidebar, tenant-switcher |
| skeleton | Skeleton | ui/sidebar only |
| slider | Slider | form-controls |
| sonner | Toaster | root layout |
| spinner | Spinner (Loader2Icon, `role=status`, `aria-label="Loading"`) | action-form |
| switch | Switch | form-controls |
| table | Table, TableHeader, TableBody, TableFooter, TableHead, TableRow, TableCell, TableCaption | data-table |
| tabs | Tabs, TabsList (variant default = muted pill / `line` = underline), TabsTrigger, TabsContent, tabsListVariants | databases, certificates, realms/[realm], firewall, applications/[application], url-tabs |
| textarea | Textarea | field.tsx (and ui/input-group) |
| toast | Toaster, Toast, ToastAction, ToastClose, ToastContent, ToastDescription, ToastPortal, ToastProvider, ToastTitle, ToastViewport (base-ui toast) — alternative to sonner | unused (sonner is the toast system) |
| toggle-group | ToggleGroup, ToggleGroupItem | unused |
| toggle | Toggle, toggleVariants | unused |
| tooltip | Tooltip, TooltipTrigger, TooltipContent, TooltipProvider | root layout (TooltipProvider), icon-tip, ui/sidebar |
| trace | Trace, TraceLine, TraceIcon, TraceTitle, TraceDescription, TraceCollapsible, TraceCollapsibleTrigger, TraceCollapsibleContent — non-standard (chat/AI kit: step-by-step execution trace) | unused |

Notes for the rebuild:
- The minimal set actually needed: alert, alert-dialog, avatar, badge, breadcrumb, button, card, chart, checkbox, code-block (copy button + block), collapsible, command, dialog, dropdown-menu, empty, field, input, input-group, kbd, label, native-select, popover, progress, separator, sheet, sidebar, skeleton, slider, sonner, spinner, switch, table, tabs, textarea, tooltip. Everything else was installed with the full registry and is unused.
- Forms deliberately use native `<select>` (NativeSelect) and hidden inputs so Server Actions work without JavaScript.
- Base UI idioms to keep: `render={<Link/>}` + `nativeButton={false}` for link-styled buttons; `AlertDialogTrigger render={<Button/>}`; `keepMounted` on collapsible content.

## 5. Cross-cutting

### 5.1 Architecture principles (from source comments)
- Server-first backend-for-frontend (ADR-0009): Server Components + Server Actions call opngw-control from the console server; **the browser never talks to the management API** (except through the console's own route handlers, e.g. `/api/v1/[...path]` proxy, live stream, uploads/downloads).
- Client components only where needed; no `useEffect` (ref callbacks with cleanup, `useSyncExternalStore`, event handlers instead).
- Long lists are paged via `?page=` (`lib/paging.ts`, `PAGE_SIZE = 25`): `pageOf(v)` (1-based, invalid → 1); `paginate(rows, v, size)` → `{rows, page, total}`, page clamped to last page. Lists are loaded completely and paged in the console unless the API pages.
- Search: `lib/search.ts` `matches(query, ...values)` — case-insensitive substring over any value; empty query matches all (used with `?q=`).
- Path alias `@/*` → repo root. ESLint: next core-web-vitals + typescript; `no-unused-vars` warns with `argsIgnorePattern: "^_"` (server actions used with `useActionState` take `_prev` first).

### 5.2 i18n (`lib/i18n/`)
- Files: `en.ts` (reference, `as const`, ~1560 lines), `de.ts` (`Messages` typed, must have every key), `index.ts`, `server.ts`, `client.tsx`.
- `LOCALES = ["en","de"]`, `LOCALE_COOKIE = "opngw_locale"`. `MessageKey = keyof typeof en` — keys are type-checked; `Messages = Record<MessageKey,string>`.
- `translator(messages)` → `t(key, vars?)`: replaces `{name}` placeholders via `replaceAll`. No pluralisation, no ICU, no date/number formatting in i18n (formatting is done inline with `toLocaleString` etc. per page).
- Server: `getLocale()` = cookie → else `Accept-Language` starting with `de` → `de`, else `en`. `getT()` for Server Components/Actions. Client: `useI18n()` → `{locale, t}`.
- Locale switch: `setLocale` server action (cookie, 1 year) + `router.refresh()` (sidebar user menu, `/settings` LanguageSelect, auth pages).
- Key naming: flat dotted strings `namespace.key[.sub]`. Namespaces (approx. key count): apps 151, realms 149, postgres 51, sso 46, brand 44, nav 40, registry 38, overview 37, databases 36, firewall 35, settings 31, waf 30, exports 27, certs 25, storage 24, common 24, traffic 23, versions 22, tokens 21, retention 20, roles 18, usage 17, public 17, transfer 16, live 16, domains 16, events 15, access 15, sessions 14, github 14, directories 14, scim 13, members 13, device 13, apiKeys 13, start 12, dns 12, resilience 11, rate 11, import 11, spam 10, rewrite 10, auth 10, privacy 9, cors 9, audit 9, groups 8, acmeServer 8, recovery 7, appAuth 7, invite 6, deploy 6, breaker 6, search 5, region 5, protocol 5, limits 5, pager 4, slowStart 3, quota 3, apis 3, tenants 2, setup 2, error 2, app 1.
- Shared keys worth keeping: `common.*` (save, saved, cancel, confirmTitle "Are you sure?", copy, copied "Copied to the clipboard", secret, empty "Nothing here yet", create, delete, never, name, close, email, role, none, on, off, any, yes, no, saving "Saving…", copyOnce "Copy it now – it is shown only once.", downloadOnce), `search.*` (placeholder "Quick search…", empty "Nothing found.", table "Search…", reload, tenants), `pager.*` (label, range "{from}–{to} of {total}", previous, next), `error.title` "Something went wrong", `error.notFound`.
- **Dynamic keys** (built with template strings; all variants must exist in both locales):
  - `roles.org.{owner|admin|compliance|member}` and `.hint`; `roles.tenant.{admin|editor|operator|viewer|auditor}` and `.hint` (order from `lib/roles.ts` `ORG_ROLES`, `TENANT_ROLES`, most rights first).
  - `tokens.scope.{config:read|config:write|config:deploy|audit:read|people:read|people:manage|registry:pull|registry:push}`.
  - `apps.status.{building|pending|releasing|rolling_out|succeeded|failed|superseded}`, `apps.kind.{api|application|workflow|worker}`, `apps.resource.{bucket|sqlite|postgres|mysql|oidc}`, `apps.build.{queued|running|succeeded|failed}`.
  - `postgres.status.{pending|running|succeeded|failed}`.
  - `public.{pending|valid|failed}` (public certificate status).
  - `waf.category.{c}`, `waf.categoryHint.{c}` (WAF rule categories).
  - `exports.kind.{webhook|syslog|otlp}`, `exports.stream.{traffic|security_events|audit}`.
  - `retention.{field}` and `retention.kind.{kind}`.
  - `realms.attribute.{text|integer|boolean}`, `realms.kind.{web|spa|native|service}`, `realms.client.organizations.{none|optional|required}`, `realms.role.kind.{directory|organization}`.
  - `brand.color.{name}`, `brand.picture.{kind}`, `brand.link.{imprint|privacy|terms|support}`.
  - `sso.protocol.{oidc|saml}`; `usage.kind.{api_key|oauth_client|anonymous}`, `versions.status.{draft|beta|stable|deprecated|retired}` (only in unused `version-usage.tsx`).
  - Nav labels are `MessageKey`s stored in `lib/nav.ts`.
- **Orphaned key groups** (left from the removed hand-made routes/pools/APIs, ADR-0082; no code references them): `import.*`, `breaker.*`, `resilience.*`, `cors.*`, `rewrite.*`, `slowStart.*`, `protocol.*`, `limits.*`, `quota.*`; `apis.*`, `versions.*`, `usage.*`, most `access.*` only used by unused components (`api-fields.tsx`, `version-usage.tsx`). Can be dropped in a rebuild.

### 5.3 Types (`lib/types.ts`, mirrors control OpenAPI `/api/openapi.json?api-version=1`)
Roles/identity:
- `OrgRole = owner|admin|compliance|member`; `TenantRole = admin|editor|operator|viewer|auditor`.
- `User {id, email, display_name, super_admin, platform_admin, sso_idp_id|null, created_at}`; `Organization {id, name, slug, created_at}`; `Tenant {id, organization_id, name, slug, region|null, created_at}`.
- `MeTenant {tenant, role: TenantRole|null}`; `Me {user, organizations: {organization, role: OrgRole|null, tenants: MeTenant[]}[]}`.
- `Member<R> {user, role: R}`; `Ceremony {ceremony_id, options}` (WebAuthn); `ManagementToken {id, name, tenant_id, scopes: TokenScope[], created_at, expires_at, last_used_at, expired}`; `AppLogin {id, label, created_at, last_used_at, expires_at, push, current}`; `RegistryLogin {id, label, management_token_id, created_at, last_used_at, expires_at}`; `RegistryDevice {user_code, client, created_at, expires_at, status: pending|approved|denied}`.
- `FormState {ok?, error?, secret? (one-time value to show), download? {name, type, base64} (one-time file)}` — return type of every `useActionState` server action.

Applications/hosting:
- `Application {id, name, components: ApplicationComponent[], resources: ApplicationResource[], environments: string[], manifest? (single read), latest_deployment {id, environment, status, created_at}|null, created_at, updated_at}`.
- `ApplicationComponent {name, kind: api|application|workflow|worker, preset|null, port|null, routes[], postgres, bindings[]}`; `ApplicationResource {name, kind: bucket|sqlite|postgres|mysql|oidc, provider: opngw|external, version|null, used_by[]}`; `ApplicationSecret {environment, name, created_at, updated_at}`.
- `DeploymentStatus = building|pending|releasing|rolling_out|succeeded|failed|superseded`; `ApplicationDeployment {id, environment, status, message, images: Record<component,image>, node_id, created_by, created_at, updated_at, containers?: DeploymentContainer[], builds?: {component, status: queued|running|succeeded|failed, digest, error, log, updated_at}[]}`; `DeploymentContainer {component, replica, state, current, exit_code, message, updated_at}`.
- `ApplicationInputs {environment, secrets: {name, source: generated|computed|input, description, set}[], variables: {name, description, default, value}[], missing: {kind: secret|variable, name, description}[], sign_in: {resource, wanted, domain, directory{id,name}|null, client{id,name}|null}[]}`.
- `ApplicationSource {repository, branch, path, has_token, installation_id|null, auto_deploy, updated_at}`; `GitHubConnection {install_url|null, slug|null, installations: {installation_id, account, created_at}[]}`; `GitHubRepository {installation_id, full_name, html_url, default_branch, private}`.
- `ManagedRoute {application_id, application, environment, host|null, prefix, access: (public|api_key|oauth|mtls|zero_trust)[], targets}`.
- `StorageBucket {id, name, created_at}`; `StorageKey {id, name, write, all_buckets, buckets[], created_at}`; `StorageKeyCreated` + `secret`.
- `HostedDatabase {id, name, max_bytes, created_at, restored_to|null}` (SQLite); `DatabaseToken {id, name, created_at}`, `DatabaseTokenCreated` + `token_secret`.
- `PostgresInstance {id, kind: application|standalone, application{id,name}|null, environment|null, resource, version, database, owner_user, user, grants: default|explicit, deployed, state|null, backups {latest_base_backup_at, oldest_restorable_at}, last_export|null, last_import|null, endpoint {host|null, port, allow[], created_at}|null}`; `PostgresJob {id, instance, kind: export|import, format: custom|sql, status: pending|running|succeeded|failed, message, bytes, file_name, requested_by, created_at, started_at, finished_at, expires_at, downloadable}`; `PostgresConnection {host, port, database, owner_user, owner_password, user, password, owner_url, url}`.
- `RegistryRepository {name, path, image}`; `RegistryTag {tag, digest, media_type, size, created|null, platforms[]}`.

Gateway/security/observability:
- `ApiKey {id, tenant_id, name, scopes[], created_at, created_by, expires_at|null}`; `Directory {id, tenant_id, name, issuer, jwks_uri, audiences[], algorithms[], introspection {endpoint, client_id, secret_id}|null, updated_at}`.
- `CertificateInfo {serial, profile: server|client|node, common_name, names[], not_after, created_at, revoked_at}`; `PublicCertificate {id, hosts[], status: pending|valid|failed, not_after, last_error, created_at, challenge: http-01|tls-alpn-01|dns-01, dns_provider_id}`; `DnsProvider {id, name, kind: cloudflare|webhook, url, propagation_seconds, created_at}`; `PkiInfo {configured, acme, authorities: {id, parent_id, subject, not_after, key_online, offline_crl_next_update, pem}[]}`; `AcmeServerInfo {directory|null, eab_keys: {id, name, created_at}[]}`.
- `RuleAction` = `{type:"block", status}` | `{type:"log"}` | `{type:"skip"}` | `{type:"challenge"}` | `{type:"set_header", name, value}` | `{type:"rate_limit", requests, window_seconds, keys?}`; `FirewallRule {id, tenant_id, position, description, expression, action, enabled, updated_at}`; `RuleList {id, tenant_id, name, items[], updated_at}`; `WafSettings {tenant_id, mode: off|monitor|block, disabled[], exceptions: WafException {rule, path_prefix?, location?}[], spam?: SpamSettings {enabled, honeypots[], duplicates, bursts}, updated_at}`.
- `SecurityEvent {id, tenant_id, at, request_id, route, rule, action, location, method}`; `TrafficEntry {id, at, request_id, route, version, method, status, duration_us, auth: ""|api_key|oauth, credential, client, upstream}`; `AuditRecord {seq, id, at, actor_user_id, action, subject, before, after, hash}`.
- `LiveSnapshot {at, window, rps, error_rate, client_error_rate, p50_ms, p95_ms, series {at, requests, errors}[], routes: LiveGroup[], nodes: LiveGroup[]}`; `LiveGroup {key, rps, error_rate, p95_ms}`.
- `LogExport {id, tenant_id, name, kind: webhook|syslog|otlp, endpoint, streams: (traffic|security_events|audit)[], enabled, created_at, last_success_at, last_error}`; `Retention {traffic_days, security_event_days, usage_days}`; `OrgDomain {organization_id, domain, record_name, record_value, tenant_id, tenant_role, created_at, verified_at}`.
- SSO: `IdentityProvider {id, tenant_id|null, name, config: {protocol:"oidc", issuer, client_id, scopes[], groups_claim} | {protocol:"saml", entity_id, sso_url, certificates[], email_attribute, name_attribute, groups_attribute}, has_secret, enforce_new, created_at, updated_at}`; `GroupRole {group, role}`; `ScimView {base_url, tokens {id,name,created_at,expires_at,last_used_at}[], users, groups {name, members}[]}`; `IdpView {idp|null, redirect_uri, saml {entity_id, acs_url, metadata}, certificates {subject, fingerprint, not_after}[]}`.
- Realms: `Branding {title?, primary?, primary_dark?, background?, background_dark?, radius?, layout?: center|left|right, theme?: system|light|dark, texts?: Record<page,{heading?,text?}>, links? {imprint?, privacy?, terms?, support?}}`; `Realm {id, tenant_id, name, domain, issuer, record_name, record_value, domain_verified_at, audience, sign_up, passwords, require_mfa, branding, created_at, updated_at, assets?, mail?}`; `RealmClient {id, realm_id, name, kind: web|spa|native|service, has_secret, redirect_uris[], logout_uris[], scopes[], home_url, organizations: none|optional|required, branding, created_at, updated_at, assets?}`; `RealmUser {id, email, email_verified, display_name, has_password, passkeys, totp, locked_until, disabled_at, last_sign_in_at, created_at}`; `RealmRole {id, name, description, kind: directory|organization, permissions[], manage_members}`; `RealmOrganization {id, name, members, disabled_at, created_at}`; `RealmMember {user_id, email, display_name, roles[], since}`; `RealmInvitation {email, client_id, organization_id, roles[], created_at, expires_at}`; `RealmAttribute {key, label, kind: text|integer|boolean}`; `RealmAttributeValues`; `RealmProvider {id, name, issuer, client_id, sign_up}`; `RealmProviderLink {provider, subject}`.
- **Legacy types** still in the file but unused by any page (removed hand-made routing, ADR-0082): `Pool`, `HealthCheck`, `CircuitBreaker`, `HeaderRewrite`, `RouteRewrite`, `RouteCors`, `Retries`, `ApiSchema`, `Api`, `ApiVersion`, `VersionStatus`, `ApiUsage`, `RouteAccess`, `Route`, `RateKey`, `RateLimit`, `PendingChanges`, `Changes`, `Deployment`, `Node`, `Rollout` (some referenced only by the unused components `api-fields.tsx`, `version-usage.tsx`, `overview.tsx`, `ref-badge.tsx`; `lib/versions.ts` `liveStatus()` likewise).

### 5.4 Control client (`lib/control.ts`, `server-only`)
- Env: `OPNGW_CONTROL_URL` (default `http://127.0.0.1:8080`), `OPNGW_PUBLIC_ORIGIN` (default `http://localhost:3000`). URL = `${CONTROL_URL}/api${path}{?|&}api-version=1`.
- Every request sends `origin: PUBLIC_ORIGIN`, `accept: application/json`, `cookie: __Host-opngw_session=<browser cookie value>` (if present), JSON body with `content-type`, `cache: "no-store"`.
- `class ApiError extends Error {status, code, message}` — built from error body `{"error": code, "message": text}` (fallback code `"error"`, message = statusText). 204 → `undefined`.
- `control<T>(path, {method?, body?})` — throws `ApiError`. Used in Server Actions.
- `load<T>(path)` — GET for pages; on `ApiError` 401 → `redirect("/login")`; other errors propagate to `error.tsx`. Pages catch 403/404 themselves where they degrade.
- `controlSocket(path)` — Node WebSocket to `ws(s)://…` with cookie + origin headers (undici extension) — used by live stream route.
- `controlFetch(path, {method, headers?, body?})` — raw fetch, streams allowed (`duplex: "half"` for ReadableStream bodies) — tenant archive export/import, Postgres dump download/import, app authorize decide.
- `controlUpload(path, ArrayBuffer)` — `PUT` `application/octet-stream` (branding pictures).
- `controlText(path)` — text answer (JSON Lines audit export).
- `controlSignIn<T>(path, body)` — POST that starts a session; copies the control `Set-Cookie` value (and Max-Age) into the browser cookie (httpOnly, secure on https, SameSite=strict, path /).
- `bindSso(state)` / `takeSsoBinding()` — SSO login-CSRF binding cookie (SameSite=None, secure, 10 min, single use).
- `clearSession()` — deletes the browser session cookie.
- `fromConsole(request)` — route-handler CSRF check: `Sec-Fetch-Site === "same-origin"` if the header exists, else `Origin === PUBLIC_ORIGIN`.
- `errorMessage(error)` — `ApiError.message` or "The request failed. Please try again." (English, not translated).
- `loadIssuers(tenant)` — `GET /tenants/{t}/directories` + `GET /tenants/{t}/realms` → `{id,name}[]` (token issuers for OAuth access).
- `lib/setup.ts`: `guideCookie(tenant) = "opngw_guide_{tenant}"`, `guideDismissed(tenant)` (value `"hidden"`) — quick-start on the overview.

### 5.5 `proxy.ts` (Next 16 middleware) — CSP
- Per request: `nonce = base64(randomUUID())`; sets request headers `x-nonce` and `Content-Security-Policy`, and the response CSP header.
- Policy: `default-src 'self'`; `script-src 'self' 'nonce-…' 'strict-dynamic'` (+ `'unsafe-eval'` in development); `style-src 'self' 'nonce-…'`; `style-src-attr 'unsafe-inline'` (popover positioning); `img-src 'self' blob: data:`; `font-src 'self'`; `connect-src 'self'`; `object-src 'none'`; `base-uri 'self'`; `form-action 'self'`; `frame-ancestors 'none'`; `upgrade-insecure-requests` only when the request is https (`nextUrl.protocol` or `x-forwarded-proto`), because Safari upgrades http://localhost.
- Matcher: all paths except `api`, `brand`, `_next/static`, `_next/image`, `favicon.ico`; skipped for prefetch requests (`next-router-prefetch` header or `purpose: prefetch`).

### 5.6 `next.config.ts`
- `poweredByHeader: false`; `output: "standalone"` only when `NEXT_OUTPUT=standalone` (container image `deploy/docker/console.Dockerfile`).
- `experimental.serverActions.bodySizeLimit = "3mb"` (uploads through Server Actions, e.g. documents/pictures up to 2 MiB).
- Headers on `/:path*`: `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`.
- Note: `no-referrer` makes `Origin: null` on form posts → why `fromConsole()` prefers `Sec-Fetch-Site`.
