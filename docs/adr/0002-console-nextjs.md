# ADR-0002: Console with Next.js, TypeScript and shadcn/ui

- **Status:** accepted
- **Date:** 2026-11-18
- **Refs:** PLAN.md §2, §4.4, D13

## Context

The console needs a modern, accessible UI with sidebar, tenant switcher, light/dark mode and i18n.

## Decision

The console is a Next.js app (App Router, TypeScript) using shadcn/ui (style `base-nova`, Base UI) and Tailwind CSS v4 in `console/`, created with `pnpm dlx shadcn@latest init --name console`. It talks exclusively to the management API of `opngw-control`.

## Consequences

- Package manager is pnpm; lint, typecheck and build run in `scripts/check.sh`.
- The session architecture (BFF without its own secrets) is open decision D13.

## Addendum (2026-11-22): Kumo design system

On the user's request both consoles use **Kumo** (`@cloudflare/kumo`, Cloudflare's design system,
MIT, built on Base UI like our shadcn/ui setup) where possible:

- Kumo's Tailwind styles are imported before Tailwind; the shadcn/ui CSS variables are mapped to
  Kumo tokens (`--color-kumo-*`), so every remaining shadcn component looks like Kumo. Kumo's tokens
  switch with `color-scheme` (`light-dark()`), set by `data-mode` on `<html>` (next-themes writes
  both `class` and `data-mode`). Text uses Kumo's system font stack; code uses Geist Mono.
- **Kumo components:** tables and empty states (`DataTable`), badges, buttons, inputs, text areas
  and selects use Kumo's components or Kumo's own variant classes (`buttonVariants`,
  `inputVariants`) on Base UI primitives where we need Base UI features (`render` for links and
  dialog triggers). Kumo's compound components are re-exported one by one from
  `components/kumo.tsx`, because Server Components cannot access `Table.Header` on a client
  reference.
- **shadcn/ui with Kumo tokens** where Kumo has no equivalent or a different composition: sheet,
  alert dialog, native select, sidebar, tabs (Kumo's tabs take items, ours compose server-rendered
  panels), checkbox, field layout, toasts.
- Kumo's primary/destructive buttons set their colour variables inline; our Button sets the same
  mixes with classes.
- **Layout after the Cloudflare dashboard:** sidebar in sections (traffic, security, manage) with a
  quick search (Kumo command palette, ⌘K / Ctrl+K) for pages and tenants; segmented tabs; key
  figures in one joined strip (`StatStrip`); settings as titled sections with row cards
  (`SettingsSection`, `SettingsCard`, `SettingsRow`); sign-in and setup without a card frame.
- **Second round after more Cloudflare screenshots:** sidebar with collapsible sub menus (API
  management, firewall tabs, identity, certificate tabs, settings pages; `?tab=` opens a tab);
  create forms as a full-screen setup page (`CreateDialog`: title left, form card in the middle,
  sections in Kumo's `TableOfContents` on the right, active section by scroll position) instead of
  side panels; settings split into General (language, appearance), Sign-in & security, Sessions
  and Organization; a search bar above lists (`?q=`, filtered on the server, `SearchBar`).
- **Settings as a popup:** `/settings/*` render in a large overlay over the console with their own
  navigation (Profile: general, sign-in & security, sessions; Account: members, tenants) and the
  signed-in user at the bottom; the X and Escape close it. Pages inside it replace each other in
  the history, so closing returns to the console page it was opened from. Members and tenants
  are created with the setup-style dialog.


## Addendum (2026-11-23): deploy on save, targets and target pools

- **Deploy on save.** Every configuration change made in the console is deployed right away.
  - After a successful Server Action, the console checks the tenant's pending changes and deploys
    them; there is no separate publishing step anymore.
  - Without the deploy permission (403), the change stays a draft and the banner offers it to
    someone who may deploy.
  - A rejected deployment (for example a route conflict) is reported in the form, and the draft
    is kept.
  - The management API keeps drafts and explicit deployments, so automation can still batch
    changes.
- **Targets and target pools** are separate pages.
  - `/targets` lists every target address with the pools it belongs to. Targets can be added to a
    pool there, or removed from all pools.
  - `/target-pools` manages pools and shows which routes use them.
- **References as badges.** References are rendered as badges (`RefBadge`) that link to the
  referenced resource, with a search filter:
  - the API and pool of a route,
  - the targets and routes of a pool,
  - the routes of an API,
  - the pools of a target.
