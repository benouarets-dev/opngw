# UI inventory: opngw-login (hosted sign-in pages)

Source: `benouarets-dev/opngw-login` at `d2fd14f` (Next.js 16.4 App Router, React 19.3, Tailwind v4,
shadcn `base-nova` on `@base-ui/react`, Cloudflare Kumo tokens, `next-themes`, `lucide-react`, `uqr`).
Sign-in pages of user directories (ADR-0048), served on each directory's own domain (e.g.
`id.example.com`). **The request host selects the directory (realm).** The browser talks only to this
server; it talks to the sign-in API of `opngw-control` (`OPNGW_LOGIN_API_URL`, default
`http://127.0.0.1:8082`, prefix `/login/v1`). Dev port 3002; container port 3000; health `/healthz`.

Not present in this app (despite the product framing): no OAuth consent screen, no separate MFA
challenge choice page, no email-verification-on-sign-up page (sign-up just mails a link; the link
target is handled by the API/other flows), no "continue as" account chooser UI (action + strings exist,
unused — see §5.6).

---

## 1. Shell

### 1.1 Root layout (`app/layout.tsx`)

- Single root layout, no nested layouts, no `loading`/`error`/`not-found` files (Next defaults apply).
- Loads in parallel: request headers, locale (`getLocale`), context (`getContext()`, `GET /context`).
- `<html lang={locale} suppressHydrationWarning class="font-sans antialiased" style={brandStyle(branding)}>`
  (style only when a context exists).
- `<body>` → `ThemeProvider(nonce = x-nonce header, defaultTheme = branding.theme ?? "system")` →
  `I18nProvider(locale)` → page.
- `viewport.colorScheme = "light dark"`.
- `generateMetadata`:
  - `name = branding.title ?? client ?? realm`.
  - `title.default = name ?? t("signIn.title")`; `title.template = name ? "%s · {name}" : "%s"`.
    Each page sets its own title (listed per route) → e.g. "Sign in · Acme".
  - `robots: { index: false, follow: false }`.
  - Icons: `assets.favicon` if set; else `/brand/opngw-icon-black.png` (light scheme) and
    `/brand/opngw-icon-white.png` (dark scheme) via `media` queries.

### 1.2 Context (what every page knows)

`GET /login/v1/context?request=<x-sign-in-request>&invitation=<x-sign-in-invitation>`; cached per
request (`React.cache`); any error → `null` ("unknown host"). Type `Context`:

| Field | Meaning |
|---|---|
| `realm` | directory name |
| `passwords` | passwords allowed in this directory |
| `sign_up` | self sign-up allowed |
| `mail` | mail configured → reset-by-mail / change-email / invite-by-mail available |
| `branding` | see 1.3 |
| `assets` | partial `{logo, logo_dark, background, favicon}` → URLs (served via `/assets/...`) |
| `client` | name of the requesting application or `null` |
| `home_url` | app home or `null` (unused in UI) |
| `login_hint` | prefill for email fields or `null` |
| `user` | email of the signed-in person or `null` |
| `providers` | `[{id, name, sign_up}]` external identity providers |

The application whose brand is shown is chosen by the `request` query param (pending OIDC request) or
the invitation token (`/invitation?token=`, or `invitation=` on `/sign-in` and `/code`), passed from the
proxy as headers.

### 1.3 Branding (per realm / per application)

`Branding` from the API:

| Field | Effect |
|---|---|
| `title` | page title suffix; brand mark text (if not "opngw") |
| `primary` / `primary_dark` | `--brand-primary` / `--brand-primary-dark` → `--primary`, `--link` (dark uses `_dark`, falls back to light) |
| (derived) | `--brand-on-primary(-dark)` = `#000000` or `#ffffff` by WCAG contrast (`readableOn`, expects `#rrggbb`) |
| `background` / `background_dark` | `--brand-page(-dark)` → `--page` = body background |
| `radius` (px) | `--brand-radius` → `--radius` (default `0.5rem`); all radii derive from it |
| `layout` | `center` (default) / `left` / `right`: placement relative to background picture (see Shell) |
| `theme` | `system` (default) / `light` / `dark` → next-themes `defaultTheme` |
| `texts[locale]` | `{heading?, text?}`: overrides title/description of **/sign-in only** |
| `links` | `{imprint?, privacy?, terms?, support?}` URLs → footer links |

Assets: `logo`, `logo_dark` (brand mark), `background` (page picture, not on `wide` pages), `favicon`.
Colours are applied as inline `style` on `<html>` (CSP allows `style-src-attr 'unsafe-inline'`).

Default opngw assets in `public/brand/`: `opngw-black.png`, `opngw-white.png` (wordmark, 3446×614),
`opngw-icon-black.png`, `opngw-icon-white.png` (icon, 707×448).

### 1.4 Locale handling

- Languages: `en`, `de` (`lib/language.ts`: `LANGUAGES`, `LANGUAGE_COOKIE = "opngw_language"`).
- Resolution (`getLocale`): `?lang=` (via proxy header `x-sign-in-language`) → cookie `opngw_language`
  → `Accept-Language` starting with `de` → `en`.
- `?lang=en|de` on any page: proxy sets cookie `opngw_language` (path `/`, `SameSite=Lax`, `HttpOnly`,
  `Secure` if https, 1 year).
- Locale is sent to the API as `accept-language` (language of mails).
- Language switch in footer rebuilds the current URL with the page's `query` props + `lang=<code>`
  and does a full navigation.

### 1.5 Providers

- `ThemeProvider` (next-themes): `attribute=["class","data-mode"]`, `enableSystem`,
  `disableTransitionOnChange`, `defaultTheme` from branding, CSP nonce.
- `I18nProvider`: React context `{locale, t}` for client components (`useI18n`).

### 1.6 Proxy (`proxy.ts`, Next 16 "proxy" = middleware) and CSP

Matcher: all paths except `oauth2`, `.well-known`, `assets`, `brand`, `healthz`, `_next/static`,
`_next/image`; skipped for prefetch requests (`next-router-prefetch` header or `purpose: prefetch`).

Per request:
- Nonce = base64(randomUUID). Request headers set: `x-nonce`, `Content-Security-Policy`,
  `x-sign-in-request` (= `?request`), `x-sign-in-invitation` (`?token` on `/invitation`; `?invitation`
  on `/sign-in` and `/code`; else empty), `x-sign-in-language` (valid `?lang` only).
- Response CSP:
  `default-src 'none'; script-src 'self' 'nonce-…' 'strict-dynamic' ['unsafe-eval' in dev];
  style-src 'self' 'nonce-…'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self';
  connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none';
  [upgrade-insecure-requests if https]`.
- Https detection: URL protocol or `x-forwarded-proto: https`.

### 1.7 Static headers (`next.config.ts`, all paths)

`X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin`, `X-Frame-Options: DENY`,
`Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(),
publickey-credentials-get=(self), publickey-credentials-create=(self)`. `poweredByHeader: false`.
`output: "standalone"` when `NEXT_OUTPUT=standalone` (Dockerfile).

---

## 2. Routes

Conventions used below:
- "Shell(...)" = the `Shell` frame (§3.1) with given props. `query` = params kept on language switch.
- Link style "link" = `font-medium text-link underline-offset-4 hover:underline` unless stated.
- All forms are `ActionForm` (server action, progressive enhancement; result messages rendered below
  the button, §3.2) unless stated. Error messages come from `message()` mapping (§5.3).
- Messages quoted in English; German in §5.1.

### 2.1 `/` — `app/page.tsx`
Redirects to `/account`.

### 2.2 `/sign-in` — `app/sign-in/page.tsx`

Title (metadata): "Sign in".
Query: `request` (pending OIDC request id), `done` (`reset` | `email`), `invitation` (invitation token),
`federation` (`failed`), `lang`.
Data: context only.

**No context (unknown host):** Shell(context null, title "That did not work") with muted text
"There are no sign-in pages at this address."

**Normal:**
- Shell title = `branding.texts[locale].heading` ?? "Sign in".
- Description = `branding.texts[locale].text` ?? "to continue to {client}" where
  target = `client ?? branding.title ?? realm`.
- `query = {request, invitation, federation}`.
- Footer (only if `context.sign_up`): muted "Don't have an account?" + link "Sign up" →
  `/sign-up[?request=…]`.
- Body, in order:
  1. If `federation=failed`: red alert box (`role=alert`, rounded-lg, destructive border/bg 10%,
     text-xs): "Sign-in with the provider failed. Try again or choose another sign-in method."
  2. If `done=reset`: neutral status box (`role=status`, muted bg): "Done. Sign in with your new
     password." If `done=email`: "Your new address is confirmed."
  3. Methods block (`flex-col gap-2.5`):
     - `ProviderButtons(providers=all, request, invitation)` (§3.6): one outline button per provider,
       "Continue with {provider}" with brand icon.
     - Passkey `PasskeyForm(mode="get")`: button with `KeyRoundIcon` + "Continue with a passkey";
       variant `outline` if passwords enabled, else `default` (primary). Button styling: h-10,
       left-aligned, gap-3, px-4. Hidden inputs `request`, `invitation`. If passwords are **disabled**
       a checkbox `remember` ("Stay signed in", id `remember-passkey`) sits above the button.
       Flow: `passkeyStart()` → `POST /passkey/start {}` → `navigator.credentials.get` →
       `passkeyFinish(ceremony_id, credential, formData)` → `POST /passkey/finish {request, ceremony_id,
       credential, remember}` (session cookies relayed) → `{redirect}`; with invitation and target
       `/account` the redirect becomes `/invitation?token=…`; browser does
       `window.location.assign(redirect)`. Errors: "This browser does not support passkeys." (no
       `PublicKeyCredential`), "The passkey prompt was cancelled." (create/get threw), "The passkey
       was not accepted." (finish failed, unless mapped code), "Something went wrong. Please try again."
       (start failed).
  4. If `context.passwords`: `PasswordSignIn` (§3.5) with `request`, `invitation`,
     `initialEmail = login_hint`, `forgot` link; it renders the methods block + "or" divider above the
     email form on the email step only. If passwords disabled: methods block only, then the forgot link
     below it (only if `mail`).
     - Forgot link (only if `context.mail`): text-xs link "Forgot password or lost passkey?" →
       `/forgot[?request=…]`. With passwords, it appears as label action next to the "Password" label
       on the password step.
  5. Recovery: `<details>` collapsed; summary centered text-xs muted "Use a recovery code" +
     chevron rotating 180° when open. Inside a muted rounded box: form (`signInWithCode`, outline button
     "Sign in") with hidden `request`, `invitation`; fields:
     - `email` (type email, id `recovery-email`, label "Email address", placeholder "Enter your email
       address", autocomplete `username`, default `login_hint`, required)
     - `code` (label "Recovery code", autocomplete `one-time-code`, placeholder `XXXX-XXXX-XXXX-XXXX`,
       required).
     Action: `POST /recovery {request, email, code}` (session relayed) → redirect to API `redirect`
     (invitation is **not** applied here). Error default: "The recovery code is wrong."

### 2.3 `/code` — `app/code/page.tsx` (TOTP second step)

Title: "Enter code". Query: `step` (ceremony id of the second step), `request`, `invitation`.
Reached by redirect from password sign-in when the API answers `{second_step}` (comment: also after an
external sign-in; that redirect comes from the API's federation callback).
- Shell title "Enter code", description "Open your authenticator app and enter the current code.",
  `query={step, request, invitation}`.
- Footer: link "Back to sign-in" → `/sign-in` + `?request=&invitation=` (those present).
- Form `signInWithTotp`, primary button "Sign in"; hidden `step`, `invitation`; field `code` (label
  "Code", `inputMode=numeric`, autocomplete `one-time-code`, `maxLength=10`, autofocus, required).
- Action: `POST /totp {ceremony_id: step, code}` (session relayed) → redirect (with invitation and
  target `/account` → `/invitation?token=…`).
- Errors: default "The code is wrong or was used already."; API code `start_again` → "Please sign in with
  your password again."; `wrong_code` → same as default.

### 2.4 `/sign-up` — `app/sign-up/page.tsx`

Title: "Create account". Query: `request`. `notFound()` (404) unless `context.sign_up`.
- Shell title "Create account", description "You get a mail with a link to create your account.",
  `query={request}`.
- Footer: muted "Already have an account?" + link "Sign in" → `/sign-in[?request=…]`.
- If any provider has `sign_up=true`: `ProviderButtons` (only those, with `request`, no invitation),
  then "or" divider.
- Form `signUp`, primary button "Send link"; hidden `request`; field `email` (type email, label "Email
  address", placeholder "Enter your email address", autocomplete `email`, default `login_hint`,
  required).
- Action: `POST /sign-up {email, request}` → state `{sent:true}` → status text "If this is possible, a
  mail with a link is on its way. Check your inbox." (non-revealing). Error: "Something went wrong.
  Please try again." (or mapped code).

### 2.5 `/forgot` — `app/forgot/page.tsx` (request reset)

Title: "Regain access". Query: `request`. 404 unless `context.mail`.
- Shell title "Regain access", description "You get a mail with a link to set a new password or
  passkey.", `query={request}`. Footer: link "Back to sign-in" → `/sign-in[?request=…]`.
- Form `requestReset`, button "Send link"; hidden `request`; `email` field identical to sign-up.
- Action: `POST /reset {email, request}` → same "sent" message.

### 2.6 `/reset` — `app/reset/page.tsx` (link from reset mail)

Title: "Regain access". Query: `token`.
Data: `GET /reset?token=…` → `Reset {email, passkey: bool, context}` (context of the link, used for
brand). Any error → invalid.
- **Invalid:** Shell(getContext(), title "Regain access") + `role=alert` text "This link is not valid
  any more. Ask for a new one."
- **Valid:** Shell title "Regain access", description = the email, `query={token}`.
  - If `passkey`: `PasskeyForm(mode="create")`, primary button `KeyRoundIcon` + "Create new passkey";
    hidden `token`. Flow: `POST /reset/passkey/start {token}` → `navigator.credentials.create` →
    `POST /reset/passkey/finish {ceremony_id, credential}` (session relayed) → `{redirect}` → browser
    navigation. Errors default "This link is not valid any more. Ask for a new one."
  - If `passkey && context.passwords`: "or" divider.
  - If `context.passwords`: form `resetPassword`, outline button "Save new password"; hidden `token`;
    hidden readonly `username` (type email, autocomplete `username`, value email — for password
    managers); `password` (PasswordInput, label "New password", hint "At least 12 characters. Several
    words are a good choice.", autocomplete `new-password`, `minLength=12`, required).
    Action: `POST /reset/password {token, password}` → redirect `/sign-in?done=reset`. Errors:
    `too_short`/`too_long`/`too_common` → password messages; else "This link is not valid any more…".

### 2.7 `/email` — `app/email/page.tsx` (confirm new address)

Title: "Confirm address". Query: `token`. Button instead of auto-confirm because mail scanners open
links.
Data: `GET /email?token=…` → `{email}`; error → invalid.
- Shell title "Confirm address", description (valid only) "Use {email} for your account from now on?",
  `query={token}`.
- Valid: form `confirmEmail`, button "Confirm", hidden `token`. Action `POST /email {token}` → redirect
  `/sign-in?done=email`. Error default "This link is not valid any more."
- Invalid: `role=alert` "This link is not valid any more."

### 2.8 `/invitation` — `app/invitation/page.tsx`

Title: "Create your account". Query: `token`.
Data: `GET /invitation?token=…` → `Invitation {email, client, organization, exists, signed_in, context}`.
- **Invalid** (fetch error): Shell(getContext(), "Create your account") + alert "This invitation is not
  valid any more. Ask for a new one."
- Title: `organization ? "Join {organization}" : "Create your account"`.
- **Account exists** (`exists`): description "for {email}", `query={token}`.
  - `signed_in`: form `acceptInvitation`, button "Accept invitation", hidden `token` →
    `POST /invitation/accept {token}` → redirect. Error default "This invitation is not valid…".
  - not signed in: text "Sign in with this address to accept the invitation." + centered underlined
    link "Sign in" → `/sign-in?invitation=<token>` (sign-in then returns to the invitation, see
    `after()`).
- **New account:** description = (`client` ? "You are invited to {client}. " : "") + "for {email}".
  - `PasskeyForm(mode="create")`, primary button `KeyRoundIcon` + "Create account with a passkey";
    hidden `token`; field `name` (id `passkey-name`, label "Name", autocomplete `name`, `maxLength=100`,
    required). Flow: `POST /invitation/passkey/start {token, name}` → create →
    `POST /invitation/passkey/finish {ceremony_id, credential}` (session relayed) → navigation.
  - If `context.passwords`: "or" divider, then form `joinWithPassword`, outline button "Create account
    with a password"; hidden `token`; `name` (id `password-name`, same rules); hidden readonly
    `username` = email; `password` (label "Password", hint "At least 12 characters…", `new-password`,
    `minLength=12`, required). Action `POST /invitation/password {token, name, password}` (session
    relayed) → redirect.
  - Errors default "This invitation is not valid any more. Ask for a new one."; `conflict` → "An
    account with this address exists already. Sign in instead."; password codes mapped.

### 2.9 `/organization` — `app/organization/page.tsx` (choose organization for a request)

Title: "Choose an organization". Query: `request`.
Data: `load("/me/organizations")` → `OwnOrganization[] {id, name, roles[], manages}`; 401 → redirect
`/sign-in`.
- Shell title "Choose an organization", description "to continue to {client}" (if client),
  `query={request}`.
- One form per organization (`chooseOrganization` bound to org id), outline button = org name,
  hidden `request`. Action `POST /organization {request, organization}` → redirect. Error "Something
  went wrong…". Empty list renders nothing (no empty state).

### 2.10 `/organizations/[id]` — `app/organizations/[id]/page.tsx` (manage organization)

Title: "Manage". Params: `id`. Query: `q` (search), `page` (1-based, invalid → 1).
Data: `load("/organizations/{id}?q=…&page=…")` → `ManagedOrganization {id, name, me, members[{user_id,
email, display_name, roles[], since}], total, page_size, roles[{id, name, description,
manage_members}], invitations[{email, roles[], expires_at}], mail}`. 401 → `/sign-in`; other 4xx →
404; 5xx → error thrown.
- Shell(`wide` → max-w-2xl, no background picture) title = org name; description = underlined link
  "Account" → `/account`; `query` = search params.
- `Roles` fieldset (reused): legend (label variant) "Roles"; per role a horizontal Field with checkbox
  `name="roles" value={role.id}` (id `role-{scope}-{role.id}`), label = role name + muted description.
- Sections (`Section`, §3.7):
  1. **Invite** — hint "The person gets a mail with a link." if `mail`, else "You get a link to pass on."
     Form `inviteMember(org.id)`, button "Invite": `email` (type email, label "Email address",
     required) + Roles (none checked). Action `POST /organizations/{id}/invitations {email, roles[]}` →
     `{link}`: if link → status "Pass this link on to the person. It is shown only once." + `<code>`
     select-all link; else "Saved.". Errors: `too_many` → "This person was invited just now, or there
     are too many open invitations."; default "Something went wrong…". Revalidates the page.
  2. **Open invitations** (only if any) — bordered divided list: email (bold, truncated), muted
     "{role names | –} · valid until {date medium}"; ghost sm button "Withdraw" →
     `DELETE /organizations/{id}/invitations/{email}`.
  3. **Members ({total})** —
     - Search form (only if `pages > 1` or `q` set): GET form `role=search`, field `q` (type search,
       label "Search name or e-mail", default `q`). Submitting resets page.
     - List: each member is a `<details>`; summary shows display name + badge "you" (if `user_id ===
       me`), email muted, role names (or "–") right. Expanded:
       - Form `setMemberRoles(org, user)`, outline sm button "Save": Roles prechecked →
         `PUT /organizations/{id}/members/{user} {roles[]}` → "Saved.".
       - Form `removeMember(org, user)` with confirm dialog: ghost sm "Remove from organization" → dialog
         title "Remove from organization", text "{name} loses access to this organization. The account
         stays.", Cancel / destructive "Remove from organization" → `DELETE …/members/{user}`.
       - Errors: `last_manager` or `rejected` → "Somebody must be able to manage the organization.".
     - Pagination (only if `pages > 1`, `pages = ceil(total/page_size)`): `nav aria-label="Pages"`:
       "Previous" link (if page > 1), "Page {page} of {pages}", "Next" link (if page < pages); links keep
       `q`.

### 2.11 `/account` — `app/account/page.tsx` (account portal)

Title: "Account". Query: `request`.
- No context → Shell(null, "That did not work") + "There are no sign-in pages at this address."
- Data: `load("/me")` → `Me` and `load("/me/organizations")`; 401 → `/sign-in`.
  `Me = {user{id,email,email_verified,display_name,has_password,passkeys,totp}, passwords, mail,
  passkeys[{id,name,created_at,last_used_at}], sessions[{id,current,method,created_at,last_seen_at}],
  recovery_codes, recent, mfa: "enroll"|"sign_in"|null}`.
- Dates: `Intl.DateTimeFormat(locale, {dateStyle:"medium", timeStyle:"short"})`.
- `displayName = display_name || email`; initials: two words → first letters of first+last; one word →
  first two letters; none → first two chars of email; uppercased.
- Shell(`wide`, `unstyledCard` → max-w-4xl, children directly in the outer card), `query={request}`.
- `AccountPortal` (§3.3):
  - header: `BrandHeaderMark` + h1 "Account" + subtitle "Manage your account info."
  - user menu (bottom of sidebar): initials avatar, name, email; menu → name/email + sign-out button
    (`LogOutIcon` + "Sign out", destructive text) running `signOut` (no hidden fields).
  - default tab: `security` if `mfa === "enroll"`, else `profile`.
  - Tabs: Profile ("Profile" / heading "Profile details"), Security ("Security" / "Security", badge =
    passkeys count + (totp ? 1 : 0)), Data ("Data & privacy").
- **Banner** (above tab content, every tab):
  - `mfa` set: primary-tinted `role=status` box with `ShieldAlertIcon`: `enroll` → "Set up a passkey or
    an authenticator app to sign in to applications. Then sign in again."; `sign_in` → "To use the
    application, sign in with a passkey or with your password and an authenticator app code." + link
    "Sign in" → `/sign-in[?request=…]`.
  - else if `!recent`: muted box "Sign in again to change how you sign in." + link "Sign in" →
    `/sign-in` (no request).

**Profile tab** (`SettingCard`s, §3.3):
1. Identity card: title = displayName, description = email, icon = initials tile. Drawer "Update
   profile" (pencil): form `updateProfile`, sm button "Save": `display_name` (label "Name",
   autocomplete `name`, `maxLength=100`, default current, required) → `PUT /me {display_name}` →
   "Saved.".
2. Email card: title "E-mail", description = email, `MailIcon`; status badge (emerald, check icon)
   "Verified" if `email_verified`. Drawer "Change email" only if `me.mail`: hint "Currently {email}. The
   new address gets a mail with a link; until it is confirmed nothing changes." + form `changeEmail`,
   sm button "Send link": `email` (label "New address", placeholder "Enter your email address",
   autocomplete `email`, required) → `POST /me/email {email, request: null}` → "If this is possible, a
   mail with a link is on its way…".
3. Organizations card (only if any): title "Organizations", `Building2Icon`, status badge = count.
   List rows: name, role badges; actions: "Manage" link button → `/organizations/{id}` (only if
   `manages && !mfa`); ghost sm "Leave" with confirm (title "Leave", text "You lose access to {name}.")
   → `DELETE /organizations/{org}/members/{me.user.id}` → revalidates `/account`. Error
   `last_manager`/`rejected` → "Somebody must be able to manage the organization.".

**Security tab:**
1. Passkeys card: title "Passkeys", description "Sign in with your fingerprint, face or device lock.
   Safer than a password.", `KeyRoundIcon`, badge = count (if > 0). Drawer "Add passkey" (plus icon),
   opens by default when `mfa === "enroll"` and no passkeys: `PasskeyForm(mode="create")` sm button
   `KeyRoundIcon` + "Add passkey"; field `name` (id `passkey-name`, label "Name, e.g. Laptop",
   `maxLength=60`, optional). Flow: `POST /me/passkeys/start {name}` → create →
   `POST /me/passkeys/finish {ceremony_id, credential}` → "Saved." (revalidate). Body: empty → dashed box
   "No passkeys yet."; else list rows with key icon, name, "last used {date}" / "not used yet", ghost
   "Remove" (text-xs, hover destructive) with confirm (title "Remove", text "You can no longer sign in
   with this passkey.") → `DELETE /me/passkeys/{id}`. Error `last_method` → "The last way to sign in
   cannot be removed."; `sign_in_again` → "Sign in again to change how you sign in."
2. Password card (only if `me.passwords`): title "Password"; description "A password is set. Changing
   it ends all other sessions." / "No password is set."; `LockIcon`; status emerald "Enabled" / outline
   "Not enabled". Drawer "Update password" / "Set password": form `setPassword`, sm "Save": hidden
   readonly `username` = email; `password` (label "New password", hint, `new-password`, min 12,
   required) → `POST /me/password {password}` → "Saved.". Errors: password codes, `sign_in_again`.
3. Authenticator app card (only if `has_password`): title "Authenticator app"; description on "Signing
   in with your password needs a code of your app." / off "A code from an app in addition to your
   password. Passkeys do not need it."; `SmartphoneIcon`; status emerald "Enabled" (shield-check) /
   outline "Not enabled".
   - On: action outline sm "Switch off" with confirm ("Switch off" / "Your password alone is then enough
     to sign in.") → `DELETE /me/totp`.
   - Off: drawer "Set up" (plus; panel title "Authenticator app"; open by default if `mfa === "enroll"`)
     containing two forms: (a) `startTotp` outline sm "Set up" (no fields) → `POST /me/totp/start {}` →
     `{secret, uri}`; server renders QR (`uqr.renderSVG`, ecc M, border 2) as `data:image/svg+xml;base64`
     → shows "Scan this with your app, or enter the key by hand. Then enter the code the app shows.",
     QR `<img>` 176px white bg alt "QR code for the authenticator app", secret `<code>` select-all;
     (b) `finishTotp` sm "Switch on": `code` (label "Code", numeric, `one-time-code`, max 10, required)
     → `POST /me/totp/finish {code}` → "Saved." Errors `wrong_code` → "The code is wrong or was used
     already.", `sign_in_again`.
4. Recovery codes card: title "Recovery codes", description "One-time codes for the case that you lose
   your passkey or password. {count} left.", `TicketIcon`, badge count (secondary if > 0 else outline).
   Form `newRecoveryCodes` outline sm "Create new codes" → `POST /me/recovery-codes {}` → `{codes}` →
   status "Store these codes in a safe place. They are shown only once; earlier codes no longer work." +
   monospace grid (1 col, 2 cols ≥ sm) of select-all codes.
5. Sessions card: title "Sessions", `MonitorIcon`, badge count. Rows: icon tile (passkey → key;
   password/password_totp → lock; others → monitor), method label (Passkey / Password / Password and
   code / External provider / External provider and code / Recovery code), badge "this browser" if
   current, muted last-seen time. Button ghost "Sign out": current → `signOut` (full sign-out,
   redirect); others → `DELETE /me/sessions/{id}` → "Saved.".

**Data & privacy tab:**
1. Card "Your data", "Download everything stored about you, or delete your account.", `DownloadIcon`;
   action = `<a href="/account/export" download>` styled as outline button "Download my data".
2. Danger card (`tone=danger`): title "Danger zone", description "Your account and everything stored
   with it is deleted. This cannot be undone.", `AlertTriangleIcon`. Drawer (destructive variant, trash
   icon) "Delete account": form `eraseAccount` with confirm (title "Delete account", same text), sm
   destructive button: `email` (id `erase-email`, type email, label "Your address, to confirm",
   placeholder = own email, autocomplete off, required) → `DELETE /me {email}` → redirect
   `/signed-out`. Error `wrong_email` → "This is not the address of your account."

### 2.12 `/account/export` — `app/account/export/route.ts` (GET)
`GET /me/export` → JSON pretty-printed, `content-disposition: attachment; filename="account.json"`,
`no-store`, `nosniff`. API error → empty response with API status (502 for non-API errors).

### 2.13 `/sign-out` — `app/sign-out/page.tsx` (RP-initiated logout confirmation)

Title: "Sign out". Query: `client_id`, `uri` (post-logout redirect), `state`. Asks before signing out
(so no other page can sign out via GET).
- No `context.user` → redirect `/signed-out`.
- Shell title "Sign out?", description "You are signed in as {email}.", `query`.
- Form `signOut`, button "Sign out", hidden `client_id`, `uri`, `state` (validated server-side; only
  registered addresses followed).
- Action: `POST /sign-out {client_id|null, uri|null, state|null}` (cookies relayed/cleared) →
  `revalidatePath("/", "layout")` → redirect to API `redirect`.

### 2.14 `/signed-out` — `app/signed-out/page.tsx`
Title "You are signed out". Shell title only, no body; footer link "Sign in again" → `/sign-in`.

### 2.15 `/error` — `app/error/page.tsx`
Title "That did not work". Query: `code`. Known codes `unknown_client`, `redirect_uri`,
`invalid_request`. Shell(`query={code}`), `role=alert` text:
- context present: `[known message + " "]` + "Please go back to the application and try again."
  - `unknown_client`: "The application is not known here."
  - `redirect_uri`: "The application asked to return to an address that is not registered."
  - `invalid_request`: "The request of the application is not valid."
- no context: "There are no sign-in pages at this address."

### 2.16 Route handlers (pass-through)

All use `forward()` (§5.2): copies `authorization, content-type, cookie, origin, accept` + query string,
sets `x-forwarded-host`, `redirect: manual`, body only for POST; response hop headers stripped,
`set-cookie` preserved.

| Route | Methods | Upstream |
|---|---|---|
| `/oauth2/[...path]` | GET, POST, OPTIONS | `/oauth2/{path}` (authorize, token, userinfo, jwks, end-session… whatever the API serves) |
| `/.well-known/[name]` | GET | `/.well-known/{name}` (OpenID discovery) |
| `/assets/[owner]/[kind]` | GET | `/login/v1/assets/{owner}/{kind}` (brand pictures) |
| `/federation/callback` | GET | `/login/v1/federation/callback`; on OK reads JSON `{redirect}`, answers 303 to it (else `/sign-in?federation=failed`), relays `Set-Cookie`, `Cache-Control: no-store`, `Referrer-Policy: no-referrer` |
| `/healthz` | GET | returns `ok\n`, `no-store` |

---

## 3. Shared components (`components/*.tsx`)

### 3.1 `Shell` (server, `shell.tsx`) — frame of every page
Props: `context: Context|null`, `title?`, `description?: ReactNode`, `query?: Record<string,
string|undefined>` (kept on language switch), `wide?` (max-w-2xl, disables background picture),
`unstyledCard?` (max-w-4xl, children rendered raw in outer card, for account portal), `footer?`,
`children?`.

Layout:
- Root `div.relative.flex.h-svh.overflow-hidden`; class `login-backdrop` (radial primary-tinted glow at
  top, 7% light / 11% dark) when no picture; `flex-row-reverse` when `layout=right`.
- Background picture (`assets.background`, not on wide): `layout=center` (or unset) → full-bleed `<img>`
  behind content; `left`/`right` → "side" mode: main column `lg:w-1/2 xl:w-2/5`, picture fills the
  other side (hidden below `lg`).
- `<main>` scrollable column, centered, `px-4 py-2 sm:px-12 sm:py-3`, card vertically centered
  (`mt-auto`/`mb-auto`).
- Outer card: radius `calc(var(--radius)*2.2)`, border, muted 70% bg (dark 40%), large soft shadow.
  - Normal: inner `section` card (`bg-card`, `px-7 py-8 sm:px-9 sm:py-9`, bottom radius
    `--radius*2`): header with `BrandHeaderMark` (mb-6), h1 (1.25rem semibold, tight tracking,
    `wrap-anywhere`), description (sm muted, mt-1.5); children `flex-col gap-5`.
  - `footer` prop → strip under the inner card, centered, 0.8125rem, wraps.
  - Always: "Secured by" + opngw wordmark (sm, 85% opacity) strip at the bottom of the outer card
    (with top border in unstyled mode).
- Page footer below card: brand links present among imprint/privacy/terms/support ("Imprint",
  "Privacy", "Terms", "Support", `rel=noreferrer`), `LanguageSelect` (English/Deutsch) and
  `ThemeToggle`. Over a full-bleed picture the footer becomes a frosted pill (`bg-card/85
  backdrop-blur-md rounded-full`).

Also exports:
- `Or` (server): horizontal separator – "or" – separator, text-xs muted.
- `BrandHeaderMark({context, className})`: custom `logo` (light; hidden in dark if `logo_dark`) and/or
  `logo_dark` (dark only), `max-h-8 max-w-44 object-contain object-left`, alt = name; else if
  `branding.title` set and ≠ "opngw" (case-insensitive): opngw icon + title text (sm semibold); else
  opngw wordmark (md, alt name). Name = `title ?? client ?? realm ?? "opngw"`. Used by Shell and the
  account header.

### 3.2 `form.tsx` (client)
- `Message({state})` renders `FormState` in priority: `error` → destructive `Alert`; `codes` → recovery
  codes block; `link` → invitation link block; `sent` → "If this is possible, a mail…"; `totp` → QR
  block; `ok` → muted "Saved.". All `role=status` except error (`role=alert`).
- `Submit`: `Button type=submit`, disabled + `aria-busy` + `Spinner` while `useFormStatus().pending`.
- `ActionForm({action, submit, variant?, size?, className? (default "flex flex-col gap-4"), confirm?,
  children?})`: `useActionState(action)`; `<form id={useId()} action>`; children, then the submit
  button, then `Message`. With `confirm={title,text}`: button becomes an AlertDialog trigger
  (type=button); dialog shows title, text, "Cancel" (outline) and a destructive submit
  `form={formId}` labelled `confirm.title` (no pending spinner). Works without JS (except confirm).
- `PasskeyForm({mode:"create"|"get", start(formData), finish(ceremonyId, credential, formData),
  submit, variant?, size?, className?, children?})`: client `onSubmit` (preventDefault) inside
  `useTransition`: support check → `start` → WebAuthn create/get → `finish`; result with `redirect` →
  `window.location.assign`, else shown via `Message`. Button with spinner while pending. Requires JS.

### 3.3 `account-portal.tsx` (client)
- `AccountPortal({header, user{displayName,email,initials}, signOutSlot, banner?, tabs[{id:
  "profile"|"security"|"data", label, heading, badge?, content}], defaultTab})`: grid 1 col / `md:
  248px 1fr`, min-h 560px. Sidebar (muted bg, border-r on md, border-b on mobile): header, nav
  (`aria-label="Account sections"`, horizontal scrolling on mobile, vertical on md) of tab buttons with
  icons (User / ShieldCheck / Database), `aria-current="page"` on active, badge if > 0; bottom
  `ProfileMenu`. Content pane (`bg-card p-6 sm:p-8`): h2 heading with bottom border, optional banner,
  tab content `flex-col gap-4`. Tab state is client-only (not in URL).
- `ProfileMenu` (internal): button with round initials avatar, name, email, `ChevronsUpDown`;
  `aria-expanded`, `aria-haspopup=menu`. Popover `role=menu` (opens below on mobile, above on md) with
  name, email, divider, `signOutSlot`. Closes on outside mousedown or Escape (uses `useEffect` — note:
  project rule forbids `useEffect` in consoles; rebuild should avoid it).
- `SettingCard({title, description?, icon?, status?, action?, drawer?, tone?: "default"|"danger",
  children?})`: rounded-xl bordered section; row: icon tile (36px; danger-tinted when danger), title +
  status inline, description; right: `action` and/or drawer trigger button (outline/destructive/ghost,
  h-8 text-xs, icon edit=Pencil, add=Plus, danger=Trash2). `children` below. Drawer: `{triggerLabel,
  panelTitle?, icon?, variant?, defaultOpen?, closeLabel, content}` — when open the trigger hides and an
  inline panel (card bg, border; destructive border for destructive) shows `panelTitle ?? triggerLabel`
  and an X close button (`aria-label=closeLabel`), then content.

### 3.4 `brand-mark.tsx` (server-safe)
- `OpngwLogo({size: xs|sm|md (default md), className, alt="opngw", lightInk="black", darkInk="white"})`
  — wordmark PNG in fixed boxes (xs 13×73, sm 14×78, md 22×124 px); two `<img>`s swapped with
  `dark:` classes unless inks equal.
- `OpngwIcon({size: sm|md, ...})` — icon PNG (sm 16×25, md 20×32), `aria-hidden` when alt empty.

### 3.5 `password-sign-in.tsx` (client) — two-step email → password
Props: `request?`, `invitation?`, `initialEmail`, `forgot?: ReactNode`, `children` (other methods).
State via `useActionState(signInWithPassword, {step:"email", email: initialEmail})`.
- Email step: renders `children` (providers + passkey + "or") first, then form: hidden `request`,
  `invitation`, `intent=email`; `email` (type email, label "Email address", placeholder, autocomplete
  `username`, default state email, autofocus if prefilled, `maxLength=254`, required); full-width h-10
  primary button "Continue" + chevron-right (nudges on hover).
  - Server: invalid (`> 254` or not `^[^\s@]+@[^\s@]+$`) → error "Enter a valid email address."; else
    → `step: "password"` (no API call; no account enumeration).
- Password step: children hidden; pill (rounded-full, muted) showing the email (truncated, `title`) with
  ghost xs "Change" (pencil) button — separate form with hidden `email`, `intent=edit` → back to email
  step. Main form: hidden `request`, `invitation`, `intent=sign-in`, visually hidden readonly `email`
  (autocomplete `username`, for password managers); `password` (PasswordInput, label "Password", label
  action = forgot link, `current-password`, autofocus, required); checkbox `remember` "Stay signed in";
  button "Sign in" + chevron.
  - Server: `POST /password {request, email, password, remember}` (session relayed). `{second_step}` →
    redirect `/code?step=…&request=…&invitation=…`; `{redirect}` → redirect (invitation + `/account` →
    `/invitation?token=…`). Error default "E-mail or password is wrong."; mapped codes
    (e.g. `mfa_required` → "To use the application, sign in with a passkey or with your password and an
    authenticator app code.").
- Error shown as destructive Alert below the button.

### 3.6 `provider-buttons.tsx` (server)
`ProviderButtons({providers=[], request?, invitation?})` → null if empty; else one `ActionForm` per
provider (`signInWithProvider` bound to id; hidden `request`, `invitation`); outline h-10 left-aligned
button: icon + "Continue with {name}". Icons are inline SVG matched by name substring: google
(4-colour G), github, microsoft/entra/azure (4 squares), apple, gitlab, discord; fallback `LogInIcon`.
Action: `POST /federation/start {provider, request, invitation|null}` (session relayed) → redirect to
the provider; failure → "Sign-in with the provider failed…". Return via `/federation/callback`.

### 3.7 `section.tsx`
`Section({title, hint?, children})`: `border-t pt-4`, h2 medium, muted sm hint, children gap-3. Used on
`/organizations/[id]`.

### 3.8 `text-field.tsx`
`TextField({name, label, hint?, labelAction?, type, ...InputProps})`: `Field` gap-1.5; row with
`FieldLabel` (0.8125rem medium) and optional `labelAction` right; `PasswordInput` if `type=password`
else `Input`; `id = props.id ?? name`; hint → `FieldDescription` (text-xs, id `{id}-hint`,
`aria-describedby`).

### 3.9 `password-input.tsx` (client)
`Input` with `pr-10` + absolutely positioned 28px toggle button (Eye/EyeOff), `aria-label` "Show
password"/"Hide password", `aria-pressed`.

### 3.10 `language-select.tsx` (client)
`LanguageSelect({locale, label, options[{code,name,href}], className})`: `NativeSelect` h-8 min-w-28
text-xs, `aria-label` "Language"; on change → `window.location.assign(href)`.

### 3.11 `theme-provider.tsx` / `theme-toggle.tsx` (client)
Provider described in §1.5. Toggle: outline icon button (size-8), `aria-label`/`title` "Toggle color
theme"; toggles `resolvedTheme` dark↔light; Sun shown in dark, Moon in light via CSS (no hydration
flicker).

---

## 4. `components/ui` (shadcn `base-nova`, Base UI primitives, `cn` from package `cn`)

| Component | Notes / local customisation |
|---|---|
| `alert` | Alert/AlertTitle/AlertDescription/AlertAction; variants `default`, `destructive` (bg-card, destructive text). |
| `alert-dialog` | Base UI AlertDialog; overlay `bg-black/10` + `backdrop-blur-xs`; popup max-w-xs/sm, footer muted strip; Cancel = outline Button. Stock. |
| `badge` | `useRender`; variants default/secondary/destructive/outline/ghost/link; h-5 rounded-4xl. Stock. |
| `button` | **Customised**: default size `h-10` (stock h-8), `lg` h-11; `default` variant has subtle inset highlight + shadow; `outline` uses `bg-card`, `border-border/90`, soft shadow, dark white/[0.12] border; sizes xs/sm/default/lg/icon/icon-xs/icon-sm/icon-lg. |
| `card` | Stock; **unused**. |
| `checkbox` | Base UI checkbox, 16px, primary when checked. Stock. |
| `field` | Field, FieldSet, FieldLegend (legend/label), FieldGroup, FieldLabel, FieldTitle, FieldDescription, FieldSeparator, FieldError, FieldContent. Stock. |
| `input` | **Customised**: h-10, `bg-background`, soft shadow, focus = primary border 70% + 3px primary/15 ring, dark white/[0.12] border and white/[0.03] bg, placeholder 70%. |
| `label` | Stock. |
| `native-select` | **Customised**: uses Kumo `inputVariants({size:"base"})` for the select; chevron icon; sizes sm/default. |
| `separator` | Stock. |
| `spinner` | `Loader2Icon` animate-spin, `role=status aria-label="Loading"` (English, not translated). |

---

## 5. Cross-cutting

### 5.1 i18n

- `lib/i18n/en.ts` is the source of keys (`MessageKey`); `de.ts` typed `Messages` (must have all keys).
- `translator(messages)` replaces `{name}` placeholders. Server: `getT()`; client: `useI18n().t`.
- Key groups: `common.*`, `shell.*`, `signIn.*`, `join.*`, `password.*`, `account.*`
  (incl. `account.method.<method>`), `code.*`, `signUp.*`, `reset.*`, `email.*`, `totp.*`, `org.*`,
  `signOut.*`, `signedOut.*`, `error.*`, `links.*`.
- Unused keys today: `common.delete`, `signIn.as`, `signIn.continueAs`, `signIn.other`.
- Full catalogue (en / de):

| Key | en | de |
|---|---|---|
| common.continue | Continue | Weiter |
| common.save | Save | Speichern |
| common.cancel | Cancel | Abbrechen |
| common.delete | Delete | Löschen |
| common.email | Email address | E-Mail-Adresse |
| common.name | Name | Name |
| common.password | Password | Passwort |
| common.saved | Saved. | Gespeichert. |
| common.failed | Something went wrong. Please try again. | Etwas ist schiefgelaufen. Bitte versuche es erneut. |
| common.sent | If this is possible, a mail with a link is on its way. Check your inbox. | Wenn das möglich ist, ist eine Mail mit einem Link unterwegs. Sieh in deinem Postfach nach. |
| common.back | Back to sign-in | Zurück zur Anmeldung |
| shell.securedBy | Secured by | Abgesichert durch |
| signIn.title | Sign in | Anmelden |
| signIn.noAccount | Don't have an account? | Noch kein Konto? |
| signIn.changeEmail | Change | Ändern |
| signIn.emailPlaceholder | Enter your email address | E-Mail-Adresse eingeben |
| signIn.invalidEmail | Enter a valid email address. | Gib eine gültige E-Mail-Adresse ein. |
| signIn.for | to continue to {client} | weiter zu {client} |
| signIn.passkey | Continue with a passkey | Weiter mit Passkey |
| signIn.or | or | oder |
| signIn.submit | Sign in | Anmelden |
| signIn.remember | Stay signed in | Angemeldet bleiben |
| signIn.failed | E-mail or password is wrong. | E-Mail oder Passwort ist falsch. |
| signIn.useProvider | Continue with {provider} | Weiter mit {provider} |
| signIn.federationFailed | Sign-in with the provider failed. Try again or choose another sign-in method. | Die Anmeldung beim Anbieter ist fehlgeschlagen. Versuche es erneut oder wähle eine andere Anmeldemethode. |
| signIn.passkeyFailed | The passkey was not accepted. | Der Passkey wurde nicht akzeptiert. |
| signIn.cancelled | The passkey prompt was cancelled. | Die Passkey-Abfrage wurde abgebrochen. |
| signIn.unsupported | This browser does not support passkeys. | Dieser Browser unterstützt keine Passkeys. |
| signIn.recovery | Use a recovery code | Wiederherstellungscode verwenden |
| signIn.recoveryCode | Recovery code | Wiederherstellungscode |
| signIn.recoveryFailed | The recovery code is wrong. | Der Wiederherstellungscode ist falsch. |
| signIn.as | Signed in as {email} | Angemeldet als {email} |
| signIn.continueAs | Continue as {email} | Weiter als {email} |
| signIn.other | Use another account | Anderes Konto verwenden |
| signIn.forgot | Forgot password or lost passkey? | Passwort vergessen oder Passkey verloren? |
| signIn.signUp | Sign up | Registrieren |
| signIn.resetDone | Done. Sign in with your new password. | Erledigt. Melde dich mit deinem neuen Passwort an. |
| signIn.emailDone | Your new address is confirmed. | Deine neue Adresse ist bestätigt. |
| join.title | Create your account | Konto erstellen |
| join.for | You are invited to {client}. | Du bist zu {client} eingeladen. |
| join.hint | for {email} | für {email} |
| join.passkey | Create account with a passkey | Konto mit Passkey erstellen |
| join.password | Create account with a password | Konto mit Passwort erstellen |
| join.invalid | This invitation is not valid any more. Ask for a new one. | Diese Einladung ist nicht mehr gültig. Bitte um eine neue. |
| join.exists | An account with this address exists already. Sign in instead. | Ein Konto mit dieser Adresse gibt es schon. Melde dich stattdessen an. |
| join.organization | Join {organization} | {organization} beitreten |
| join.accept | Accept invitation | Einladung annehmen |
| join.signInFirst | Sign in with this address to accept the invitation. | Melde dich mit dieser Adresse an, um die Einladung anzunehmen. |
| password.hint | At least 12 characters. Several words are a good choice. | Mindestens 12 Zeichen. Mehrere Wörter sind eine gute Wahl. |
| password.too_short | The password needs at least 12 characters. | Das Passwort braucht mindestens 12 Zeichen. |
| password.too_long | The password is too long. | Das Passwort ist zu lang. |
| password.too_common | This password is too easy to guess. | Dieses Passwort ist zu leicht zu erraten. |
| password.show | Show password | Passwort anzeigen |
| password.hide | Hide password | Passwort verbergen |
| account.title | Account | Dein Konto |
| account.subtitle | Manage your account info. | Verwalte Profil und Sicherheit. |
| account.profile | Profile | Profil |
| account.profileHeading | Profile details | Profildetails |
| account.editProfile | Update profile | Profil bearbeiten |
| account.security / securityHeading | Security | Sicherheit |
| account.dataTab | Data & privacy | Daten & Datenschutz |
| account.verified | Verified | Bestätigt |
| account.enabled | Enabled | Aktiviert |
| account.notEnabled | Not enabled | Nicht aktiviert |
| account.changePassword | Update password | Passwort ändern |
| account.setPassword | Set password | Passwort festlegen |
| account.changeEmail | Change email | E-Mail ändern |
| account.dangerZone | Danger zone | Gefahrenbereich |
| account.passkeys | Passkeys | Passkeys |
| account.passkeysHint | Sign in with your fingerprint, face or device lock. Safer than a password. | Melde dich mit Fingerabdruck, Gesicht oder Gerätesperre an. Sicherer als ein Passwort. |
| account.addPasskey | Add passkey | Passkey hinzufügen |
| account.passkeyName | Name, e.g. Laptop | Name, z. B. Laptop |
| account.noPasskeys | No passkeys yet. | Noch keine Passkeys. |
| account.lastUsed | last used {date} | zuletzt verwendet {date} |
| account.neverUsed | not used yet | noch nicht verwendet |
| account.password | Password | Passwort |
| account.passwordSet | A password is set. Changing it ends all other sessions. | Ein Passwort ist gesetzt. Eine Änderung beendet alle anderen Sitzungen. |
| account.passwordNone | No password is set. | Es ist kein Passwort gesetzt. |
| account.newPassword | New password | Neues Passwort |
| account.recovery | Recovery codes | Wiederherstellungscodes |
| account.recoveryHint | One-time codes for the case that you lose your passkey or password. {count} left. | Einmalcodes für den Fall, dass du Passkey oder Passwort verlierst. Noch {count} übrig. |
| account.recoveryNew | Create new codes | Neue Codes erzeugen |
| account.recoveryShown | Store these codes in a safe place. They are shown only once; earlier codes no longer work. | Bewahre diese Codes sicher auf. Sie werden nur einmal angezeigt; frühere Codes gelten nicht mehr. |
| account.sessions | Sessions | Sitzungen |
| account.current | this browser | dieser Browser |
| account.endSession | Sign out | Abmelden |
| account.method.passkey | Passkey | Passkey |
| account.method.password | Password | Passwort |
| account.method.password_totp | Password and code | Passwort und Code |
| account.method.federated | External provider | Externer Anbieter |
| account.method.federated_totp | External provider and code | Externer Anbieter und Code |
| account.method.recovery | Recovery code | Wiederherstellungscode |
| account.again | Sign in again to change how you sign in. | Melde dich erneut an, um deine Anmeldung zu ändern. |
| account.mfaSetup | Set up a passkey or an authenticator app to sign in to applications. Then sign in again. | Richte für die Anmeldung bei Anwendungen einen Passkey oder eine Authenticator-App ein. Melde dich danach erneut an. |
| account.mfaSignIn | To use the application, sign in with a passkey or with your password and an authenticator app code. | Melde dich für die Anwendung mit einem Passkey oder mit Passwort und Authenticator-Code an. |
| account.lastMethod | The last way to sign in cannot be removed. | Die letzte Anmeldemöglichkeit kann nicht entfernt werden. |
| account.remove | Remove | Entfernen |
| account.removeConfirm | You can no longer sign in with this passkey. | Du kannst dich mit diesem Passkey nicht mehr anmelden. |
| account.email | E-mail | E-Mail |
| account.emailHint | Currently {email}. The new address gets a mail with a link; until it is confirmed nothing changes. | Aktuell {email}. Die neue Adresse bekommt eine Mail mit einem Link; bis zur Bestätigung ändert sich nichts. |
| account.newEmail | New address | Neue Adresse |
| account.emailSubmit | Send link | Link senden |
| account.data | Your data | Deine Daten |
| account.dataHint | Download everything stored about you, or delete your account. | Lade alles herunter, was über dich gespeichert ist, oder lösche dein Konto. |
| account.export | Download my data | Meine Daten herunterladen |
| account.erase | Delete account | Konto löschen |
| account.eraseConfirm | Your account and everything stored with it is deleted. This cannot be undone. | Dein Konto und alles, was dazu gespeichert ist, wird gelöscht. Das lässt sich nicht rückgängig machen. |
| account.eraseEmail | Your address, to confirm | Deine Adresse zur Bestätigung |
| account.eraseWrong | This is not the address of your account. | Das ist nicht die Adresse deines Kontos. |
| code.title | Enter code | Code eingeben |
| code.hint | Open your authenticator app and enter the current code. | Öffne deine Authenticator-App und gib den aktuellen Code ein. |
| code.label | Code | Code |
| code.wrong | The code is wrong or was used already. | Der Code ist falsch oder wurde schon verwendet. |
| code.again | Please sign in with your password again. | Bitte melde dich erneut mit deinem Passwort an. |
| signUp.title | Create account | Konto erstellen |
| signUp.hint | You get a mail with a link to create your account. | Du bekommst eine Mail mit einem Link, um dein Konto zu erstellen. |
| signUp.submit | Send link | Link senden |
| signUp.hasAccount | Already have an account? | Du hast schon ein Konto? |
| reset.title | Regain access | Zugang wiederherstellen |
| reset.hint | You get a mail with a link to set a new password or passkey. | Du bekommst eine Mail mit einem Link, um ein neues Passwort oder einen neuen Passkey festzulegen. |
| reset.submit | Send link | Link senden |
| reset.invalid | This link is not valid any more. Ask for a new one. | Dieser Link ist nicht mehr gültig. Fordere einen neuen an. |
| reset.passkey | Create new passkey | Neuen Passkey erstellen |
| reset.password | Save new password | Neues Passwort speichern |
| email.title | Confirm address | Adresse bestätigen |
| email.hint | Use {email} for your account from now on? | Ab jetzt {email} für dein Konto verwenden? |
| email.submit | Confirm | Bestätigen |
| email.invalid | This link is not valid any more. | Dieser Link ist nicht mehr gültig. |
| totp.title | Authenticator app | Authenticator-App |
| totp.hintOff | A code from an app in addition to your password. Passkeys do not need it. | Ein Code aus einer App zusätzlich zu deinem Passwort. Passkeys brauchen das nicht. |
| totp.hintOn | Signing in with your password needs a code of your app. | Die Anmeldung mit deinem Passwort braucht einen Code deiner App. |
| totp.start | Set up | Einrichten |
| totp.scan | Scan this with your app, or enter the key by hand. Then enter the code the app shows. | Scanne dies mit deiner App oder gib den Schlüssel von Hand ein. Gib dann den Code ein, den die App zeigt. |
| totp.qr | QR code for the authenticator app | QR-Code für die Authenticator-App |
| totp.finish | Switch on | Einschalten |
| totp.remove | Switch off | Ausschalten |
| totp.removeConfirm | Your password alone is then enough to sign in. | Dein Passwort allein genügt dann zur Anmeldung. |
| org.title | Organizations | Organisationen |
| org.choose | Choose an organization | Organisation wählen |
| org.manage | Manage | Verwalten |
| org.leave | Leave | Verlassen |
| org.leaveConfirm | You lose access to {name}. | Du verlierst den Zugang zu {name}. |
| org.roles | Roles | Rollen |
| org.invite | Invite | Einladen |
| org.inviteHint | The person gets a mail with a link. | Die Person bekommt eine Mail mit einem Link. |
| org.inviteLinkHint | You get a link to pass on. | Du bekommst einen Link zum Weitergeben. |
| org.link | Pass this link on to the person. It is shown only once. | Gib diesen Link an die Person weiter. Er wird nur einmal angezeigt. |
| org.invitations | Open invitations | Offene Einladungen |
| org.until | valid until {date} | gültig bis {date} |
| org.withdraw | Withdraw | Zurückziehen |
| org.members | Members ({count}) | Mitglieder ({count}) |
| org.search | Search name or e-mail | Name oder E-Mail suchen |
| org.you | you | du |
| org.remove | Remove from organization | Aus der Organisation entfernen |
| org.removeConfirm | {name} loses access to this organization. The account stays. | {name} verliert den Zugang zu dieser Organisation. Das Konto bleibt. |
| org.lastManager | Somebody must be able to manage the organization. | Jemand muss die Organisation verwalten können. |
| org.tooMany | This person was invited just now, or there are too many open invitations. | Diese Person wurde gerade erst eingeladen, oder es gibt zu viele offene Einladungen. |
| org.pages | Pages | Seiten |
| org.page | Page {page} of {pages} | Seite {page} von {pages} |
| org.previous | Previous | Zurück |
| org.next | Next | Weiter |
| signOut.title | Sign out? | Abmelden? |
| signOut.hint | You are signed in as {email}. | Du bist als {email} angemeldet. |
| signOut.submit | Sign out | Abmelden |
| signedOut.title | You are signed out | Du bist abgemeldet |
| signedOut.again | Sign in again | Erneut anmelden |
| error.title | That did not work | Das hat nicht geklappt |
| error.unknown_client | The application is not known here. | Die Anwendung ist hier nicht bekannt. |
| error.redirect_uri | The application asked to return to an address that is not registered. | Die Anwendung wollte zu einer Adresse zurückkehren, die nicht registriert ist. |
| error.invalid_request | The request of the application is not valid. | Die Anfrage der Anwendung ist ungültig. |
| error.other | Please go back to the application and try again. | Bitte geh zurück zur Anwendung und versuche es noch einmal. |
| error.host | There are no sign-in pages at this address. | Unter dieser Adresse gibt es keine Anmeldeseiten. |
| links.imprint | Imprint | Impressum |
| links.privacy | Privacy | Datenschutz |
| links.terms | Terms | AGB |
| links.support | Support | Support |
| links.language | Language | Sprache |
| links.theme | Toggle color theme | Farbschema wechseln |

Language names in the selector are hard-coded: `en` "English", `de` "Deutsch".
Hard-coded English strings: `aria-label="Account sections"`, spinner `aria-label="Loading"`, opngw
logo alt "opngw".

### 5.2 `lib/api.ts` (server-only API client)

- Base `${OPNGW_LOGIN_API_URL}/login/v1`; headers `accept: application/json`, `x-forwarded-host`
  (from `x-forwarded-host` or `host` — selects the directory), `accept-language` (locale), `cookie`
  (only cookies matching `^(__Host-)?opngw_(sso|browser)$`), JSON body; `cache: no-store`,
  `redirect: manual`.
- Errors: non-OK → `ApiError(status, code = body.error ?? "error", message = body.message ??
  statusText)`; 201/204 → `undefined`.
- `api<T>(path, {method, body})`; `load<T>(path)` = api + 401 → `redirect("/sign-in")`;
  `apiWithSession<T>(path, body)` = POST + copies upstream `Set-Cookie` of `opngw_sso`/`opngw_browser`
  into the browser jar (path `/`, httpOnly, `SameSite=Lax`, `Secure` if upstream had it, `Max-Age`;
  max-age 0 → expires epoch); `forward(request, path)` (see §2.16); `getContext()` (§1.2).

### 5.3 Server actions (`app/actions.ts`) and error mapping

Helpers: `text()` trims, `raw()` keeps passwords untrimmed, `requestId()` → `request` or null,
`after(target)` → `/invitation?token=…` when an `invitation` field is set and target is `/account`.

`message(error, fallback)` maps `ApiError.code`:
`too_short`→password.too_short, `too_long`→password.too_long, `too_common`→password.too_common,
`sign_in_again`→account.again, `mfa_required`→account.mfaSignIn, `last_method`→account.lastMethod,
`last_manager`/`rejected`→org.lastManager, `wrong_email`→account.eraseWrong, `too_many`→org.tooMany,
`conflict`→join.exists, `wrong_code`→code.wrong, `start_again`→code.again; else fallback.

| Action | API call | Result |
|---|---|---|
| signInWithProvider(provider) | POST /federation/start {provider, request, invitation} (session) | redirect |
| signInWithPassword | (validate) / POST /password {request, email, password, remember} (session) | step state / redirect /code or target |
| signInWithTotp | POST /totp {ceremony_id, code} (session) | redirect via after() |
| signInWithCode | POST /recovery {request, email, code} (session) | redirect |
| passkeyStart | POST /passkey/start {} | {ceremony} |
| passkeyFinish | POST /passkey/finish {request, ceremony_id, credential, remember} (session) | {redirect via after()} |
| continueAs (unused) | POST /continue {request} | redirect |
| signOut | POST /sign-out {client_id, uri, state} (session) | revalidate layout, redirect |
| joinWithPassword | POST /invitation/password {token, name, password} (session) | redirect |
| joinStart / joinFinish | POST /invitation/passkey/start {token, name} / …/finish {ceremony_id, credential} (session) | ceremony / {redirect} |
| acceptInvitation | POST /invitation/accept {token} | redirect |
| chooseOrganization(org) | POST /organization {request, organization} | redirect |
| inviteMember(org) | POST /organizations/{org}/invitations {email, roles[]} | {link} or {ok} |
| withdrawMember(org, email) | DELETE /organizations/{org}/invitations/{email} | {ok} |
| setMemberRoles(org, user) | PUT /organizations/{org}/members/{user} {roles[]} | {ok} |
| removeMember(org, user) | DELETE /organizations/{org}/members/{user} | {ok} |
| leaveOrganization(org, me) | DELETE /organizations/{org}/members/{me} | {ok}, revalidate /account |
| signUp / requestReset / changeEmail | POST /sign-up, /reset, /me/email {email, request} | {sent} |
| resetPassword | POST /reset/password {token, password} | redirect /sign-in?done=reset |
| resetStart / resetFinish | POST /reset/passkey/start {token} / …/finish (session) | ceremony / {redirect} |
| confirmEmail | POST /email {token} | redirect /sign-in?done=email |
| updateProfile | PUT /me {display_name} | {ok} |
| setPassword | POST /me/password {password} | {ok} |
| newRecoveryCodes | POST /me/recovery-codes {} | {codes} |
| addPasskeyStart / addPasskeyFinish | POST /me/passkeys/start {name} / …/finish | ceremony / {ok} |
| removePasskey(id) | DELETE /me/passkeys/{id} | {ok} |
| endSession(id) | DELETE /me/sessions/{id} | {ok} |
| startTotp | POST /me/totp/start {} → {secret, uri} | {totp:{secret, qr data URL}} |
| finishTotp | POST /me/totp/finish {code} | {ok} |
| removeTotp | DELETE /me/totp | {ok} |
| eraseAccount | DELETE /me {email} | redirect /signed-out |

Page GETs: `/context`, `/me`, `/me/organizations`, `/me/export`, `/organizations/{id}?q&page`,
`/invitation?token`, `/reset?token`, `/email?token`.

`FormState = {error?, ok?, codes?, redirect?, sent?, link?, totp?{secret, qr}} | undefined`.

### 5.4 `lib/webauthn.ts`
- Server options are webauthn-rs JSON (`{publicKey: …}`, base64url binary fields).
- `passkeysSupported()`: `window.PublicKeyCredential` exists.
- `createPasskey(options)`: decodes `challenge`, `user.id`, `excludeCredentials[].id`; calls
  `navigator.credentials.create`; returns `{id, rawId, type, extensions, response{attestationObject,
  clientDataJSON, transports}}` base64url.
- `getPasskey(options)`: decodes `challenge`, `allowCredentials[].id`; `navigator.credentials.get`;
  returns `{id, rawId, type, extensions, response{authenticatorData, clientDataJSON, signature,
  userHandle}}`.
- No conditional UI / autofill passkeys; the passkey sign-in is discoverable-credential (empty start
  body).

### 5.5 Theming / branding application

- `app/globals.css`: imports Kumo tailwind styles, tailwindcss, tw-animate-css, shadcn/tailwind.css;
  `dark` custom variant = `.dark *`. Semantic tokens mapped onto Kumo tokens (`--color-kumo-*`,
  `--text-color-kumo-*`); brand overrides via `--brand-*` variables (§1.3): `--primary`,
  `--primary-foreground`, `--link`, `--page` (light) and `.dark` variants; `--radius` from
  `--brand-radius`. Extra Tailwind colours: `link`, `page`. Radii sm…4xl derived from `--radius`.
- Body: `bg-page text-foreground`. `.login-backdrop` radial glow. Without JS, `prefers-color-scheme:
  dark` sets `color-scheme: dark` when no `data-mode` attribute.
- Dev overlay script pinned to bottom-right.
- Success badges use fixed emerald (not brand). Destructive = Kumo danger.

### 5.6 Behaviours, edge cases, gaps worth keeping in mind

- Almost every form works without JS (Server Actions); exceptions: passkey forms, confirm dialogs,
  account tabs/drawers/profile menu, language select, theme toggle, password visibility.
- `remember` checkbox: on password step; on passkey form only when passwords are disabled (with
  passwords enabled, passkey sign-in sends `remember=false`).
- Recovery sign-in ignores `invitation` for post-sign-in redirect.
- `continueAs` action + `signIn.as/continueAs/other` strings exist without UI (planned "continue as"
  chooser).
- `/organization` has no empty state; `/organizations/[id]` "Manage" link hidden while `mfa` is set.
- Sign-out via account (sidebar menu and current-session row) posts `signOut` without
  `client_id/uri/state`.
- Org search form drops `page` → page 1; pagination links keep `q`.
- `home_url` in Context unused.
- `ProfileMenu` uses `useEffect` (conflicts with the no-`useEffect` console rule).
- Account tab choice is not in the URL (reload resets to default tab).
