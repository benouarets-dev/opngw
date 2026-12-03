# Mobile app

The opngw app for iPhone, iPad and Android shows the applications, deployments, traffic and
security events of every tenant you can open, deploys and redeploys, and notifies you when a
deployment fails, a certificate is about to expire or the firewall reports security events.
Sign-in and notifications are described in [ADR-0078](../adr/0078-mobile-app-sign-in.md).

## Sign in

1. Open the app and enter the address of your console, e.g. `app.example.com`.
2. The console opens in the system browser. Sign in with your passkey or SSO if you are not
   signed in yet.
3. Confirm "Allow the opngw app on <device> to access your account". The browser returns to the
   app, which is now signed in.

The app acts with your rights in every organization and tenant. It cannot create management
tokens, change passkeys, recovery codes or sessions, or change a tenant's identity provider; use
the console for those.

## Signed-in devices

Settings → Sessions in the console lists the app's sign-ins with their device names and when they
were last used. "Sign out" ends one; the app then asks to sign in again. Signing out in the app
does the same. A sign-in ends by itself 90 days after its last use.

## Notifications

Turn notifications on per event in the app's Account tab:

| Event | When |
| --- | --- |
| Failed deployments | a deployment of an application in the tenant fails |
| Expiring certificates | a public certificate of the tenant expires within 14 days (once a day) |
| Security events | the firewall recorded new events (a summary at most once an hour per tenant) |

You receive notifications for every tenant you are a member of, and for all tenants of
organizations you own or administer.

### For operators

Notifications go through the Expo push service. Configure them in `control.toml`:

```toml
[push]
enabled = true                                      # false: no notifications at all
endpoint = "https://exp.host/--/api/v2/push/send"   # default
# access_token_env = "OPNGW_PUSH_TOKEN"             # or access_token_file, if the service requires one
```

Messages contain the event, the names of the application and environment and their ids, never
logs, secrets or personal data. The console must forward `/api/v1/*` to the control plane (it does
by default), so the app needs only the console's address.
