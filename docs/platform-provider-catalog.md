# Platform provider catalog

The provider setup wizard reads current choices through the platform-only management API. Select
a platform secret in step 2 and use **Load choices from provider** in step 3. The API returns only
option names and IDs; it never returns a stored credential or the provider's raw response.

## Hetzner Cloud

Store a JSON secret with `{"api_token":"…"}`. The catalog reads locations, server types,
system images and project networks from the fixed Hetzner Cloud API. Network selections save the
numeric network ID. The provider adapter supports infrastructure operations, but one-click
deployment remains an open M15 item.

## Proxmox VE

Store a JSON secret with `{"api_token_id":"user@realm!token-name","api_token_secret":"…"}`.
Set the provider endpoint to its HTTPS origin, for example `https://pve.example:8006` (no path).
The catalog reads cluster nodes and storage configured for VM images. Storage availability can
still differ by node. VM provisioning is deferred.

The Control process must have a comma-separated list of approved HTTPS origins in
`OPNGW_PROXMOX_CATALOG_ORIGINS`, for example
`OPNGW_PROXMOX_CATALOG_ORIGINS=https://pve.example:8006`. Exact origin matching prevents a
form-edited address from receiving a stored token. The Proxmox server must present a certificate
trusted by the Control process; certificate verification is not disabled.
