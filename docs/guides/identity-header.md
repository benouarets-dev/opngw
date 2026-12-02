# Verifying the identity header in targets

For routes with API key or OAuth access, opngw removes the caller's credential and sends the target a
signed `X-Opngw-Identity` header instead (ADR-0011). Targets should **verify it on every request** and
reject requests without a valid header – this is what makes direct calls that bypass the gateway
useless.

## Format

A compact JWS: header `{"alg":"EdDSA","typ":"opngw-identity+jwt","kid":"…"}`, claims:

| Claim | Meaning |
|---|---|
| `iss` | always `opngw` |
| `aud` | id of the target pool (shown in the console under *Targets*; the pool name in static file mode) |
| `sub` | `key:<id>` for API keys, the token's `sub` (or client id) for OAuth |
| `tenant` | tenant id |
| `issuer` | OAuth only: issuer of the token; `sub` is unique per issuer |
| `organization` | OAuth only: organization the token is for (`org_id`) |
| `permissions` | OAuth only: permissions of the person (list), left out if there are none |
| `auth_method` | `api_key` or `oauth` |
| `key_id` / `client_id` | API key id / OAuth client id |
| `scopes` | granted scopes (array) |
| `iat`, `exp` | issued at / expires (60 s) |
| `jti`, `request_id` | token id (replay detection) and request id (`X-Request-Id`) |

Personal data (e-mail, names) is never included.

## Keys

Every gateway publishes the public keys of **all** gateways at
`https://<gateway>/.well-known/opngw/jwks.json` (Ed25519, `kty: OKP`). Cache the set for a few minutes;
refresh once when a token has an unknown `kid`, then reject.

## Checks

1. Algorithm is `EdDSA`, the key is found by `kid` in the JWKS, the signature verifies.
2. `iss == "opngw"` and `aud ==` your pool id.
3. `exp` is in the future and `iat` not in the future (allow a few seconds of clock skew).
4. Authorize with `scopes`, `sub` and `tenant`.

## Rust

```rust
let jwks: opngw_identity::jwt::JwkSet = serde_json::from_slice(&jwks_bytes)?;
let identity = opngw_identity::verify(header_value, &jwks, POOL_ID, unix_now)?;
```

## Node.js (`jose`)

```js
import { createRemoteJWKSet, jwtVerify } from "jose"

const jwks = createRemoteJWKSet(new URL("https://gateway.example.com/.well-known/opngw/jwks.json"))

export async function identity(req) {
  const { payload } = await jwtVerify(req.headers["x-opngw-identity"], jwks, {
    issuer: "opngw",
    audience: process.env.OPNGW_POOL_ID,
    algorithms: ["EdDSA"],
    typ: "opngw-identity+jwt",
    clockTolerance: 5,
  })
  return payload // { sub, tenant, auth_method, scopes, … }
}
```

## Python (`PyJWT`)

```python
import jwt

jwks = jwt.PyJWKClient("https://gateway.example.com/.well-known/opngw/jwks.json")

def identity(header: str) -> dict:
    key = jwks.get_signing_key_from_jwt(header)
    return jwt.decode(header, key.key, algorithms=["EdDSA"], issuer="opngw",
                      audience=POOL_ID, leeway=5)
```
