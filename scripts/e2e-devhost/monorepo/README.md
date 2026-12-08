The monorepo of step `monorepo` of scripts/e2e-devhost.sh and of scripts/e2e-tst/m18-monorepo.sh
(ROADMAP M18 outcome): its content is committed to a Git repository on a lab Git server at test
time, with the opngw SDKs of the opngw-sdk checkout staged next to the applications
(`apps/*/sdk-go`, `apps/shop/web/node_modules/@opngw/sdk`) and `__DOMAIN__` replaced.

- `apps/shop` (application `shop`): `web` (Node.js, the public route), `api` (Go, `kind: api`,
  no route, `mtls: optional`, `callers: [shop/web, shop/fulfil]`, the SQLite database `orders`,
  the workflow binding `fulfilment`, the service binding `payments`), `fulfil` (Go,
  `kind: workflow`).
- `apps/billing` (application `billing`): `payments` (Go, `protocol: grpc`).

One order: client → web → api over the private network (the URL from OPNGW_COMPONENTS, a caller
token signed by the SDK and checked with verifyCaller, the SDK's mTLS client) → api writes the
order into SQLite and starts the workflow → fulfil calls api back over the private network → api
charges through the service binding `payments:80` (gRPC: HTTP/2 with prior knowledge, trailers)
and marks the order fulfilled.

gRPC is spoken on the wire (length-prefixed messages, `grpc-status` trailers, HTTP/2) with a
JSON codec and the Go standard library only, so the builds need no code generation and no
modules from the internet.
