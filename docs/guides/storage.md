# Object storage

opngw stores files in buckets that any S3 client can use (M19, in progress; background:
ADR-0060 for the engine, ADR-0061 for nodes, buckets and keys). A storage node keeps the data;
the control plane owns buckets and access keys and hands them to the node.

> Hosted applications declare buckets in `opngw.yaml` and receive bucket, endpoint and key
> ([manifest guide](application-manifest.md#5-buckets)). Not yet included: virtual-hosted
> addressing (`<bucket>.s3.<domain>`).

## With `install.sh`

The single-host installation runs a storage node (`storage` service) that joins by itself. Inside
the `opngw` network it is `http://storage:9000`; applications reach their buckets through their
bindings (`http://<resource>` in the environment's network, ADR-0083), not through a public
address. With `install.sh --public-storage` the gateway also serves the S3 API on
`https://s3.<domain>` (`--storage-domain` to change it; the name needs a DNS record pointing at
the server, the certificate comes from opngw's ACME client), for tools outside the installation;
`--update` drops it unless the flag is given again.

The platform route allows bodies up to 5.5 GiB (a 5 GiB part plus the framing of signed chunks)
and five minutes to the response; SDKs switch to multipart uploads for large files on their own.

Buckets and access keys are created in the tenant console under **Hosting → Storage** or through
the API below.

## 1. A storage node on another host

Until replication arrives, run **one** storage node per installation: every storage node receives
all buckets, but each keeps its own data, so two nodes behind one endpoint would split it.

1. In the platform console open **Nodes → Setup keys** and create a key with the role
   **Storage**.
2. On the host, start the node with the key; it enrolls on the first start:

```sh
OPNGW_SETUP_KEY_FILE=/run/secrets/opngw-setup-key \
opngw-agent storage \
  --endpoint https://control.example.com:8444 \
  --ca /etc/opngw/sync-ca.pem \
  --state-dir /var/lib/opngw-storage \
  --data-dir /var/lib/opngw-storage/data \
  --listen 10.0.0.7:9000
```

The node token and certificate land in the state directory (mode 0600); objects are encrypted in
the data directory. Bucket data keys and access key secrets are kept in memory only: after a
restart the node answers requests once the control plane has sent them again.

`--listen` should be a private address; the S3 API speaks plain HTTP and is meant to be reached
through the gateway or from the private network.

## 2. Buckets and access keys

Through the API (paths below `/api/v1`, `config:write` for changes):

```sh
curl -X POST "$OPNGW/api/v1/tenants/$TENANT/storage/buckets" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name": "media"}'

curl -X POST "$OPNGW/api/v1/tenants/$TENANT/storage/keys" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name": "uploads", "write": true, "buckets": ["media"]}'
```

- Bucket names are unique in the installation: 3–63 lowercase letters, digits and single
  hyphens, beginning and ending with a letter or digit.
- The key response contains `id` and `secret`; the secret is not shown again. Without `buckets`
  the key reaches every bucket of the tenant, including later ones. Without `write` it can only
  read and list.
- `DELETE …/storage/buckets/{name}` removes a bucket **with all its objects**;
  `DELETE …/storage/keys/{id}` revokes a key. Changes reach the storage nodes within seconds.

## 3. Use it

Any S3 client with path-style addressing and any region (`auto` is fine):

```sh
export AWS_ACCESS_KEY_ID=OGW… AWS_SECRET_ACCESS_KEY=… AWS_REGION=auto
aws --endpoint-url https://s3.example.com s3 cp photo.jpg s3://media/photos/photo.jpg
aws --endpoint-url https://s3.example.com s3 ls s3://media/photos/
```

```python
boto3.client("s3", endpoint_url="https://s3.example.com", region_name="auto",
             config=botocore.config.Config(s3={"addressing_style": "path"}))
```

Supported: objects (single and multipart uploads up to 5 GiB per part, ranges, conditional
requests, copies), listings, batch deletes and presigned URLs; see ADR-0060 for the details and
limits.

## Quotas

`[hosting] storage_quota_bytes` in `control.toml` limits what each tenant keeps in its buckets:
objects and the parts of unfinished multipart uploads together. A write that would pass the
limit is refused with `403 QuotaExceeded`; replacing an object counts only the difference, and
deleting objects makes room again. Without the setting there is no limit. Multipart uploads that
nobody completes are removed after a week.
