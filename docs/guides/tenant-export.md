# Moving a tenant

A tenant can be exported into one archive and imported into another installation (or into the
same one after it was removed); background: ADR-0071.

## In the console

**Settings → Tenants** has an export button in each tenant's row (owners and admins of the
organization): enter a passphrase and the archive downloads. **Import tenant** above the list
takes an archive, its passphrase, the organization and optionally another name or slug. The
console passes the archive through without keeping a copy.

## Export

Owners and admins of the organization export a tenant. The endpoints act for a signed-in person,
so they take the console session (cookie `__Host-opngw_session`, with the console's `Origin`);
management tokens are refused because they cannot act on an organization. The console is the
usual way; from a script:

```sh
curl -X POST "$OPNGW/api/v1/tenants/$TENANT/export" \
  -H "cookie: __Host-opngw_session=$SESSION" -H "origin: $CONSOLE_ORIGIN" \
  -H 'content-type: application/json' \
  -d '{"passphrase": "a long passphrase you keep"}' -o shop.opngw-tenant
```

The archive is encrypted with the passphrase (Argon2id, AES-256-GCM) and holds the tenant's
configuration, applications with their secrets and variables, user directories with their people
(passwords, passkeys, second factors), domains, DNS, certificates and keys, buckets, access keys
and databases, and the tenant's audit records for reading. Not included: the installation's console
accounts and memberships, logs and counters, and certificates issued by the source's own CA.

When the installation has object storage (`[hosting] backup_endpoint`), the archive also holds the
data: all objects of the tenant's buckets and the backups of its SQLite and PostgreSQL databases.
The databases are as recent as their backups, which are shipped continuously. Without object
storage, the archive holds the configuration only.

## Import

```sh
curl -X POST "$OPNGW/api/v1/organizations/$ORG/tenants/import?slug=shop" \
  -H "cookie: __Host-opngw_session=$SESSION" -H "origin: $CONSOLE_ORIGIN" \
  -H 'x-transfer-passphrase: a long passphrase you keep' \
  --data-binary @shop.opngw-tenant
```

The passphrase header is percent-encoded UTF-8 (`%` itself as `%25`); a passphrase of plain
letters, digits and spaces can be passed as it is. The tenant keeps its id, so it cannot be
imported where it exists. `name` and `slug` choose others
when the organization has a tenant of that slug. Importing an archive with data needs object
storage on the target as well. Bucket objects are written right away and SQLite databases come
back on their database nodes; PostgreSQL instances are restored from their backups when the
applications are deployed again. Deploy the applications again afterwards; their images are built
anew. The answer counts what was imported (`tables`, `data`).
