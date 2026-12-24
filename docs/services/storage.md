# Storage

Blob, queue, and table endpoints with Shared Key / SAS on the shared HTTP listener.

## Status

**lab**: Storage account ARM lite; blob put/get/list/delete with container-scoped RBAC; queue create/send/peek/multi-message peek/metadata/receive (visibility timeout lite); table endpoint advertised; Shared Key HMAC and per-operation SAS HMAC (`se`, `sp`).

## Wire protocol

| Surface | Path prefix |
|---------|-------------|
| ARM account | `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{name}` |
| ARM listKeys | `POST` the account path plus `/listKeys` |
| Blob | `/blob/{account}/...` (Host `{account}.blob.core.windows.net` rewrites onto this prefix) |
| Queue | `/queue/{account}/...` |
| Table | `/table/{account}/...` (see [table.md](table.md)) |

Auth: ARM account CRUD uses Bearer. Blob/queue/table use `Authorization: SharedKey ...`, SAS query HMAC, or Entra Bearer with Storage data roles. Well-known Azurite `devstoreaccount1` key refused on non-loopback listen.

Container and blob list default to JSON (`{"containers":[...]}` / `{"blobs":[...]}`) for lab curl parsers. Azure `EnumerationResults` XML is returned when the request has `restype=container` or `restype=service` with `comp=list`, `Accept: application/xml` / `text/xml`, or an `x-ms-version` header with `comp=list` / those restypes (stock `az storage` / SDKs). Content type does not skip auth: Shared Key, SAS, or Entra Storage data roles still apply before the body is written.

## Authz / authn

- ARM storage account: token `aud` must be `https://management.azure.com` or `https://management.core.windows.net` (Graph `aud` is HTTP 403 `InvalidAuthenticationTokenAudience`). Root Bearer skips audience.
- Global Bearer middleware skips `/blob/`, `/queue/`, and `/table/` when the request already carries Shared Key or SAS so handlers can verify HMAC. That skip is intentional (not an unauthenticated open path).
- Shared Key Lite-shaped HMAC-SHA256: Verb, Content-MD5, Content-Type, Date (`x-ms-date` preferred), canonicalized `x-ms-*` headers, path
- SAS query HMAC-SHA256 of `sp`, `st`, `se`, and path with the same account key. `se` is expiry (expired or unparseable is denied). `sp` is permissions checked per service and operation. Blob: GET blob needs `r`, list needs `l`, PUT needs `w`/`c`/`a`, DELETE needs `d`. Table: Create Table needs `c`, entity writes need `u`, reads need `r`, add needs `a`, delete needs `d`. Queue: GET with `peekonly=true` or `comp=peek` requires `r`; GET with `comp=metadata` requires `r`; plain GET (receive/consume) requires `p`; POST add requires `a`; PUT queue create requires `c` or `w`; DELETE requires `d`. A combined `sp=rap` token can peek, receive, and add. Shared Key missing/unknown account is HTTP 404 `AccountNotFound`. SAS unknown account or garbage `sig` is HTTP 403 `AuthenticationFailed`. Table entity paths are `/table/{account}/{table}/{pk}/{rk}` (not OData `Tables('…')`); SAS verifies against that entity path
- Entra Bearer on blob/queue/table: `aud` `https://storage.azure.com` (or ARM theatre / root) plus Storage Blob / Queue / Table data roles (Azure published GUIDs: Blob Data Owner/Contributor/Reader, Queue Data Contributor/Reader, Table Data Contributor/Reader). Owner/Contributor/Reader alone do not authorize data-plane read/write. Blob data-plane RBAC is evaluated at container scope for container and blob paths: `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{account}/blobServices/default/containers/{container}`. GET/HEAD on a container or blob uses `Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read`; PUT blob uses `.../containers/blobs/write`; DELETE blob uses `.../containers/blobs/delete`; PUT container uses `.../containers/write`; DELETE container uses `.../containers/delete`. Listing containers (`GET /blob/{account}`) uses `.../containers/read` at storage account scope. A container-scoped assignment (for example Blob Data Contributor on one container) therefore authorizes only that container and does not authorize listing containers at account scope; account-scoped assignments inherit down the scope chain to every container. Queue data-plane actions stay at account scope (`Microsoft.Storage/storageAccounts/queueServices/queues/messages/read|write|delete`). Shared Key and SAS behavior are unchanged
- `listKeys` authorizes `Microsoft.Storage/storageAccounts/listKeys/action` on the account resource id from the URL, `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{name}`. Owner is allowed. Reader is denied. The body is that subscription, resource group, and name's account key (`key1` and `key2` both carry the one stored key). The wrong resource group, a missing name, or the same name in another subscription is HTTP 404 and does not return the other account's key
- A storage account name already stored on any other subscription or resource group is HTTP 409. Putting the same account again updates it and keeps its key
- Blob, queue, and table lookup by account name is HTTP 404 when the name is missing or stored on more than one account. That 404 does not build an RBAC scope on the default subscription, so a data role there does not return bytes for a name that is not in the store. Shared Key for one account name does not read a different account name
- Account keys sealed at rest

## Detailed actions

- Create storage account (sealed account key; `primaryEndpoints` for blob/queue/table). Names are unique across subscriptions
- List account keys (`listKeys`) for the subscription, resource group, and name in the URL
- List containers; create/delete container; put/get/list/delete blobs. Blob container and blob operations run under container scope for per-container data roles; list containers runs at account scope
- Create queue; enqueue; peek one or more messages (`peekonly=true` or `comp=peek`, optional `numofmessages` default 1, capped at 32); receive/consume messages (plain GET, optional `numofmessages` default 1, capped at 32, optional `visibilitytimeout` to hide consumed messages instead of deleting them). Invalid or non-positive `numofmessages` is HTTP 400 `InvalidInput`
- Queue non-empty peek and receive responses are JSON `{"MessageText":"<first>","Messages":[{"MessageText":"..."}, ...]}` in message order; empty peek or receive is HTTP 204. Peek never consumes or hides messages, and receive only returns currently visible messages
- Queue metadata: `GET /queue/{account}/{queue}?comp=metadata` (optional `restype=queue`, `comp` is case-insensitive) returns HTTP 200 JSON `{"approximateMessagesCount": N, "queue": "{queue}"}` with `x-ms-approximate-messages-count` and `x-ms-queue-name` headers. It counts currently visible messages without consuming or hiding them and requires SAS `r` or a Bearer data read role

## Not implemented

- Files, Data Lake Gen2 hierarchical namespace depth
- Azurite multi-port drop-in (`10000`/`10001`/`10002`) as default
- Soft delete / immutability policies
- Object replication / block blob commit stages beyond put-as-block theatre

## Emulator limits

- Single HTTP port path prefixes by default; optional Host rewrite for `*.blob.core.windows.net` (and queue/table siblings) onto those prefixes
- No host `docker.sock`

## Deferred depth

- Full Azurite wire compatibility matrix
- Static website hosting

## Verification / CLI smoke

```bash
# After creating an account and obtaining the lab account key:
# Use Azure Storage SDK or curl SharedKey against
# http://127.0.0.1:4599/blob/{account}/{container}/{blob}
curl -fsS http://127.0.0.1:4599/_noctaxris-az/ready
```
