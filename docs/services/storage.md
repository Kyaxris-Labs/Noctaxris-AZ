# Storage

Blob, queue, and table endpoints with standard Azure Shared Key and SAS authentication on the shared HTTP listener.

## Status

**lab**: Storage account ARM lite; standard Blob/Queue/Table Shared Key canonicalization and verification; standard service SAS and account SAS verification; blob container/blob put/get/list/delete with persisted Creation-Time/Last-Modified/ETag, Content-Length, range reads, blob metadata/tags (`comp=metadata`/`comp=tags`), XML enumeration, and XML errors for `x-ms-version` clients; standard queue routes (`/messages`, XML messages, metadata headers) plus the existing lab JSON routes; per-container and per-account data-plane RBAC; queue create/send/peek/dequeue/metadata; standard Table OData routes (`/Tables`, `Tables('name')`, entity OData paths) compatible with Azure CLI/`azure-data-tables` plus the existing table lab JSON routes.

## Wire protocol

| Surface | Path prefix |
|---------|-------------|
| ARM account | `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{name}` |
| ARM listKeys | `POST` the account path plus `/listKeys` |
| Blob | `/blob/{account}/...` (Host `{account}.blob.core.windows.net` rewrites onto this prefix) |
| Queue | `/queue/{account}/...` (standard `/queue/{account}/{queue}/messages` routes plus lab `/queue/{account}/{queue}` routes) |
| Table | `/table/{account}/Tables`, `/table/{account}/{table}(...)` standard OData routes, plus lab path JSON routes (see [table.md](table.md)) |

Auth: ARM account CRUD uses Bearer. Blob/queue/table use standard `Authorization: SharedKey ...`, standard SAS query auth, or Entra Bearer with Storage data roles. Well-known Azurite `devstoreaccount1` key refused on non-loopback listen.

### Shared Key

- Blob and queue use the official 12-line REST string-to-sign: verb, Content-Encoding, Content-Language, Content-Length (empty when zero), Content-MD5, Content-Type, Date (empty when `x-ms-date` is supplied), If-Modified-Since, If-Match, If-None-Match, If-Unmodified-Since, Range, sorted lowercase `x-ms-*` headers, then CanonicalizedResource.
- CanonicalizedResource is `/{account}{url-path}` plus sorted lowercase query parameters with decoded values. Path-style lab endpoints (`/blob/{account}/...`) sign the full URL path after the account prefix, matching the official SDKs. Host-style cloud requests canonicalize without the lab `/blob|queue|table/{account}` prefix. Table Shared Key uses the official 5-line format (verb, Content-MD5, Content-Type, Date/x-ms-date, CanonicalizedResource with only `comp` in the query).
- Some path-style SDK clients derive the signed account name from the endpoint path (`service/account`). The data plane accepts that signature form only when the extra value is exactly the route service plus the route account.

### SAS

- Service SAS and account SAS follow the official Azure fields, expiry (`se`), optional start (`st`), protocol (`spr`), Version (`sv`), resource scope (`sr` for Blob), and HMAC-SHA256 over the documented string-to-sign. Service SAS uses the `/blob/`, `/queue/`, or `/table/` canonicalized resource prefix.
- Blob service SAS `sr=b` is bound to the exact blob path, `sr=c` to the container (list with `l` and blob operations inside with their normal `sp` letters), and `sr=d` directory SAS is not modeled. Queue and table service SAS are bound to the queue/table root path; the table name is canonicalized lowercase and `tn` must match when present. Standard `sv=2020-12-06` and later Blob fields are supported along with earlier 2018 and 2015 layouts; queue/table service SAS use the standard field order and table range fields.
- Account SAS checks service (`ss`), resource type (`srt` for service/container/object), operation permission (`sp`), expiry, and signature with the 2020-12-06+ signed encryption scope line accepted. `HasSAS` treats any non-empty `sig` as a SAS request so the handler verifies it; invalid, tampered, expired, wrong-scope, or legacy lab-lite custom SAS tokens return HTTP 403 `AuthenticationFailed` (`SAS signature invalid`).
- A valid SAS whose signed `sp` permissions do not allow the requested operation (for example a read-only `sp=r` blob SAS used for PUT or DELETE) returns HTTP 403 `AuthorizationPermissionMismatch` with `x-ms-error-code` and the XML error body for standard clients instead of `AuthenticationFailed`.
- Blob GET/HEAD needs `r`, blob list/container list needs `l`, blob PUT needs `w`/`c`/`a`, DELETE needs `d`. Queue: GET with `peekonly=true` or `comp=peek` requires `r`; GET with `comp=metadata` or `restype=queue` requires `r`; plain GET consumes and requires `p`; POST add requires `a`; PUT requires `c`/`w`; DELETE requires `d`; `rap` allows peek, receive, and add. Table: Create Table needs `c`, entity writes need `u`/`a`, reads need `r`, add needs `a`, delete needs `d`.
- Standard `az storage container generate-sas`, `az storage blob generate-sas`, `az storage queue generate-sas`, and Python `generate_blob_sas` / `generate_container_sas` / `generate_queue_sas` / `generate_account_sas` outputs work. Stored access policies (`si` without ad-hoc `sp`/`se`) are not implemented.

### Responses and errors

- Data-plane responses carry `x-ms-request-id` (from `X-Request-Id` when present) and echo `x-ms-version` and `x-ms-client-request-id` when supplied. Blob/container/queue creation and modification timestamps are persisted in the store. Blob GET/HEAD returns Content-Length, Content-Type, ETag, stable Last-Modified, `x-ms-creation-time`, metadata headers, `x-ms-server-encrypted: true`, and `x-ms-blob-type: BlockBlob`; it supports `x-ms-range` / `Range` with HTTP 206 and Content-Range or 416 InvalidRange. PUT blob responses carry `x-ms-request-server-encrypted: true`.
- `GET`/`HEAD` blob `comp=metadata` returns the stored `x-ms-meta-*` metadata headers without the blob body; `PUT ...?comp=metadata` replaces metadata from `x-ms-meta-*` request headers. `GET`/`HEAD` blob `comp=tags` returns `<Tags><TagSet>...` XML; `PUT ...?comp=tags` accepts the standard tags XML (or a JSON tag map) and returns 204. Normal blob GET/HEAD also includes stored metadata headers.
- Container and blob list default to lab JSON (`{"containers":[...]}` / `{"blobs":[...]}`) without Azure markers. XML `EnumerationResults` is returned when the request has `restype=container` or `restype=service` with `comp=list`, `Accept: application/xml` / `text/xml`, or an `x-ms-version` header with `comp=list` / those restypes (standard CLI/SDKs). With `x-ms-version`, container `restype=container` properties/metadata requests return standard headers (ETag/Last-Modified/lease state) rather than a JSON blob list; container list and blob list return XML. Blob list XML reports Creation-Time, Last-Modified, real stored Content-Length, ETag, Content-Type, BlobType, lease state, and `ServerEncrypted>true`. Container list XML includes Properties with ETag/Last-Modified/lease state. XML `ServiceEndpoint` uses `X-Forwarded-Proto`/`X-Forwarded-Host` when supplied, otherwise the request origin; with no origin it falls back to the canonical `https://{account}.blob.core.windows.net/`/`https://{account}.queue.core.windows.net/` form and never advertises the internal listener port.
- Requests without `x-ms-version` keep the JSON error envelope for lab clients. Requests with `x-ms-version` (or XML Accept) get standard `<Error><Code>...</Code><Message>...</Message></Error>` XML with `x-ms-error-code`.
- Queue standard requests (`x-ms-version`, or `/queue/{account}/{queue}/messages`) use XML `QueueMessagesList`: Put Message parses `<QueueMessage><MessageText>` or lab JSON/plain text and returns MessageId/PopReceipt/times; Peek/Receive return XML (empty peek/get is HTTP 200 with an empty list) and lab JSON clients keep HTTP 204 and the `MessageText`/`Messages` JSON shape. Queue metadata/properties return `x-ms-approximate-messages-count`, `x-ms-queue-name`, and an empty body for standard clients (JSON metadata body remains for lab clients). Queue list supports XML via `GET /queue/{account}?comp=list`.

## Authz / authn

- ARM storage account: token `aud` must be `https://management.azure.com` or `https://management.core.windows.net` (Graph `aud` is HTTP 403 `InvalidAuthenticationTokenAudience`). Root Bearer skips audience.
- Global Bearer middleware skips `/blob/`, `/queue/`, and `/table/` when the request already carries Shared Key or SAS so handlers can verify HMAC. That skip is intentional (not an unauthenticated open path).
- Entra Bearer on blob/queue/table: `aud` `https://storage.azure.com` (or ARM theatre / root) plus Storage Blob / Queue / Table data roles (Azure published GUIDs: Blob Data Owner/Contributor/Reader, Queue Data Contributor/Reader, Table Data Contributor/Reader). Owner/Contributor/Reader alone do not authorize data-plane read/write. Blob data-plane RBAC is evaluated at container scope for container and blob paths: `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{account}/blobServices/default/containers/{container}`. GET/HEAD on a container or blob uses `Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read`; PUT blob uses `.../containers/blobs/write`; DELETE blob uses `.../containers/blobs/delete`; PUT container uses `.../containers/write`; DELETE container uses `.../containers/delete`. Listing containers (`GET /blob/{account}`) uses `.../containers/read` at storage account scope. A container-scoped assignment (for example Blob Data Contributor on one container) therefore authorizes only that container and does not authorize listing containers at account scope; account-scoped assignments inherit down the scope chain to every container. Queue data-plane actions stay at account scope (`Microsoft.Storage/storageAccounts/queueServices/queues/messages/read|write|delete`).
- `listKeys` authorizes `Microsoft.Storage/storageAccounts/listKeys/action` on the account resource id from the URL, `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{name}`. Owner is allowed. Reader is denied. The body carries two distinct stable sealed account keys (`key1` and `key2`); both are accepted for Blob/Queue Shared Key and SAS verification, and `keys[0].value` remains the primary key. The wrong resource group, a missing name, or the same name in another subscription is HTTP 404 and does not return the other account's key.
- A storage account name already stored on any other subscription or resource group is HTTP 409. Putting the same account again updates it and keeps its key.
- Blob, queue, and table lookup by account name is HTTP 404 when the name is missing or stored on more than one account. That 404 does not build an RBAC scope on the default subscription, so a data role there does not return bytes for a name that is not in the store. Shared Key for one account name does not read a different account name.
- Account keys sealed at rest.

## Detailed actions

- Create storage account (sealed account key; `primaryEndpoints` for blob/queue/table). Names are unique across subscriptions.
- List account keys (`listKeys`) for the subscription, resource group, and name in the URL; returns distinct stable `key1` and `key2`.
- List containers (`GET /blob/{account}`, plus trailing-slash service root used by SDKs); create/delete container with persisted ETag/Last-Modified; put/get/head/delete blobs including nested blob names; blob metadata/tags; blob range reads; XML list shapes, stored Content-Length, persisted Creation-Time/Last-Modified, and encryption fields. Blob container and blob operations run under container scope for per-container data roles; list containers runs at account scope.
- Queue list/create/delete; enqueue; peek one or more messages (`peekonly=true` or `comp=peek`, optional `numofmessages` default 1 capped at 32); receive/consume messages (plain GET, optional `numofmessages`, optional `visibilitytimeout`, standard XML or lab JSON). Invalid or non-positive `numofmessages` is HTTP 400 `InvalidInput`. Queue metadata returns the visible count header and excludes messages still inside their visibility timeout; standard clients get no body, lab clients get JSON.
- Table Storage supports standard OData `Tables` management and entity OData paths (JSON minimalmetadata/nometadata, ETag/If-Match, `$filter`/`$top`/`$select`) with Shared Key/SAS verification, as well as the legacy JSON lab routes under `/table/{account}/{table}...`.

## Not implemented

- Files, Data Lake Gen2 hierarchical namespace depth
- Blob staged block uploads/append/page blobs beyond single Put Blob
- Stored access policies, SAS IP allowlists (`sip`), directory-scoped SAS (`sr=d`), large multipart uploads
- Table `$batch`/changeset transactions, full OData operators beyond equality, Atom/XML response feeds, and continuation tokens (see [table.md](table.md))
- Azurite multi-port drop-in (`10000`/`10001`/`10002`) as default
- Soft delete / immutability policies
- Object replication

## Emulator limits

- Single HTTP port path prefixes by default; optional Host rewrite for `*.blob.core.windows.net` (and queue/table siblings) onto those prefixes.
- No host `docker.sock`.

## Verification / CLI smoke

```bash
# Fresh local instance with a temporary data root and random port (never reuse live data):
#   NOCTAXRIS_AZ_DATA_ROOT=<tempdir>/data NOCTAXRIS_AZ_LISTEN=127.0.0.1:<port> ...
# Then create an account via ARM Bearer and obtain the key via listKeys.
az storage container list --account-name <account> --account-key <key> \
  --blob-endpoint http://127.0.0.1:<port>/blob/<account> --output json
az storage blob upload --account-name <account> --account-key <key> \
  --blob-endpoint http://127.0.0.1:<port>/blob/<account> --container-name receipts \
  --name sample.txt --file ./sample.txt --overwrite --output none
az storage blob list --account-name <account> --account-key <key> \
  --blob-endpoint http://127.0.0.1:<port>/blob/<account> --container-name receipts --output json
az storage queue create --name jobs --account-name <account> --account-key <key> \
  --queue-endpoint http://127.0.0.1:<port>/queue/<account> --output none
az storage message put --queue-name jobs --content hello --account-name <account> \
  --account-key <key> --queue-endpoint http://127.0.0.1:<port>/queue/<account> --output json
az storage message peek --queue-name jobs --account-name <account> \
  --account-key <key> --queue-endpoint http://127.0.0.1:<port>/queue/<account> --output json
```
