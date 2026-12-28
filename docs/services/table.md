# Table Storage

Azure Table Storage lab data plane under `/table/{account}/...` with Shared Key / SAS. Both standard OData routes for official SDK/CLI clients and the legacy JSON path-style lab routes are served.

## Status

**lab.** Standard OData Table REST (`Tables`, entity OData paths) compatible with Azure CLI `az storage table` / `az storage entity` and Python `azure-data-tables`; table create/list/delete; entity insert/get/query/replace/merge/delete; JSON OData minimalmetadata/nometadata responses; OData `$filter`/`$top`/`$select` lite; ETag and If-Match preconditions. Legacy JSON lab routes remain for internal workers and existing lab scripts.

## Wire protocol

Standard Table OData paths:

| Surface | Path |
|---------|------|
| List tables | `GET /table/{account}/Tables` |
| Create table | `POST /table/{account}/Tables` with `{"TableName":"name"}` |
| Delete table | `DELETE /table/{account}/Tables('name')` |
| Query entities | `GET /table/{account}/{table}()` with `$filter`, `$top`, `$select` (plain `GET /table/{account}/{table}` with OData headers is also accepted) |
| Insert entity | `POST /table/{account}/{table}` (JSON OData entity properties) |
| Entity by key | `GET` / `PUT` (replace) / `PATCH` or `MERGE` (merge) / `DELETE /table/{account}/{table}(PartitionKey='pk',RowKey='rk')` |

Legacy JSON lab paths (unchanged when no `x-ms-version`/OData headers or OData path is used):

| Surface | Path |
|---------|------|
| List tables | `GET /table/{account}` |
| Create / delete table | `PUT` / `DELETE /table/{account}/{table}` |
| Query entities | `GET /table/{account}/{table}?$filter=...&$top=N` |
| Insert entity | `POST /table/{account}/{table}` (JSON with PartitionKey/RowKey) |
| Entity by key | `GET` / `PUT` / `MERGE` / `DELETE /table/{account}/{table}/{pk}/{rk}` |

Standard requests are recognized by `x-ms-version`/`DataServiceVersion`/`Prefer` or OData `Accept`/`Content-Type`, and standard paths use OData syntax. JSON responses use `application/json;odata=minimalmetadata` (or `nometadata` via `$format`/`Accept`), include `odata.metadata`/`odata.etag`/ETag headers, and errors use `{"odata.error":{"code":...,"message":{"lang":"en-US","value":...}}}` with `x-ms-error-code`. XML request bodies for entity/table operations are accepted as a simple fallback; standard JSON is primary for CLI/Python clients.

Auth: Shared Key HMAC, SAS query HMAC (`sig` over `sp`/`st`/`se`/path, `se` expiry, `sp` permissions), or root Bearer. Standard table/entity paths use the same table canonical resource (table name is stripped of OData key syntax for SAS `tn` binding; OData entity paths require `r`/`u`/`a`/`d` as appropriate). Garbage `sig`, expired or unparseable `se`, unknown account, and missing `sp` for the verb are HTTP 403. Create Table requires Create (`c`); Add (`a`) alone cannot create tables. Table endpoint is also advertised on storage account `primaryEndpoints.table`. Bearer lookup of a missing or ambiguous account name is HTTP 404 and does not use the default subscription as an RBAC scope. Shared Key for one account name does not read a different account name.

## Detailed actions

- Create/list/get/delete table (standard `Tables` OData endpoints and lab routes)
- Insert entity; point get; replace (`PUT`) and merge (`PATCH`/`MERGE`) with ETag/If-Match checks; insert-or-replace/merge upsert when `If-Match` is absent
- Query with `PartitionKey` / `RowKey` / property `eq` filters, `$top`, and `$select`
- Delete entity / delete table
- Python `azure-data-tables` `TableServiceClient`/`TableClient` operations and Azure CLI `az storage table` / `az storage entity` commands

## Not implemented

- `$batch` / changeset transactions
- Full OData operators (`ge`, `le`, `and`/`or` nesting beyond simple `eq`)
- Continuation tokens / server-side pagination cursors
- Atom/XML response feeds (simple XML request bodies are accepted, responses are JSON)
- Geo-replication / premium tables

## Emulator limits

- Same HTTP listener as blob/queue (path prefix, not separate table host)
- Soft filters are equality-only
- Table entity timestamps are synthesized on read; ETags are stored per entity

## Deferred depth

- Full Azure Tables REST matrix, Atom XML response feeds, and Azurite table port drop-in

## Verification / CLI smoke

```bash
# After creating a storage account and obtaining the lab account key:
CONN="DefaultEndpointsProtocol=http;AccountName=<account>;AccountKey=<key>;TableEndpoint=http://127.0.0.1:4599/table/<account>;"
az storage table create --name orders --connection-string "$CONN" -o json
az storage table list --connection-string "$CONN" -o json
az storage entity insert --table-name orders --connection-string "$CONN" \
  --entity PartitionKey=p1 RowKey=r1 Name=Ada Count=42 -o json
az storage entity query --table-name orders --connection-string "$CONN" \
  --filter "PartitionKey eq 'p1'" -o json
az storage entity show --table-name orders --connection-string "$CONN" \
  --partition-key p1 --row-key r1 -o json
curl -fsS http://127.0.0.1:4599/_noctaxris-az/ready
```
