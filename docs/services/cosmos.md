# Cosmos DB

Status: **lab**

## Detailed actions

- ARM `Microsoft.DocumentDB/databaseAccounts` (GET omits keys; `POST .../listKeys` returns `primaryMasterKey`)
- Data plane under `/cosmos/{account}/dbs/...` (database, container, point read, id equality query)
- `PUT /cosmos/{account}/dbs/{db}/colls/{coll}` accepts either a string `partitionKey` (for example `"/pk"`) or a Cosmos object `{"partitionKey":{"paths":["/x"],"kind":"Hash","version":2}}`. The first stored path is used with a leading slash; missing or empty paths default to `"/id"`.
- `GET /cosmos/{account}/dbs/{db}/colls/{coll}` returns `id` and `partitionKey` metadata (`paths`, `kind: "Hash"`, `version: 2`).
- Point read (`GET .../docs/{id}`) and document upsert accept the partition key value from `x-ms-documentdb-partitionkey` (JSON array such as `["value"]`, or a bare string fallback), from the existing `pk` query parameter, or default to the document `id` when neither is supplied.
- `GET /cosmos/{account}/dbs/{db}/colls/{coll}/docs` keeps id-equality query behavior. `GET .../changefeed` returns current container documents as `"Documents"` (latest-version lite; no per-write history table).
- Data plane: `x-ms-cosmos-account-key`, or Bearer with Cosmos/ARM `aud` plus Cosmos data roles (Graph denied). Custom role definitions are evaluated through the shared RBAC evaluator.

## Not implemented

- Multi-API engines (Mongo/Cassandra/Gremlin); RU/s and multi-region
- All versions and deletes change feed; continuation tokens / leases

## CLI smoke

```bash
curl -H "Authorization: Bearer $ROOT_TOKEN" -H "Content-Type: application/json" \
  -X PUT -d '{"location":"eastus"}' \
  "http://127.0.0.1:4599/subscriptions/$SUB/resourceGroups/rg/providers/Microsoft.DocumentDB/databaseAccounts/cosmo1"
```

## Deferred depth

Continuation tokens, deletes-as-changes, and live `az cosmosdb` smokes are not in this cut (soft-skip when `az` is missing).

SQL API depth beyond equality-on-id stays deferred.
