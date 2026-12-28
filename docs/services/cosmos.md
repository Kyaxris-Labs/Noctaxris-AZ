# Cosmos DB

Status: **lab**

## Wire protocol

- ARM `Microsoft.DocumentDB/databaseAccounts`: account PUT/GET, resource-group and subscription account list, `POST .../listKeys`, read-only key listing (`GET`/`POST .../readonlykeys`, `.../readonlyKeys`, `.../listReadOnlyKeys`), connection strings (`GET`/`POST .../listConnectionStrings`, `.../connectionStrings`), SQL role assignment PUT, plus ARM SQL metadata reads (`GET .../databaseAccounts/{name}/sqlDatabases/{db}` and `.../sqlDatabases/{db}/containers/{coll}`) used by `az cosmosdb show`, `az cosmosdb keys list`, `az cosmosdb sql database show`, and `az cosmosdb sql container show`.
- ARM account GET/list responses include the properties expected by Az.CosmosDB account cmdlets (`tags`, `kind`, `properties.consistencyPolicy`, `locations`/`writeLocations`/`readLocations` with `id`, `locationName`, `documentEndpoint`, `provisioningState`, `failoverPriority`, `isZoneRedundant`, `failoverPolicies`, `capabilities`, `ipRules`, `virtualNetworkRules`, `publicNetworkAccess`, `minimalTlsVersion`, and a `Periodic` `backupPolicy` with `periodicModeProperties`).
- Data plane under `/cosmos/{account}/dbs/...` with standard Cosmos DB REST paths and trailing-slash variants used by the official SDK (`/dbs`, `/dbs/{db}/colls`, `/dbs/{db}/colls/{coll}/docs/{id}`). `GET /cosmos/{account}/dbs` returns the `Databases` feed and `GET /cosmos/{account}/dbs/{db}/colls` returns the `DocumentCollections` feed with `_rid`/`_count` for `CosmosClient.list_databases()` and `DatabaseProxy.list_containers()`.

## Authentication

- Standard Cosmos DB master-key authentication is supported: `Authorization: type=master&ver=1.0&sig=...` over the official HMAC-SHA256 canonical string `verb\nresourceType\nresourceLink\nx-ms-date\n\n` with the date lowercased as required by the REST protocol. The Python `azure-cosmos` SDK sends the header percent-encoded and signs `GET /cosmos/{account}` (database account read) with an empty resource type and resource link; query/create/upsert under `/docs` sign the parent collection link (`dbs/{db}/colls/{coll}`), while point reads and replaces under `/docs/{id}` sign that document link.
- The legacy lab header `x-ms-cosmos-account-key` remains accepted for internal seeds and existing lab scripts. It is no longer required for the player path: standard master-key Authorization and the official SDK work against the same routes.
- Data-plane AAD Bearer tokens are accepted when `aud` is `https://cosmos.azure.com` or an ARM audience (Graph denied) and the principal has a Cosmos data role (`Cosmos Data Contributor`/`Reader` plus aliases, custom role definitions through RBAC). ARM control-plane calls use normal Bearer RBAC and Owner/Contributor/Reader cover the ARM SQL metadata reads.

## Responses

- Data-plane responses include `x-ms-activity-id`, `x-ms-request-charge`, `x-ms-serviceversion`, `x-ms-gatewayversion`, and ETag headers on collections and documents. Errors use the Cosmos JSON `{ "code": "...", "message": "..." }` body.
- Database account read (`GET /cosmos/{account}`) returns writable/readable locations, consistency policy, and account metadata sufficient for SDK initialization.
- Collection metadata (`GET .../colls/{coll}`) returns `partitionKey.paths`, `kind`, `version`, indexing policy, conflict resolution policy, and `_self`/`_rid`/`_etag`/`_ts`.
- Point read (`GET .../docs/{id}`) accepts the partition key in `x-ms-documentdb-partitionkey` (JSON array, e.g. `["value"]`, or bare string fallback), `pk` query parameter, or defaults to the document `id` when neither is present. Missing item returns HTTP 404 Cosmos `NotFound`.
- `POST .../docs` supports create and upsert (`x-ms-documentdb-is-upsert: true`), extracting the partition key value from the document using the stored container partition key path. Existing create returns HTTP 409 `Conflict`; upsert returns HTTP 200. Query requests (`Content-Type: application/query+json` with `x-ms-documentdb-isquery: true`) and query-plan requests are accepted. Queries support `SELECT * FROM c` / `SELECT c`, `SELECT VALUE`, `AS` aliases, `DISTINCT`, `TOP` (literal or `@param`), property/array-index paths with case-sensitive keys, arithmetic (`+`, `-`, `*`, `/`, `%`, unary minus, parentheses), comparison and logical operators (`=`, `!=`, `<>`, `<`, `<=`, `>`, `>=`, `AND`, `OR`, `NOT`), `IN`/`NOT IN` with expressions, `BETWEEN`/`NOT BETWEEN`, `IS NULL`/`IS NOT NULL`, scalar functions (`LOWER`, `UPPER`, `LENGTH`, `CONCAT`, `SUBSTRING`, `TRIM`, `LTRIM`, `RTRIM`, `REPLACE`, `REVERSE`, `INDEX_OF`, `LEFT`, `RIGHT`, `STRINGEQUALS`, `ABS`, `CEILING`, `FLOOR`, `ROUND`, `TRUNC`, `SQRT`, `SQUARE`, `POWER`, `EXP`, `LOG`, `LOG10`, `SIGN`, `PI`, `IS_DEFINED`, `IS_NULL`, type checks, `ARRAY_LENGTH`, `TOSTRING`/`TONUMBER`/`TOBOOL`, `CONTAINS`, `STARTSWITH`, `ENDSWITH`, `LIKE`, `ARRAY_CONTAINS`, `IIF`), parameterized values (`@name`), multi-key `ORDER BY` (`ASC`/`DESC`), `OFFSET ... LIMIT ...`, and aggregates (`COUNT`, `COUNT(1)`, `COUNT(*)`, `COUNT(DISTINCT ...)`, `SUM`, `AVG`, `MIN`, `MAX`, including `SELECT VALUE COUNT(1) FROM c`). Unsupported or malformed query syntax returns HTTP 400 `BadRequest`.
- `PUT .../docs/{id}` remains the lab upsert route, and `GET .../docs?query=...` / `?id=...` use the same query evaluator (plus the legacy id equality shortcut). `GET .../changefeed` returns current container documents as `"Documents"` (latest-version lite; no per-write history table).
- ARM account GET omits keys; `POST .../listKeys` returns four distinct stable account keys (`primaryMasterKey`, `secondaryMasterKey`, `primaryReadonlyMasterKey`, `secondaryReadonlyMasterKey`). Read-only key routes return the two read-only keys and connection-string routes return the four SQL connection strings (`Primary`, `Secondary`, `PrimaryReadonly`, `SecondaryReadonly`) using the same key material. Master-key HMAC authentication accepts any of the four keys, and the legacy `x-ms-cosmos-account-key` header accepts them as well. Reader is denied key and connection-string routes. SQL database/container ARM reads return `properties.resource` with `id`, `_rid`, `_etag`, `_ts`, `_self`, and for containers `partitionKey` (`paths`, `kind: "Hash"`, `version: 2`), plus `options`.

## Not implemented

- Multi-API engines (Mongo/Cassandra/Gremlin); RU/s, offers, and multi-region
- Stored procedures/triggers/UDFs, attachment/conflict endpoints, and full Cosmos SQL beyond the supported query subset (no joins, subqueries/`EXISTS`, `GROUP BY`, object/array literals, aggregate expressions, or advanced indexing semantics)
- Change feed versions, deletes-as-changes, continuation tokens and leases
- `az cosmosdb sql database create` / container create through ARM (data-plane create and lab PUT routes are used for seeding)

## CLI smoke

```bash
# Register a local cloud and log in with an app/service principal that has an ARM role:
az cloud register -n noctaxris --endpoint-resource-manager https://localhost:<port>/ \
  --endpoint-active-directory https://localhost:<port>/ \
  --endpoint-active-directory-resource-id https://management.azure.com/ \
  --endpoint-active-directory-graph-resource-id https://graph.windows.net/ \
  --skip-endpoint-discovery
az cloud set -n noctaxris
az config set core.instance_discovery=false core.disable_connection_verify=yes
az login --service-principal -u <appId> -p <secret> --tenant <tenant> \
  --subscription <subscription> --skip-subscription-discovery
az cosmosdb show -n <account> -g <rg>
az cosmosdb keys list -n <account> -g <rg> --type keys
az cosmosdb keys list -n <account> -g <rg> --type read-only-keys
az cosmosdb keys list -n <account> -g <rg> --type connection-strings
az cosmosdb sql database show --account-name <account> -g <rg> -n <db>
az cosmosdb sql container show --account-name <account> -g <rg> -d <db> -n <coll>
```

PowerShell smoke (Az.Accounts 5.5.5, Az.CosmosDB 1.22.0; CA trusted, instance discovery disabled):

```powershell
Update-AzConfig -DisableInstanceDiscovery $true
Add-AzEnvironment -Name LabCosmos -ResourceManagerEndpoint https://localhost:<port> `
  -ActiveDirectoryEndpoint https://localhost:<port>/ `
  -ActiveDirectoryServiceEndpointResourceId https://management.azure.com/ `
  -MicrosoftGraphUrl https://localhost:<port> -MicrosoftGraphEndpointResourceId https://localhost:<port> `
  -GraphEndpoint https://localhost:<port> -GraphAudience https://localhost:<port>
Connect-AzAccount -ServicePrincipal -Credential $cred -Tenant <tenant> -Environment LabCosmos
Get-AzCosmosDBAccount -ResourceGroupName rg-cartwheel-inventory -Name cartwheel-inventory
Get-AzCosmosDBAccount -ResourceGroupName rg-cartwheel-inventory
```

Python SDK smoke (fresh local instance):

```python
from azure.cosmos import CosmosClient, PartitionKey
client = CosmosClient(url="http://127.0.0.1:<port>/cosmos/<account>", credential="<account-key>")
db = client.get_database_client("<db>")
container = db.get_container_client("<coll>")
print(container.read()["partitionKey"])
print(container.read_item(item="<id>", partition_key="<pk>"))
print(list(container.query_items(query="SELECT * FROM c WHERE c.id = @id",
                                 parameters=[{"name": "@id", "value": "<id>"}],
                                 partition_key="<pk>")))
```

## Deferred depth

Continuation tokens, deletes-as-changes, query plans beyond the accepted stub, and full `az cosmosdb` SQL create/update command coverage remain deferred.
