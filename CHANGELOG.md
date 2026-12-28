# Changelog

## Unreleased

## 1.8.1

Patch after 1.8.0: protocol and fidelity fixes from the post-release audit across Storage, Cosmos DB, Service Bus, Event Hubs metadata, Event Grid, ACR, Key Vault, Graph/Entra, RBAC/ARM and server metadata. Docker Hub: `kyaxris/noctaxris-az` (`1.8.1`, `1.8`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Storage: persisted blob/container/queue Creation-Time/Last-Modified, `x-ms-server-encrypted: true` and XML `ServerEncrypted` true, metadata/tags `comp=metadata`/`comp=tags`, origin-aware XML `ServiceEndpoint` without internal listener leaks, SAS permission denial mapped to 403 `AuthorizationPermissionMismatch` while tampered/expired SAS stays `AuthenticationFailed`, standard container-properties XML with SAS, and distinct stable `key1`/`key2` account keys.
- Cosmos DB: SDK discovery feeds (`GET /dbs`, `GET /dbs/{db}/colls`), expanded SQL query filters/parameters/projections/aggregates including `SELECT VALUE COUNT(1)`, distinct stable master/read-only keys, `/readonlykeys` and `/listConnectionStrings` parity, and all key values accepted for master HMAC and legacy account-key auth.
- Service Bus: per-entity (per-queue) monotonic sequence numbers starting at 1 with persistent counters, and AMQP auth failures surfaced as `amqp:unauthorized-access` for invalid/expired/cross-entity keys while missing authorized entities remain `amqp:not-found` with `MessagingEntityNotFound`.
- Key Vault: required `api-version` validation, SDK-compatible host-root IDs that dereference through the root route (including unique-name resolution across multiple vaults), forwarded-host support, no internal listener leaks in IDs or `WWW-Authenticate`, and realistic invalid-audience errors.
- Graph/Entra: neutral organization and group fixtures with optional `NOCTAXRIS_AZ_ORGANIZATION` override, delegated-user checks for `/me`, permission-gated `directoryObjects` and group reads, ownership listings and stored credential metadata for applications/service principals, plus exact FIC subject matching.
- Directory/IMDS: standalone seeded subscriptions and users use neutral organization-derived display names instead of internal seed slugs; managed-identity IMDS tokens now set `appid`/`azp` to the identity client id while `oid`/`sub` remain the principal object id.
- Request origin: `X-Forwarded-Host`/`X-Forwarded-Proto` are honored for advertised issuer/discovery and Table OData URLs when valid, avoiding backend listen-port leaks behind a same-origin proxy.
- RBAC/ARM: case-insensitive scope/resource lookups, realistic 403/404 responses for unauthorized or missing subscription collections, built-in role permissions metadata, GUID assignment-name and principal-type validation, and existing constrained-assignment allowlist behavior preserved.
- Event Grid: sanitized destination validation errors, child `eventSubscriptions/read` authorization for listing subscriptions, `listKeys` and SAS-key publish routes, case-insensitive scope/topic lookup, and tighter loopback egress matching.
- ACR: real metadata timestamps, caller-aware changeable attributes and signature-derived `signed`, and normalized `*.azurecr.io` / `nip.io` registry host handling across ping, OAuth, catalog, tags, manifests and blobs. OAuth exchange/token canonicalize unknown hosts and internal loopback listeners to the ACR service instead of reflecting arbitrary Host values into signed claims, and `WWW-Authenticate` challenges avoid internal listener ports.
- Server metadata: restricted `/metadata/endpoints` host reflection to valid IPs, localhost and recognized wildcard lab hosts, with sanitized CA error text.
- Cosmos DB: read-only keys reject writes with 403 `Forbidden`; the SQL evaluator now parses arithmetic, parentheses, `BETWEEN`, parameterized `TOP`, `AS` aliases, `SELECT VALUE`, multi-key `ORDER BY`, `OFFSET ... LIMIT`, `COUNT`/`SUM`/`AVG`/`MIN`/`MAX` aggregates, and string, numeric, type, conversion, and conditional functions (`IIF`, `IS_*`, `TOSTRING`/`TONUMBER`/`TOBOOL`, `SUBSTRING`, `REPLACE`, `ROUND`, `POWER`, etc.), honors `x-ms-documentdb-partitionkey` on queries, answers malformed or unsupported queries (including `GROUP BY`, joins, subqueries) with 400 `BadRequest`, and authorizes query plans/queries as reads.
- Storage/Queue: standard queue `/messages` routes support receive visibility timeouts, update and delete with pop receipts, empty-body rejection, queue SAS `u`/`p`/`d` permissions, and non-destructive root metadata; Storage data-plane Bearer auth requires the Storage audience. Queue visibility timeouts keep subsecond precision so a received message stays hidden for the full timeout across a UTC second boundary.
- Event Grid: publish authorization uses `Microsoft.EventGrid/topics/events/send/action` and wrong-audience errors describe the Event Grid audience instead of ARM. `NOCTAXRIS_AZ_HTTP_LOOPBACK_ALIASES` maps operator-configured receiver hostnames to loopback listeners while still requiring the exact allowlisted URL, and `NOCTAXRIS_AZ_HTTP_TLS_ROOTS` adds a CA bundle for HTTPS webhook validation and delivery. ARM path canonicalization accepts mixed-case `Microsoft.EventGrid`, `eventSubscriptions`, `topicTypes`, and `listKeys` segments.
- Identity/Graph: IMDS enforces `api-version >= 2018-02-01`, device-code responses use the request origin, app-only `/me/*` calls return 400, and device/subscribedSku listings require directory read. Every Entra access token (live, refresh, device, IMDS, federated exchange, and standalone pre-minted provisioning) and Entra OIDC discovery/JWKS `issuer` now share one canonical issuer: `https://login.microsoftonline.com/{tenant}/v2.0`, or the pinned non-loopback public URL when configured; discovery token/JWKS endpoints still follow the request origin, and local-origin Graph audience aliases mint the canonical Graph audience. Private-key JWT assertions require a matching `x5t#S256` certificate/key thumbprint, enforce `exp`/`nbf`/`iat` skew, and reject replay. Graph `addPassword` requires `passwordCredential.displayName`, known routes return 405 with `Allow` on wrong methods, and unknown application/service-principal subresources enforce the parent item-read gate.
- TLS auto: request `Host`/`X-Forwarded-Host` DNS names and TLS SNI names are added to the dynamic listener certificate alongside IP SANs, so challenge hostnames validate on the first HTTPS handshake without pre-seeding SANs.
- RBAC/ARM: duplicate role assignments return 409 `RoleAssignmentExists`, custom roles reject built-in GUID shadowing and non-concrete/out-of-scope definitions, collections filter to callable scopes and check resource-group existence, `principalType` is canonicalized, and Event Hubs hub-scoped role assignments are supported.
- Request origin: `X-Forwarded-Prefix` is honored alongside `X-Forwarded-Host`/`X-Forwarded-Proto` so proxy-prefixed discovery and token URLs resolve through the same origin.

## 1.8.0

Minor after 1.7.0: standard Azure protocol compatibility for Azure CLI, PowerShell, Registry V2/OCI tooling and official Python SDKs; real AMQP 1.0 Service Bus and Event Hubs support with AMQPS; hardened token, federation, and directory defaults; Event Grid, Key Vault, ACR and ARM management parity. Docker Hub: `kyaxris/noctaxris-az` (`1.8.0`, `1.8`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Storage: standard Blob/Queue/Table Shared Key canonicalization and verification, standard service and account SAS validation with scope/expiry/protocol checks, Azure XML/error/header responses, range reads, real blob content lengths, standard queue XML routes, and Azure CLI/Python SDK compatibility.
- Cosmos DB: standard master-key HMAC authentication and `type=aad` SDK support, SDK initialization/database/container/document/query routes, partition-key handling, ARM SQL database/container metadata routes, and Azure CLI/SDK compatibility.
- Service Bus: real AMQP 1.0 core with TLS AMQPS listener on 5671 and multiplexed Service Bus/Event Hubs routing, SASL/CBS authentication, standard message sections, queues, peek-lock/receive/complete/abandon/defer/dead-letter/renew-lock/max-delivery behavior, real SAS rules and scope/right enforcement, authorization-rule ARM routes, and official SDK/CLI support.
- Event Hubs: AMQP 1.0 producer/consumer support with retained non-destructive reads, consumer groups, partitions, starting positions, batching, SAS rules and AAD namespace roles, strict Event Hubs audience enforcement, `disableLocalAuth` behavior, namespace/hub ARM routes and authorization-rule/key operations, and official SDK/CLI support.
- Event Grid: standard Azure CLI/ARM topic and event-subscription routes, validation errors, webhook handshake and filter delivery, strict Event Grid publish audience, and realistic response schemas.
- ACR: Registry V2 catalog/tags/referrers/manifest lifecycle, repository-scoped blob access, OAuth exchange/token flows with live RBAC, scoped tokens, and Azure CLI/Docker-style compatibility.
- Key Vault: standard secret get/list/versions/set/delete/recover/backup/restore APIs, stable metadata, paging, host-root and path-style routes, API-version validation, and Azure CLI/Python SDK compatibility.
- Identity and security: optional `NOCTAXRIS_AZ_DISABLE_DEFAULT_USERS` to omit seeded default directory users, `NOCTAXRIS_AZ_LAB_OIDC_ISSUER` to pin the lab OIDC issuer identity, client-bound refresh tokens, exact federated-credential issuer matching, directory-role/owner gating for Graph application and service-principal reads, supported-audience validation, Basic client authentication, and on-behalf-of app-token rejection.
- ARM and tooling: modern `/metadata/endpoints` fields, Azure CLI instance-discovery compatibility, `/directoryObjects/getByIds`, provider and resource inventory routes, wildcard/subscription resource paths, role-definition resolution in assignment responses, and PowerShell Az.Accounts/Az.Resources compatibility.
- Identity: RS256/PS256 client assertion verification (MSAL.NET certificate `Connect-AzAccount` compatibility), rejecting `alg=none` and non-allowlisted algorithms.
- RBAC: `roleDefinitions` list/get at resource group and resource scopes, roleName/type filters, and ARM authorization path canonicalization for real Azure CLI/Az PowerShell name resolution.
- Key Vault: data-plane API version compatibility includes `2026-04-01` (and `2016-10-01`) with consistent version checks across secrets, keys, and certificates.
- Cosmos DB: ARM database account GET/list metadata includes `backupPolicy`, locations, failover policies, and account feature fields required by Az.CosmosDB `Get-AzCosmosDBAccount`.
- ACR: V1 tag/manifest metadata shapes for Azure CLI (`tag`/`manifest` wrappers, architecture/os/mediaType/configMediaType), admin `listCredentials`, and `grant_type=password` OAuth token support for `--username/--password` flows.
- Table Storage: standard OData Table REST routes and JSON responses for Azure CLI and Python `azure-data-tables` table/entity operations with Shared Key/SAS, preserving legacy lab JSON routes.

## 1.7.0

Minor after 1.6.0: custom RBAC role definitions, container-scoped blob data-plane RBAC, Event Hubs namespace properties, Cosmos partition-key reads, and related storage, Service Bus, ACR, and subscription inventory work. Docker Hub: `kyaxris/noctaxris-az` (`1.7.0`, `1.7`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- RBAC: custom role definition PUT/GET/list/DELETE, evaluator wildcard action matching, Role Based Access Control Administrator and Storage Account Key Operator Service Role built-ins, nested storage container role-assignment scopes, and role-assignment lists that include inherited assignments. The lab role-assignment allowlist now accepts optional allowed role definition ids and constrains restricted writers on all scopes.
- Storage: container-scoped blob data-plane RBAC, queue peek `numofmessages` (up to 32), queue metadata count header, and per-operation queue SAS permissions (peek/metadata require `r`, consume requires `p`).
- Event Hubs: namespace properties persistence (`disableLocalAuth`, retention, SKU), namespace-scoped data-plane RBAC, and non-destructive retained stream listings on the hub route.
- Cosmos DB: container metadata reads with `partitionKey.paths`, partition-key request header support, and sqlRoleAssignments write authorization.
- Service Bus: AMQP attach and HTTP message operations return `MessagingEntityNotFound` for missing queues.
- ACR: Registry V2 manifests are scoped per registry host so identical repository names do not leak across registries.
- Subscriptions: resource inventory includes store-backed resources.

## 1.6.0

Minor after 1.5.2: ARM access-token exchange for Key Vault and Storage, Event Grid subscription filters, an optional IMDS trusted peer list, a standalone refresh token, opt-in assignment and Event Grid delivery controls, and Go 1.27.5 for stdlib govulncheck clear. Docker Hub: `kyaxris/noctaxris-az` (`1.6.0`, `1.6`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Toolchain: Go 1.27.5. Digest-pinned `golang:1.27.5-bookworm` (GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7049, GO-2026-7051, GO-2026-7052).
- `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with `requested_token_use=on_behalf_of` exchanges a live access token for `https://vault.azure.net` or `https://storage.azure.com` only when every `aud` value is `https://management.azure.com` or `https://management.core.windows.net`. A mixed audience does not pass. The new refresh token is bound to that audience. An existing refresh token still cannot change audience. `client_secret` and `client_assertion` are not required. This grant does not perform Entra confidential-client on-behalf-of.
- `NOCTAXRIS_AZ_IMDS_TRUSTED_CIDR` is an optional comma-separated CIDR list. A peer in that list may mint `GET /metadata/identity/oauth2/token` in addition to loopback and link-local. Empty keeps the previous peer rule. A bare IP, a prefix that matches every address (`0.0.0.0/0`, `::/0`), or any other invalid entry fails startup. The check uses `RemoteAddr`. `169.254.169.254` is not bound.
- Registry `/oauth2/token` mints `aud` `https://containerregistry.azure.net` only. `service` must be omitted, `containerregistry.azure.net`, or `https://containerregistry.azure.net`. Any other `service` is HTTP 400 and does not mint, so the endpoint cannot store an Azure Resource Manager, Key Vault, Storage, or Graph access token.
- Event Grid subscription create stores `properties.filter` and applies it before webhook delivery. `includedEventTypes`, when set, must be a JSON array of strings. A string, a null element, or another JSON type is HTTP 400 and is not stored. `includedEventTypes` omitted, empty, or `All` accepts every event type. Any other list posts only exact `eventType` matches. `subjectBeginsWith` and `subjectEndsWith` are applied, case-insensitive unless `isSubjectCaseSensitive` is true. A miss is not delivered and is not an error. A filter that is not a JSON object, does not parse, or sets a non-empty `advancedFilters` array is rejected and is not stored. A filter that does not parse does not deliver.
- `POST /_noctaxris-az/lab/subscriptions:seedStandalone` also returns `refreshToken`. The token is bound to `https://management.azure.com`. A later `refresh_token` grant mints a new access token for that audience and rejects a different `scope` or `resource`. Repeating the same seed name returns the same refresh token. An older row with an empty refresh token receives one on the next seed call.
- `POST /_noctaxris-az/lab/roleAssignmentAllowlist` is registered only when `NOCTAXRIS_AZ_LAB_STANDALONE=1`. It is not a public path, and only the root token may call it. The body names `writerPrincipalId`, `resourceType` `Microsoft.KeyVault/vaults`, and `allowedPrincipalIds`. After that, a role assignment write by that caller at a Key Vault scope may set `principalId` only to one of those ids. An empty list allows no target. `clear: true` removes the limit. The root principal, a caller with no registration, and every non-vault scope stay unchanged.
- `POST /_noctaxris-az/lab/eventgrid/heldEvents` is registered on the same flag and root check. The body is `{"topic":"<name>","events":[...]}`. Each event needs `eventType`. Storing or updating a subscription delivers the held events that match that subscription's filter, including a later filter change. A filter that matches nothing is not called. Delivery uses the same egress check as publish.

## 1.5.2

Patch after 1.5.1: Go module refresh. Docker Hub: `kyaxris/noctaxris-az` (`1.5.2`, `1.5`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Dependencies: `go-jose/v4` v4.1.9, `golang.org/x/crypto` v0.59.0, `moby/moby` client v0.6.3 / api v1.57.0, `modernc.org/sqlite` v1.64.0, and related indirects.

## 1.5.1

Patch after 1.5.0: Go 1.27.4 for stdlib net/http govulncheck clear. Docker Hub: `kyaxris/noctaxris-az` (`1.5.1`, `1.5`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Toolchain: Go 1.27.4. Digest-pinned `golang:1.27.4-bookworm` (GO-2026-6859).

## 1.5.0

Minor after 1.4.10: opt-in standalone subscription. Docker Hub: `kyaxris/noctaxris-az` (`1.5.0`, `1.5`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- `NOCTAXRIS_AZ_LAB_STANDALONE` defaults off. `POST /_noctaxris-az/lab/subscriptions:seedStandalone` is 404 before authentication when the flag is off, and it is not a public path. When it is on, only the process root token can seed. The user has no directory role. Owner is only on the new subscription, principal type User. The access token audience is `https://management.azure.com`, `oid` is that user, and `IsRoot` is false. The same seed name returns the stored token. A second tenant is not created.
- `GET /subscriptions` with that token lists only that subscription. The lab subscription and a lab resource group are denied.
- Owner does not get blob data actions or Key Vault `getSecret`. `listKeys` is `Microsoft.Storage/storageAccounts/listKeys/action` on the full account resource id. Reader is denied. A storage account, key vault, or App Configuration name that already exists in any subscription is 409. A missing storage, table, or App Configuration name is 404 and does not use the default subscription for authorization.
- Graph user list, directory role list, group members, group owners, application owners, service principal owners, Azure AD Graph user and role lists, and SOAP `ListUsers` require a directory role or the process root token. `GET /users/{id}` allows the caller's own object id.
- Service Bus connection strings authorize `listKeys` on the namespace resource id and return only that subscription, resource group, and name. A namespace name used by a different subscription or resource group is 409.
- SDK tests skip when the endpoint is unset or the seed route returns 404. `tests/terraform/run.sh` validates `standalone-subscription` and does not apply it.

## 1.4.10

Patch after 1.4.9: metadata endpoints follow the request Host. Docker Hub: `kyaxris/noctaxris-az` (`1.4.10`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- `GET /metadata/endpoints` uses the request Host when `NOCTAXRIS_AZ_PUBLIC_URL` is unset and cloud-hosts mode is off. A set public URL and cloud-hosts mode stay pinned.

## 1.4.9

Patch after 1.4.8: user-assigned identity create can pin principal and client IDs, and Graph list odata links follow the request Host. Docker Hub: `kyaxris/noctaxris-az` (`1.4.9`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- User-assigned identity create stores `properties.principalId` and `properties.clientId` when both are valid UUIDs. Omitted values are still generated. A later put keeps the stored pair.
- Graph list `@odata.context` and `@odata.nextLink` use the request Host when `NOCTAXRIS_AZ_PUBLIC_URL` is unset and cloud-hosts mode is off. A set public URL and cloud-hosts mode stay pinned.

## 1.4.8

Patch after 1.4.7: discovery, token endpoints, and the TLS leaf follow the host and port the client used. Docker Hub: `kyaxris/noctaxris-az` (`1.4.8`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- When `NOCTAXRIS_AZ_PUBLIC_URL` is unset, OpenID Connect discovery, token endpoints, and the lab OIDC issuer use the request Host (`http` unless the request is TLS). An empty Host still falls back to the loopback rewrite. A set public URL and cloud-hosts mode stay pinned.
- Lab OIDC federated credentials match on the lab issuer path (`/_lab/oidc-lab` or `/_noctaxris-az/oidc-lab`). The same path on another host matches. The two paths do not match each other. Any other issuer stays an exact string compare.
- App Configuration `properties.endpoint` rewrites a loopback origin to the request origin on read.
- TLS auto keeps loopback names on the server certificate. An IP address in the request Host is added to the leaf for the next handshake. DNS names from that Host are not added.
- `NOCTAXRIS_AZ_CA_CN` and `NOCTAXRIS_AZ_CA_ORG`, when set, are the lab CA common name and organization. Unset, strip mode still uses `Lab CA` / `Lab`.

## 1.4.7

Patch after 1.4.6: Go 1.27.3 for stdlib crypto/x509 govulncheck clear, plus Go module refreshes. Docker Hub: `kyaxris/noctaxris-az` (`1.4.7`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Dependencies: `go-jose/v4` v4.1.6, `golang.org/x/crypto` v0.58.0, `moby/moby` client v0.6.2 / api v1.56.1, `modernc.org/sqlite` v1.61.0, and related indirects.
- Toolchain: Go 1.27.3. Digest-pinned `golang:1.27.3-bookworm` (GO-2026-6809).

## 1.4.6

Patch after 1.4.5: resource group list is RBAC-filtered. Docker Hub: `kyaxris/noctaxris-az` (`1.4.6`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- `GET .../resourceGroups` returns only groups the caller can read (`Microsoft.Resources/subscriptions/resourceGroups/read` evaluated per group). Subscription-scope grants still surface every group; a group-scoped Reader sees that group alone; no grant yields HTTP 200 with an empty `value` (not 403).

## 1.4.5

Patch after 1.4.4: App Configuration data-plane wrong-audience challenge names `azconfig.io`. Docker Hub: `kyaxris/noctaxris-az` (`1.4.5`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- App Configuration data-plane wrong-audience responses return HTTP 401 with `WWW-Authenticate` naming `resource="https://azconfig.io"` and an error body that names `https://azconfig.io` (not ARM `management.azure.com` / `management.core.windows.net`). ARM control-plane wrong-audience responses stay unchanged.

## 1.4.4

Patch after 1.4.3: lab OIDC issuer follows strip-product. Docker Hub: `kyaxris/noctaxris-az` (`1.4.4`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- When `NOCTAXRIS_AZ_STRIP_PRODUCT=1`, lab OIDC discovery and minted assertions print issuer `/_lab/oidc-lab` (not `/_noctaxris-az/oidc-lab`).
- Both `/_lab/oidc-lab` and `/_noctaxris-az/oidc-lab` routes stay registered and public; jwt-bearer federated verify accepts either issuer for back-compat.

## 1.4.3

Patch after 1.4.2: salted directory/app secrets, storage list XML for `x-ms-version`, Graph/App Config response polish. Docker Hub: `kyaxris/noctaxris-az` (`1.4.3`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Directory user passwords and Graph `addPassword` client secrets store bcrypt hashes. Verify accepts bcrypt and legacy unsalted SHA-256 hex (existing seeds that write hex digests keep working).
- Storage container/blob list returns Azure `EnumerationResults` XML when `x-ms-version` is set with `comp=list` (or `restype=container|service`), in addition to explicit restype/Accept triggers. Bare lab curl lists without those markers stay JSON.
- Graph OData list pages include `@odata.context`. App Configuration KV responses use `application/vnd.microsoft.appconfig.kv+json` / `kvset+json` with `last_modified` and `tags`.

## 1.4.2

Patch after 1.4.1: Go 1.27.2 for stdlib net/http govulncheck clear. Docker Hub: `kyaxris/noctaxris-az` (`1.4.2`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Toolchain: Go 1.27.2. Digest-pinned `golang:1.27.2-bookworm` (GO-2026-6603 through GO-2026-6613 / GO-2026-6617 and related net/http findings fixed in the patch toolchain).

## 1.4.1

Patch after 1.4.0: instance discovery, storage list XML when clients ask for it, Host-header service rewrite with authn/authz on the rewritten path. Docker Hub: `kyaxris/noctaxris-az` (`1.4.1`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Anonymous `GET /{tenant}/discovery/instance` (MSAL / Azure CLI instance discovery) returns `tenant_discovery_endpoint` and preferred network aliases from `NOCTAXRIS_AZ_PUBLIC_URL`.
- Storage blob/container list stays JSON by default (`{"blobs":[...]}` / `{"containers":[...]}`) for lab curl parsers. Azure `EnumerationResults` XML when `restype=container|service` with `comp=list`, or `Accept: application/xml` / `text/xml`.
- Host-header rewrite maps `{vault}.vault.azure.net`, `{account}.blob|queue|table.core.windows.net`, and `{store}.azconfig.io` onto lab path prefixes (`/keyvault/...`, `/blob/...`, `/appconfig/...`). The Host label wins over a conflicting lab path prefix. Loopback Host is unchanged. Authn/authz still run on the rewritten path. Cloud-hosts TLS allowlist and SANs include those wildcards.
- httpegress pinned-dial unit test treats a successful dial to a public literal as filter pass (some host stacks answer closed ports).

## 1.4.0

Minor after 1.3.2: TLS and public URL so Azure CLI / SDK Bearer clients work against the main listener, anonymous cloud metadata and lab CA, RBAC-filtered subscription list, built-in role definitions, Activity Log `appid`. Docker Hub: `kyaxris/noctaxris-az` (`1.4.0`, `1.4`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- TLS auto on the main listener (`NOCTAXRIS_AZ_TLS_AUTO=1`) mints `listen.crt` / `listen.key` plus lab CA under the secrets dir. Stock Compose enables TLS auto and `NOCTAXRIS_AZ_PUBLIC_URL=https://127.0.0.1:4599` so Azure CLI and azure-core Bearer clients can use HTTPS (cleartext Bearer is rejected by those stacks).
- `NOCTAXRIS_AZ_PUBLIC_URL` drives OIDC `iss`, `/metadata/endpoints`, and ARM resource-manager URLs. Without it, wildcard binds (`0.0.0.0`, `[::]`, bare `:port`) rewrite to loopback in `PublicBase` / `IssuerBase` (no more `http://0.0.0.0:4599` issuers).
- Anonymous `GET /metadata/endpoints` (Azure cloud metadata shape from the public URL). Anonymous lab CA download at `GET /_noctaxris-az/ca.pem` (or `/_lab/ca.pem` when `NOCTAXRIS_AZ_STRIP_PRODUCT=1`); generated on demand when TLS auto or cloud-hosts is on.
- `GET /subscriptions` returns HTTP 200 with only subscriptions the principal can `Microsoft.Resources/subscriptions/read` (empty `value` when none). Matches `az login` / `az account list` without `--allow-no-subscriptions`.
- Built-in role definition list/get under `/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions` and tenant `/providers/Microsoft.Authorization/roleDefinitions`.
- Activity Log list synthesizes `identity.claims.appid` (and objectidentifier) from `caller` when inject identity JSON is absent.
- Binary `healthcheck` probes HTTPS with TLS verify skipped when TLS auto or PEM paths are set.
- CI `smoke-core` (and integration wait) uses `https://127.0.0.1:4599` with `curl -k` so readiness matches stock Compose TLS auto.

## 1.3.2

Patch after 1.3.1: opt-in product strip for lab images. Docker Hub: `kyaxris/noctaxris-az` (`1.3.2`, `1.3`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Opt-in `NOCTAXRIS_AZ_STRIP_PRODUCT=1`: ops probes move to `/_lab/health|ready|version` only (product `/_noctaxris-az/health|ready|version` not registered), subscription/tenant/Graph/AAD/SOAP display names become `Lab`, and the lab CA uses `Lab CA` / Org `Lab`. Default unset keeps product paths and `Noctaxris-AZ Lab` / `Noctaxris-AZ Lab CA` branding. Binary healthcheck follows the active ready path.

## 1.3.1

Patch after 1.3.0: ARM role assignments at resource scope, Graph owner and ARM RBAC appId/objectId matching. Docker Hub: `kyaxris/noctaxris-az` (`1.3.1`, `1.3`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Authorization: PUT/GET/DELETE/list role assignments under `/subscriptions/{sub}/resourceGroups/{rg}/providers/{provider}/{type}/{name}/providers/Microsoft.Authorization/roleAssignments/...` (same body and Owner/root gates as subscription and resource-group scope)
- Entra Graph: `addPassword` / `addKey` / owners mutate treat stored owners and caller principals as equal when either side is the app registration `appId` or `objectId` (client_credentials tokens use `oid` = object id)
- ARM RBAC: role assignment `principalId` matches when it is the caller's app registration `appId`, application object id, or service principal object id (same alias set as Graph)
- CI: align Actions with siblings (`smoke-core` on push/PR, weekly/dispatch `smoke-nested`, path-filtered `integration-suites`); add `docker/smoke-nested.sh`; `docker-nightly` runs `ci-required` before Hub push

## 1.3.0

Minor after 1.2.2: data-plane authz tightening across Event Hubs, Storage, Service Bus, and related ARM paths, JWT verify via go-jose, plus more tests and service docs. Docker Hub: `kyaxris/noctaxris-az` (`1.3.0`, `1.3`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Authz: Event Hubs message data plane requires SAS or directory Bearer with data roles; Storage / Service Bus / shared data-plane helpers stay audience-plus-RBAC fail-closed; RBAC data-role coverage expanded
- Authn: Bearer JWT verify uses go-jose
- Tests and docs: expanded require-authz coverage tests; security-defaults and Event Hubs / Storage / Service Bus pages aligned with the wire paths

## 1.2.2

Patch after 1.2.1: exact ARM RBAC scopes, Owner GUID matching, IMDS Host gate, Graph application mutate ownership, Key Vault Secrets Officer and cert version order, Event Hubs capture scoping, Event Grid and cloud-hosts egress gates, Table SAS Create, shared data-plane Bearer audience plus RBAC, App Configuration / Cosmos / AKS data-plane gates. Docker Hub: `kyaxris/noctaxris-az` (`1.2.2`, `1.2`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- ARM RBAC scope evaluation uses exact assignment scopes along the ancestor chain (no SQL `LIKE` prefix). Sibling resource groups such as `rg` / `rg_prod` no longer share grants. Activity Log and metrics lists escape `LIKE` metacharacters and filter by subscription.
- Built-in Owner / Contributor match role definition GUIDs only. Display names containing `owner` (for example Storage Blob Data Owner) no longer elevate to ARM Owner. Event Hubs Data Owner is data-plane send/receive/read only (not `Microsoft.EventHub/namespaces/write`).
- IMDS token mint requires metadata `Host` (`169.254.169.254` / `metadata` / `metadata.azure.com`) for RFC1918 peers, or a loopback/link-local peer. Empty `RemoteAddr` is rejected.
- Graph Create FIC, application `PATCH`, and application `DELETE` use the same owner / Application Administrator gate as `addPassword` / `addKey`.
- Key Vault Secrets Officer is secrets-only (not keys/certificates). Soft-delete recover applies the non-exportable certificate private-key gate. Latest certificate version is selected by insert order (`rowid`), matching secrets/keys (not UUID string sort).
- Event Hubs hubs/messages/capture are keyed by ARM namespace id. Capture list returns only namespaces the caller can receive on.
- Event Grid webhook delivery denies redirects and uses a dialer that rejects private/metadata addresses after DNS resolve. `httpegress.Allowed` also rejects hostnames that resolve to those addresses.
- Cloud-hosts TLS enforces `AllowedCloudHost` on Host and SNI.
- Table SAS Create Table (`PUT` at table depth) requires `sp` Create (`c`) only; Add/Write alone cannot create tables.
- Shared data-plane Bearer helper (`internal/kernel/azauth`): authenticate, check resource audience, then evaluate Azure RBAC. Wired for Service Bus HTTP messages, Event Grid publish, Cosmos documents, App Configuration KV/flags/snapshots, Functions invoke (ARM aud), Event Hubs capture, Communication email send, and OpenAI chat completions. Graph audience alone is denied.
- App Configuration data plane requires `aud` `https://azconfig.io` plus App Configuration Data Reader / Data Owner. Classic Reader no longer receives `keyValues/read`. Store DELETE cascades snapshots, snapshot KVs, and feature flags.
- Cosmos GET account omits `primaryMasterKey`; keys move to `POST .../listKeys`. Document Bearer paths require Cosmos (or ARM) audience plus Cosmos data roles (account key header unchanged).
- AKS GET/list omit `kubeConfig`. Credentials return only from `listClusterAdminCredential` / `listClusterUserCredential` (Reader denied).

## 1.2.1

Patch after 1.2.0: ROPC password check, device-code approval, Graph directory role gates, IMDS known-identity mint, Key Vault vault audience and data roles, Service Bus SAS and listKeys. Docker Hub: `kyaxris/noctaxris-az` (`1.2.1`, `1.2`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- ROPC (`grant_type=password`) checks the directory user `password_hash`. Seeded users use `LabAdmin!Pass1` / `LabUser!Pass1`. Missing or mismatched passwords return `invalid_grant` (`AADSTS50126`).
- Device code issue stores a pending `user_code`. Token exchange returns `authorization_pending` until `POST /device` approves with a directory username and password. Exchange then mints for the approving principal.
- Graph directory writes (role members, group members, user/device/group patch, application create, Conditional Access create) require matching directory roles (for example Global Administrator or User Administrator), not audience alone. App credential writes stay owner / Application Administrator.
- IMDS `GET /metadata/identity/oauth2/token` mints only for known user-assigned or system-assigned identities, and only from loopback, link-local, or private peer addresses.
- Key Vault data plane requires `aud` `https://vault.azure.net` plus Azure RBAC data roles (Key Vault Secrets User / Officer / Administrator). Graph or ARM audiences alone are denied.
- Service Bus AMQP attach requires a matching `SharedAccessKey` for the namespace. `GET .../namespaces/{name}/connectionString` uses `authorizationRules/listKeys/action` (Reader no longer receives manage keys).

## 1.2.0

Minor after 1.1.0: Entra group RBAC, extra built-in GUIDs, Container Registry V2, Log Analytics and ARG scoping, Event Hubs capture, Cosmos change-feed, Activity Log page size, Graph and OIDC mint gates. Docker Hub: `kyaxris/noctaxris-az` (`1.2.0`, `1.2`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- ARM RBAC expands Entra group members (nested groups, depth 8). A user in a group with Reader on a resource group is authorized; a non-member is HTTP 403.
- Built-in role GUIDs beyond Owner / Contributor / Reader: Log Analytics Reader (including the historical alias GUID), Monitoring Reader, Log Analytics Data Reader, AcrPull, Event Hubs Data Receiver / Data Owner. Reader and Monitoring Reader grant ARM `*/read` and Resource Graph, not workspace KQL. Log Analytics Reader grants `*/read` plus `query/read` and `query/action`. AcrPull maps ARM `registries/read` and `registries/pull/read`, and Registry V2 pull (not push).
- Container Registry V2 on HTTP `:4599` without DinD. Blobs and manifests are SQLite. Missing Bearer returns 401 `WWW-Authenticate` Bearer `realm=...` `service=containerregistry.azure.net`. Root can push and pull. Reader and AcrPull pull only. Contributor/Owner can push. `GET /oauth2/token` mints a lab JWT that `/v2/` accepts. PUT the ARM registry first when you want evaluation at the registry resource id.
- Log Analytics query authorizes `Microsoft.OperationalInsights/workspaces/query/read` on the workspace ARM id when that workspace exists. Query keys rows by the workspace name in the path, not only `default`.
- Azure Resource Graph `POST /providers/Microsoft.ResourceGraph/resources` evaluates `Microsoft.ResourceGraph/resources/read` at each requested `/subscriptions/{id}`. Subscription Reader is allowed.
- Event Hubs enqueue dual-writes a capture table. `GET /eventhubs/{ns}/hubs/{hub}/capturedEvents` (and `.../{id}`) is readable by root or Event Hubs Data Receiver / Data Owner (`receive/action`). Subscription Reader is denied. HTTP send/receive stay root Bearer. Event Hubs Data Receiver uses Azure GUID `a638d3c7-ab3a-418d-83e6-5f17a39d4fde` (previous lab GUID still matches).
- Cosmos `GET .../changefeed` returns current container documents as `"Documents"` (latest-version lite; no per-write history).
- Activity Log list `$top` / `top` defaults to 1000 (cap 10000) instead of 50.
- ARM `DELETE .../roleAssignments/{name}` at subscription and resource group scope. Success returns the deleted assignment and appends Activity Log `Microsoft.Authorization/roleAssignments/delete`.
- Lab OIDC issuer `POST /_noctaxris-az/oidc-lab/token` signs the same RSA key as jwt-bearer FIC and returns matching `id_token` / `access_token` JWTs (`iss` `/_noctaxris-az/oidc-lab`).
- Application Administrator Graph writes honor `directoryScopeId` on unified role assignments. `/` (or directory role membership with no scoped assignment) stays tenant-wide. A `/application-object-id` assignment cannot `addPassword` or `addKey` on other apps (403 `Authorization_RequestDenied`). Root Bearer still provisions.
- `POST /v1.0/servicePrincipals` (and `/beta`) creates a service principal from an existing application's `appId`. Duplicate `appId` is 400 `Request_MultipleObjectsWithSameKeyValue`. GET by `appId` or object id is unchanged.
- `client_credentials` without `client_secret`, a cert assertion, or a federated jwt-bearer assertion returns 401 `invalid_client` (`AADSTS7000218`). A secret that does not match stored `addPassword` hashes is `AADSTS7000215`.
- jwt-bearer FIC match is restricted to the application in `client_id`. Another app's credential with the same `iss`/`sub` does not win first.
- Conditional Access `includeApplications` other than `All` applies only to listed `client_id` values. An enabled policy for one app does not block token mint for a different app.

## 1.1.0

Minor after 1.0.2: Entra Conditional Access, App Configuration snapshots, Key Vault exportable cert PEM, FIC `claimsMatchingExpression`, Graph owner write, ARM/Graph fail-closed fixes, Go 1.27.1. Docker Hub: `kyaxris/noctaxris-az` (`1.1.0`, `1.1`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Conditional Access: Graph POST/GET `/identity/conditionalAccess/policies`. Enabled policies run at token mint (`includeApplications` vs `client_id`, exclude wins, User-Agent include / non-enum `clientAppTypes` prefix). Deny is OAuth `invalid_grant` with `AADSTS53003` and `BlockedByConditionalAccess`. Disabled policies are skipped.
- App Configuration snapshots copy the live KV set (labels included). Later KV writes do not change snapshot reads. List snapshots. Read with `?label=` or `GET /kv?snapshot=`.
- Key Vault certificates: GET certificate stays public `cer`. Exportable policy publishes PKCS#8 PEM as the same-name secret. GET secret without exportable is denied.
- Workload identity federation: `claimsMatchingExpression` `{value, languageVersion}` with `eq`, `matches` (`*` / `?`), and `and`. Exact `subject` still matches when the expression is empty.
- Graph `addPassword`, `addKey`, and `owners/$ref` succeed for application owners and Application Administrator (template `9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3`). Other principals are denied. Root Bearer still provisions. Audience check is unchanged.
- Toolchain: Go 1.27.1. Digest-pinned `golang:1.27.1-bookworm`, `docker:29-dind`, `busybox:1.37`, and distroless `static-debian12:nonroot`. CI govulncheck `v1.8.0`. Go modules refreshed. Nested Engine stays `github.com/moby/moby/client`. Lab alpine pin is `alpine:3.23` (`alpine:3.20` and `docker:27-dind` remain allowlisted).
- Management group descendants load `{id}` and that group's `tenant_id`. Unknown or foreign-tenant ids return 404 and do not list every subscription. Direct child groups are included; same-tenant subscriptions appear under the tenant-root group only.
- Activity Log list (`GET .../eventtypes/management/values`) returns events for the subscription in the path (`resourceId` prefix), not every row stamped with that id. `POST /loganalytics/{workspace}/ingest/{table}` is off unless `NOCTAXRIS_AZ_LOGS_INJECT=1` and the caller is Bearer root (same gate as `POST /_noctaxris-az/lab/logs:inject`).
- Graph `addKey` proof is RS256-verified against stored app/SP key PEMs (`nbf`/`exp`). First key may omit proof. `PATCH` `keyCredentials` after a key exists requires the same proof.
- Unknown Graph POST under `/v1.0` and `/beta` returns 404 and does not mutate `addPassword`, `addKey`, owners, or members from substring path matches.
- Graph `DELETE /applications/{id}` and owners `$ref` use directory object id. Client id in that slot returns 404. `POST /servicePrincipals/{appId}/owners/$ref` does not write application owners.
- `POST /provisioningwebservice.svc` requires Bearer (directory read). The path is not public.
- Graph rejects lab JWTs whose `aud` is ARM or the token issuer. ARM control-plane `require` helpers (subscriptions, AKS, VMs, Storage accounts, Key Vault vaults, network, and other provider CRUD) reject Graph `aud` with HTTP 403 `InvalidAuthenticationTokenAudience`. Hash lookup still reads `aud` from the JWT. Key Vault data plane, Storage Shared Key/SAS, table/blob, Event Hubs HTTP data plane, Graph, and SOAP do not require ARM `aud`.
- Storage blob/queue/table SAS: HMAC-SHA256 of `sp`, `st`, `se`, and path against the account key. `se` is expiry (expired or unparseable denied). `sp` permissions are enforced. Missing account, unknown account, or garbage `sig` is HTTP 403. Shared Key HMAC is unchanged.
- Event Hubs HTTP send/receive and captured-events require root Bearer. Other directory tokens get HTTP 403 (captured-events is no longer a 200 empty list for those callers). Missing Bearer is 401.
- Lab clock on the HTTP server (`clockMu` / `clockOverride`): `POST /_noctaxris-az/lab/clock:freeze`, `:unfreeze`, `:set`, and `POST /_noctaxris-az/lab/bulkSeed` (`suspicious-signin`, `blob-exfil`, `crypto-mining`) behind `NOCTAXRIS_AZ_LAB_FORENSICS` (default off, Bearer root). Activity Log, Log Analytics `TimeGenerated`, and ARG inject timestamps use the lab clock. Bearer expiry stays wall clock.
- Activity Log inject (`NOCTAXRIS_AZ_ACTIVITY_INJECT`), named Log Analytics table inject (`NOCTAXRIS_AZ_LOGS_INJECT`), and ARG `SecurityResources` assessment inject (`NOCTAXRIS_AZ_DEFENDER_INJECT`): default off, Bearer root, batch cap 50, secret-like JSON keys redacted
- Diagnostic settings ARM CRUD lite (`Microsoft.Insights/diagnosticSettings`, api-version `2021-05-01-preview`); PUT and DELETE append Activity Log; settings store only (no export pipeline)
- Log Analytics KQL subset: `take`, `where Col == 'x'`, `TimeGenerated` range with `datetime()`, `project` of stored columns (not full Azure Monitor)
- Entra client-credentials and IMDS token mint append redacted sign-in rows (`AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs`)
- Container Apps revision list; Cosmos change-feed returns an empty `200` list (no version store). Event Hubs captured-events empty `200` is root Bearer only (see above).
- Client recipes: `az cloud register` (`--endpoint-resource-manager`, `--endpoint-active-directory`, `--endpoint-microsoft-graph-resource-id`, `--skip-endpoint-discovery`); Az PowerShell `Add-AzEnvironment` (`-ResourceManagerEndpoint`, `-ActiveDirectoryEndpoint`, `-MicrosoftGraphUrl`, `-MicrosoftGraphEndpointResourceId`); `Add-MgEnvironment` (`-AzureADEndpoint`, `-GraphEndpoint`). Live `az` / AzureHound / `Connect-MgGraph` / `prowler` not executed; smokes soft-skip
- Entra: login/token/JWKS/AAD Graph on literal tenant aliases (`NOCTAXRIS_AZ_TENANT_ID`, `common`, `organizations`) so ServeMux no longer panics against Graph `/v1.0/{path...}`
- Entra: device code lite auto-succeeds on token exchange; refresh tokens hashed once with `authn.HashToken`; WIF `client_assertion` from lab OIDC issuer `/_noctaxris-az/oidc-lab`; OBO `jwt-bearer` rejected
- Graph: directory lists; `addPassword` one-time `secretText` + `keyId`; owners/members `$ref`; FIC create 201 with default audience `api://AzureADTokenExchange`; unknown collections return empty `value`
- ARM: `GET /subscriptions` list vs `GET /subscriptions/{id}` get (`api-version` required); `GET /tenants`; ARG `Resources` / `SecurityResources`; subscription-scope LISTs query full ARM types such as `Microsoft.Compute/virtualMachines`
- Cloud hosts TLS stays opt-in (`NOCTAXRIS_AZ_CLOUD_HOSTS`, listen `127.0.0.1:8443`, lab CA next to `master.key`); HTTP `:4599` remains the default

## 1.0.2

Patch after 1.0.1: ARM accepts Resource Groups REST `resourcegroups` on nested provider routes. Docker Hub: `kyaxris/noctaxris-az` (`1.0.2`, `1.0`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- ARM: canonicalize `resourcegroups` to `resourceGroups` so Go ServeMux matches Storage, Key Vault, and other provider paths (Resource Groups PUT uses lowercase; resource IDs use camelCase)

## 1.0.1

Patch after 1.0.0: Go 1.26.6 for stdlib govulncheck findings. Docker Hub: `kyaxris/noctaxris-az` (`1.0.1`, `1.0`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

- Toolchain: Go 1.26.6 (clears GO-2026-5026, GO-2026-5942, GO-2026-5972, GO-2026-6089, GO-2026-6090, GO-2026-6218)

## 1.0.0

First major release after the hybrid lab-complete surface (identity, storage, messaging, nested data/compute theatre, edge/AI labs, Hub release CI). Docker Hub: `kyaxris/noctaxris-az` (`1.0.0`, `1.0`, `1`, `latest`). Cut steps: [docs/release.md](docs/release.md).

### Identity and crypto

- Entra ROPC lite and app registration CRUD lite (alongside client credentials JWT)
- Managed Identity system-assigned theatre; IMDS prefers sole system-assigned when `client_id` unset
- Key Vault certificates lite; App Configuration feature flags and snapshots lite
- Service Bus session/dead-letter theatre on queue messages

### Messaging

- Service Bus topics and subscriptions with HTTP fan-out lab
- Event Hubs namespaces/hubs/consumer groups with HTTP message lab
- Event Grid topics/subscriptions; publish; delivery via allowlisted HTTP egress only

### Data platforms

- Cosmos DB NoSQL in-process (account ARM, databases/containers, point read/query lite)
- Azure SQL, PostgreSQL, Redis, ACR ARM control plane with connection theatre (DinD-on-Create when `NOCTAXRIS_AZ_DOCKER_HOST` set)

### Network and compute

- Virtual Network, NSG, NIC, DNS, Load Balancer, Application Gateway ARM lite
- Virtual Machines lifecycle theatre
- AKS managed cluster ARM with kubeconfig theatre

### App, edge, and observe

- API Management, App Service (staticSites path), Container Apps, Logic Apps control-plane lite
- Front Door/CDN profiles, ACS Email capture (`/emails:send`), SignalR negotiate theatre
- Cognitive / Azure OpenAI allowlisted canned chat completions (unknown models fail-closed)
- Log Analytics workspaces with KQL subset (`take` / `where`) and ingest

### Testing

- Unit coverage for `./internal/...` at lab bar (~70%); PR gates remain unit + image + govulncheck (coverage profiles are local-only)

### Fixed

- Entra OIDC mounts the configured tenant as a literal path (and Graph apps under `/v1.0/applications`) so ServeMux no longer panics against ARM `/subscriptions/...` or storage `/blob/...`

## 0.2.0

Minor after 0.1.0: nested TLS DinD overlay and image pull allowlist, Table Storage lab, Entra OIDC/JWKS plus Managed Identity theatre, Key Vault soft-delete, Moby Engine client, Syft SBOM in CI, and Docker Hub publish gated on required CI. Docker Hub: `kyaxris/noctaxris-az` (`0.2.0`, `0.2`, `0`, `latest`). Cut steps: [docs/release.md](docs/release.md).

### Nested compute and security defaults

- Nested TLS DinD overlay (`docker/compose.engine.yaml` + privileged overlay), image pull allowlist (`NOCTAXRIS_AZ_IMAGE_PULL_ALLOWLIST`), and compose tests that reject host `docker.sock` on engine files
- Nested compute client migrates from `github.com/docker/docker` to `github.com/moby/moby/client` v0.5.1 (`client.New`); govulncheck allowlist drops Fixed-N/A Engine IDs that tracked the legacy module
- Release: `v*` tag publish runs `ci-required.yml` (unit, compose-static, govulncheck, race, image, smoke-core) and pushes to Docker Hub only when those gates succeed; nightly `docker-nightly.yml` for `nightly` / `nightly-YYYYMMDD` / `sha-*` (does not move `latest` or semver)
- CI adds Syft SBOM for the API image; bump lab deps (`modernc.org/sqlite` v1.55.0)

### Identity and control plane

- Entra OIDC discovery + JWKS + RS256 lab JWTs; Managed Identity ARM + IMDS token theatre; role-assignment list-by-scope; subscriptions resources/providers lite
- Key Vault secret soft-delete/recover (immediate lab timers)

### Storage and data plane

- Table Storage lab under `/table/{account}/...` (create/list/delete tables; insert/query/get/replace/merge/delete entities; Shared Key / SAS / root Bearer)
- Blob list/delete containers and blobs; queue peek and optional visibility timeout on dequeue; ARM `primaryEndpoints` includes `table`
- Soft-skip SDK/Terraform coverage for table and IMDS when `NOCTAXRIS_AZ_ENDPOINT` is set

## 0.1.0

Bootstrap Azure-shaped lab emulator: loopback HTTP `:4599`, AMQP lite `:5672`, Entra token theatre, ARM subscriptions/resource groups/RBAC, Key Vault, Storage blob/queue (Shared Key + SAS), Service Bus, App Configuration, Functions mock invoke, Activity Log / Monitor lite. Secure defaults match Noctaxris siblings (no host docker.sock, master key outside data root, distroless nonroot).
