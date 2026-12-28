# Services

Implemented lab surface on `127.0.0.1:4599` (HTTP), `127.0.0.1:5671` (AMQPS), and `127.0.0.1:5672` (plaintext AMQP compatibility). Status **lab** means CLI/SDK-usable with honest emulator limits on each page.

| Service | Status | Doc | Protocol |
|---------|--------|-----|----------|
| Microsoft Entra ID | lab | [entra.md](entra.md) | OIDC/JWKS; v1/v2 token on tenant/`common`/`organizations`; lab OIDC token mint; Graph directory lists and `POST /servicePrincipals`; ROPC password hash; device code with `/device` approval; WIF vs private_key_jwt with FIC bound to `client_id`; Conditional Access at token mint (`AADSTS53003`, include-list scoped); `client_credentials` requires secret or assertion; Graph directory writes gated by directory roles; `addPassword` / `addKey` / owners gated by owner or Application Administrator (`directoryScopeId`) |
| Managed Identity | lab | [managedidentity.md](managedidentity.md) | User + system-assigned ARM; IMDS mint for known identities with loopback/link-local peers |
| Subscriptions / resource groups | lab | [subscriptions.md](subscriptions.md) | ARM list/get subscriptions, tenants, MGs, ARG, subscription-scope LISTs, and resource inventory |
| Authorization (RBAC) | lab | [authorization.md](authorization.md) | Role assignments PUT/GET/LIST/DELETE (including inherited lists and container scopes); custom role definitions CRUD and wildcard evaluation; roleDefinitions list/get at subscription, resource group, resource, and tenant scopes; built-ins and lab allowlist |
| Key Vault | lab | [keyvault.md](keyvault.md) | Secrets/keys/certificates (exportable PKCS#8 as same-name secret) + soft-delete; data plane vault `aud` + RBAC; API versions 7.0-7.6, 2016-10-01, 2026-04-01 |
| Storage | lab | [storage.md](storage.md) | Blob + queue Shared Key HMAC / SAS HMAC; container-scoped blob RBAC; queue multi-peek/metadata; standard Table OData routes |
| Table Storage | lab | [table.md](table.md) | Standard OData `Tables`/entity CRUD compatible with Azure CLI and `azure-data-tables`; legacy lab JSON routes preserved |
| Cosmos DB | lab | [cosmos.md](cosmos.md) | ARM account GET/list metadata and SQL metadata; collection metadata, partition-key header point read/query lite, change-feed current documents, sqlRoleAssignments authz |
| Azure SQL | lab | [azuresql.md](azuresql.md) | Server ARM + connection theatre |
| PostgreSQL | lab | [postgres.md](postgres.md) | Flexible server ARM + theatre |
| Redis | lab | [rediscache.md](rediscache.md) | Cache ARM + theatre |
| ACR | lab | [acr.md](acr.md) | Registry ARM + admin credentials/password grant; V2 on :4599; registry-host-scoped manifests with `*.azurecr.io` and Azure CLI suffix-host (`nip.io`) resolution; V1 metadata (`_tags`/`_manifests`) with real timestamps, per-caller attributes, and signed state; AcrPull pull-only |
| Service Bus | lab | [servicebus.md](servicebus.md) | Queues/topics + AMQP 1.0 over AMQPS `:5671` (plaintext `:5672` fallback), SASL/CBS with entity-scoped SAS rules (Send/Listen/Manage); `azure-servicebus` SDK and Azure CLI compatible; missing entity `MessagingEntityNotFound`; connectionString via listKeys |
| Event Hubs | lab | [eventhubs.md](eventhubs.md) | Namespaces/hubs/consumer groups + AMQP 1.0 over AMQPS `:5671` (shared Service Bus multiplex; plaintext `:5672` fallback), SAS rules or AAD `https://eventhubs.azure.net` with Data Sender/Receiver/Owner; `$management`, partitions, retained non-destructive reads; `azure-eventhub` SDK and Azure CLI compatible; `disableLocalAuth` blocks SAS |
| Event Grid | lab | [eventgrid.md](eventgrid.md) | Topics + event subscriptions (case-insensitive ARM lookups, extension-resource IDs), `listKeys`/data-plane publish with Event Grid Data Sender or access key, filters and allowlisted egress delivery |
| Virtual Network | lab | [network.md](network.md) | VNet ARM lite |
| NSG / NIC | lab | [nsg.md](nsg.md) / [nic.md](nic.md) | ARM lite |
| Virtual Machines | lab | [virtualmachines.md](virtualmachines.md) | Lifecycle theatre |
| AKS | lab | [aks.md](aks.md) | Cluster + kubeconfig theatre |
| DNS / LB / App Gateway | lab | [dns.md](dns.md) / [loadbalancer.md](loadbalancer.md) / [appgateway.md](appgateway.md) | ARM lite |
| App Configuration | lab | [appconfig.md](appconfig.md) | KV + feature flags + captured-KV snapshots |
| Azure Functions | lab | [functions.md](functions.md) | ARM + mock invoke |
| App Service / Container Apps / Logic / APIM | lab | [appservice.md](appservice.md) / [containerapps.md](containerapps.md) / [logic.md](logic.md) / [apim.md](apim.md) | Control-plane lite |
| Front Door / Email / OpenAI / SignalR | lab | [frontdoor.md](frontdoor.md) / [email.md](email.md) / [openai.md](openai.md) / [signalr.md](signalr.md) | Edge/AI theatre |
| Monitor / Log Analytics | lab | [monitor.md](monitor.md) | Activity Log (`$top` default 1000) + workspace query for Log Analytics Reader + KQL subset + diagnostic settings store |

Default tenant: `00000000-0000-0000-0000-000000000001` (`NOCTAXRIS_AZ_TENANT_ID`).
Default subscription: `00000000-0000-0000-0000-000000000002` (`NOCTAXRIS_AZ_SUBSCRIPTION_ID`).

## Emulator limits (summary)

Per-service deferred depth lives on each page. Shared gaps:

- Bearer required on ARM and Graph (health/ready/version, Entra token/discovery/JWKS, `POST /device`, lab OIDC `/_noctaxris-az/oidc-lab` and `/_lab/oidc-lab`, and IMDS token skip Bearer). IMDS still gates on Metadata, known identity, and peer address. SOAP `/provisioningwebservice.svc` is not public. ARM control-plane `aud` must be `https://management.azure.com` or `https://management.core.windows.net`. Key Vault data plane needs vault `aud` plus data RBAC. Storage Shared Key/SAS, table/blob, Event Hubs AMQP data plane (CBS SAS or Event Hubs `aud` JWT), and ACR Registry V2 (`/v2/`, `/oauth2/token`) do not require that ARM `aud` (V2 still accepts an ARM directory Bearer). Legacy Event Hubs HTTP seed routes are root-only internal shims.
- Root principal bypasses RBAC evaluation (lab operator)
- No host `docker.sock`; nested DinD opt-in via `compose.engine.yaml`
- AMQP is Service Bus queue send/receive lite plus Event Hubs producer/consumer (not full broker parity)
- Functions invoke is in-process mock by default
- Event Grid open-internet delivery requires `NOCTAXRIS_AZ_HTTP_EGRESS=1` + allowlist

## Nested DinD

Default `docker run` / Compose leave `NOCTAXRIS_AZ_DOCKER_HOST` empty. Opt-in nested engine uses TLS DinD only. See [security-defaults.md](../security-defaults.md) and [ops.md](../ops.md).
