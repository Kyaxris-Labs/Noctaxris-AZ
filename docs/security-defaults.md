# Security defaults

Noctaxris-AZ fails closed. Defaults favor a loopback lab on a single laptop.

## Network

| Setting | Default | Notes |
|---------|---------|-------|
| API listen | `127.0.0.1:4599` | Non-loopback without TLS requires `NOCTAXRIS_AZ_ALLOW_NONLOOPBACK_LISTEN=1`. Stock Compose enables `NOCTAXRIS_AZ_TLS_AUTO=1` (HTTPS) |
| AMQP listen | `127.0.0.1:5671` (AMQPS) and `127.0.0.1:5672` (plaintext) | TLS listener reuses the lab CA; non-loopback requires the same allow opt-in |
| Compose publish | `127.0.0.1:4599`, `127.0.0.1:5671`, and `127.0.0.1:5672` | Stock Compose publishes all three. Container bind may be `0.0.0.0` with the opt-in above |
| Public URL | unset (request Host, else loopback rewrite) | `NOCTAXRIS_AZ_PUBLIC_URL` pins `/metadata/endpoints` and, when non-loopback, the single Entra issuer origin. Empty or loopback deployments use the canonical `https://login.microsoftonline.com/{tenant}/v2.0` issuer for every access token (live, refresh, device, IMDS, and pre-minted) and OIDC discovery/JWKS metadata. When unset, discovery token/JWKS endpoints, the lab OIDC issuer, Graph list `@odata.context` and `@odata.nextLink` follow the request Host; `/metadata/endpoints` reflects only IP-literal Hosts (loopback, private, and challenge public addresses), `localhost`, or recognized wildcard lab Hosts (`*.nip.io`, `*.sslip.io`, `*.xip.io`, `*.localtest.me`, `*.lvh.me`) and falls back to the configured/listener origin for arbitrary domains. Empty Host rewrites wildcard binds to loopback. Wildcard binds never appear as `0.0.0.0` in issuers. Cloud-hosts mode keeps `https://login.microsoftonline.com`. With TLS auto and no public URL, valid IPs and DNS names from request `Host`/`X-Forwarded-Host` and TLS SNI are added to the server certificate so dynamic challenge hostnames validate on the next handshake. |
| Host Docker socket | never mounted | Nested DinD is opt-in only via `docker/compose.engine.yaml` |

## Nested engine (opt-in)

- Empty `NOCTAXRIS_AZ_DOCKER_HOST` disables nested compute. Unit tests and default
  Compose stay green without Docker / DinD.
- Never mount host `/var/run/docker.sock` on the API service. Runtime rejects
  `unix://`, `npipe://`, and any host string containing `docker.sock`.
- Opt-in overlay `docker/compose.engine.yaml` starts `noctaxris-az-engine`
  (digest-pinned `docker:29-dind`) as restricted DinD (`privileged: false` +
  caps / devices / `cgroup: host` / writable `/sys/fs/cgroup`) and sets
  `NOCTAXRIS_AZ_DOCKER_HOST=tcp://noctaxris-az-engine:2376` plus
  `NOCTAXRIS_AZ_DOCKER_CERT_PATH=/certs/client`. The engine API is not published
  to the host.
- Non-default engine URLs require `NOCTAXRIS_AZ_DOCKER_HOST_ALLOWLIST`. TLS
  client PEMs are required whenever Docker host is set.
- Image pulls fail closed: pinned lab bases (`alpine:3.23`, `docker:29-dind…`)
  only, unless extended with `NOCTAXRIS_AZ_IMAGE_PULL_ALLOWLIST` (exact refs, or
  prefixes ending in `/` with digest required for registry hosts).
- If nested containers fail on Desktop/WSL2, add `compose.engine-privileged.yaml`
  (`privileged: true`). Keep host publish on `127.0.0.1:4599`, `127.0.0.1:5671`, and `127.0.0.1:5672`.

## Authentication

| Surface | Credential |
|---------|------------|
| ARM / RBAC / Key Vault / Monitor / App Configuration / Functions | `Authorization: Bearer <token>` |
| Storage blob / queue / table | Shared Key HMAC (`SharedKey <account>:<sig>`), SAS query HMAC (`sig` / `se` / `sp` against the account key), Entra Bearer with storage `aud` plus Storage data roles, or root Bearer |
| Service Bus AMQP | SASL ANONYMOUS + CBS `put-token` with signed `SharedAccessSignature` (HMAC over URL-encoded `sr`/`se`). Bare `SharedAccessKey` property equality is rejected. Entity `sr` scope and Send/Listen/Manage rule rights are enforced per queue/namespace; optional `sp` restricts further. Legacy Open SAS tokens still work for compatibility |
| Event Hubs AMQP | Shared AMQPS/AMQP listener, SASL ANONYMOUS + CBS `put-token`. SAS rules enforce hub scope and Send/Listen/Manage rights; namespace `disableLocalAuth=true` rejects SAS. AAD JWTs require `aud` `https://eventhubs.azure.net` only plus Event Hubs Data Sender/Receiver/Owner at the assigned namespace or hub scope (inherited by child resources). ARM/Graph/missing audiences rejected |
| Event Hubs legacy HTTP seed routes | Root only; internal compatibility shims, not a player data-plane surface |
| Service Bus HTTP messages | Service Bus `aud` plus Data Owner / Sender / Receiver (or root). Owner/Contributor alone do not grant send/receive |
| Key Vault data plane | Bearer with vault `aud` plus Key Vault data RBAC |
| Cosmos DB data plane | `x-ms-cosmos-account-key`, or Bearer with Cosmos/ARM `aud` plus Cosmos data roles |

- Root token comes from `NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN` and maps to `NOCTAXRIS_AZ_ROOT_CLIENT_ID`. `IsRoot` is that exact bearer match.
- `POST /_noctaxris-az/lab/subscriptions:seedStandalone` is off unless `NOCTAXRIS_AZ_LAB_STANDALONE=1`. Off is HTTP 404 before authentication, and the path is not on the public list. On, the handler runs after the normal bearer check and allows only the root token. It inserts one directory user in the configured tenant (not a second tenant), sets a password hash, and assigns Owner (`8e3af657-a8ff-443c-a75c-2fe8c4bcb635`) at `/subscriptions/{newId}` with principal type User. It does not assign a directory role and does not assign the root client. The minted token uses audience `https://management.azure.com`, `tid` of the configured tenant, and `oid` of that user, so `IsRoot` is false. The response also includes `refreshToken`, bound to that same audience and to the seeded user object id as `client_id`. A repeat call with the same seed name returns the stored access token, refresh token, and subscription id. The same flag registers `POST /_noctaxris-az/lab/roleAssignmentAllowlist` and `POST /_noctaxris-az/lab/eventgrid/heldEvents`. Both are 404 before authentication when the flag is off, are not public, and accept only the root token. The allowlist is a lab condition stand-in keyed by writer and `Microsoft.KeyVault/vaults`: when active, that writer's role-assignment writes at any scope must target a principal in `allowedPrincipalIds`, and when `allowedRoleDefinitionIds` is supplied (including empty) the role definition id's last path segment must match one allowed id case-insensitively. Constrained writers cannot delete assignments outside those principal/role rules (HTTP 403 `AuthorizationFailed`; missing assignments are 404). Omitting `allowedRoleDefinitionIds` leaves roles unrestricted; `{"clear":true}` resets both lists. Root bypasses the allowlist and other callers are not limited. Held events are delivered only when a subscription filter matches. Owner on that subscription does not grant blob data actions or Key Vault `getSecret`. Directory lists require a directory role or the process root token; application and service principal reads require an application-capable directory role or item ownership, never just any Graph token ([services/entra.md](services/entra.md)).
- Other access/refresh tokens are SHA-256 hashed and looked up in `access_tokens` / refresh tables. A refresh token stays on the audience it was issued for and is bound to the client id that received it. `refresh_token` grants require the same `client_id`; missing, mismatched, or legacy unbound tokens fail without minting. Public clients still refresh without a client secret when they present the bound `client_id`. The standalone seed refresh token binds to the seeded user object id, so pass `client_id=<userId>`.
- Default lab users `lab-admin@lab.local` / `lab-user@lab.local` are dev conveniences (admin is Global Administrator). Set `NOCTAXRIS_AZ_DISABLE_DEFAULT_USERS=1` on challenge/lab images to skip seeding them; base directory objects and standalone suite users still seed. Existing data roots keep any users already written.
- Lab OIDC federated credentials require an exact issuer match on scheme, host, port, and lab path (trailing slash/default port normalize). `NOCTAXRIS_AZ_LAB_OIDC_ISSUER` pins the lab issuer identity so a spoofed Host header cannot change discovery `issuer` or minted `iss`; set it when the federated credential names a self-hosted issuer such as `https://ci.northbeam.dev/_lab/oidc-lab`. Without the pin, the issuer still follows the request Host/`NOCTAXRIS_AZ_PUBLIC_URL` and must match the stored credential exactly.
- `client_credentials` requires a supported resource audience (`scope` or `resource`); unknown/issuer-shaped audiences are rejected. Scope parsing takes the first resource scope, skips `openid`/`profile`/`email`/`offline_access`, and strips `/.default`. The token endpoint also accepts HTTP Basic client authentication (`client_secret_basic`). The jwt-bearer on-behalf-of exchange rejects app-only/client-credentials assertion tokens; delegated user access tokens keep the vault/storage exchange. Private-key JWT client assertions accept `RS256` and `PS256` (MSAL.NET certificate credentials) only; `alg=none`, HMAC, and unknown algorithms are rejected. They require an `x5t#S256` header matching a registered certificate/key credential, enforce `exp`/`nbf`/`iat` with five-minute skew, and reject replay of a used assertion. `addPassword` requires `passwordCredential.displayName`; wrong methods on known Graph routes return 405 with `Allow`, and unknown application/service-principal subresources keep the parent item-read gate.
- `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with `requested_token_use=on_behalf_of` exchanges a live delegated user access token for `https://vault.azure.net` or `https://storage.azure.com` only when every `aud` value is `https://management.azure.com` or `https://management.core.windows.net`. A mixed audience does not pass. An app-only/client-credentials assertion is rejected. `client_secret` and `client_assertion` are not required. This grant does not perform Entra confidential-client on-behalf-of. See [services/entra.md](services/entra.md).
- Directory user passwords and Graph `addPassword` client secrets are stored as bcrypt. Legacy unsalted SHA-256 hex still verifies for older seeds.
- Missing or invalid Bearer credentials return Azure ARM `AuthenticationFailed` (HTTP 401).
- Storage SAS that fails HMAC, expiry, or `sp` checks returns HTTP 403 `AuthenticationFailed`. Shared Key with a missing account stays HTTP 404 `AccountNotFound`.
- Global Bearer middleware skips `/blob/`, `/queue/`, and `/table/` when the request already carries `Authorization: SharedKey …` or a SAS query so handlers can verify HMAC. That skip is intentional; do not force Bearer-only on those prefixes.
- Global Bearer middleware skips `/cosmos/` when the request already carries `x-ms-cosmos-account-key` so the handler can verify the account key. That skip is intentional; do not force Bearer-only on those prefixes.
- Public paths: `/_noctaxris-az/health`, `/_noctaxris-az/ready`, `/_noctaxris-az/version`, `/_noctaxris-az/ca.pem`
  (or `/_lab/health|ready|version|ca.pem` only when `NOCTAXRIS_AZ_STRIP_PRODUCT=1`; the inactive ops prefix is not registered for probes),
  anonymous `GET /metadata/endpoints`,
  Entra token/OIDC discovery/JWKS/instance discovery, `POST /device`,
  `/_noctaxris-az/oidc-lab/*` and `/_lab/oidc-lab/*` (intentional public WIF lab IdP, including unauthenticated
  `POST …/oidc-lab/token` assertion mint; preferred `issuer` is `/_lab/oidc-lab` when strip-product is on),
  and IMDS `/metadata/identity/oauth2/token`
  (IMDS still requires Metadata, a known identity, and a loopback/link-local peer
  or a peer in `NOCTAXRIS_AZ_IMDS_TRUSTED_CIDR` when that list is set;
  a CIDR that matches every address is rejected at startup;
  other RFC1918 peers are denied even when Host is the metadata address).
- Azure CLI and azure-core based SDKs require HTTPS for Bearer. Cleartext HTTP on `:4599` is not a supported client path when those tools must work.
- Host rewrite (`*.vault.azure.net`, `*.blob.core.windows.net`, `*.azconfig.io`, …) only remaps the path. Authn/authz still apply on the rewritten path (Shared Key account must match, SAS HMAC, or Bearer audience plus data-plane RBAC). The Host label wins over a conflicting lab path prefix so Host spoofing cannot switch vault/account. Loopback Host is never rewritten.
- ACR Registry `/v2/` and `/oauth2/token` skip the ARM Bearer envelope so handlers
  can return Docker `WWW-Authenticate`; registry auth + RBAC still apply.
  `/oauth2/token` mints `aud` `https://containerregistry.azure.net` only.
  `service` must be omitted or that registry name. A caller-supplied `service`
  cannot store an access token for Azure Resource Manager, Key Vault, Storage, or Graph.
  Password grants require admin user enabled and constant-time matches against the
  registry's derived admin passwords; admin tokens are bound to that registry and
  still subject to requested token scopes.
- Nested image pulls fail closed unless allowlisted (`NOCTAXRIS_AZ_IMAGE_PULL_ALLOWLIST`).

## Example root refusal

The pair shipped in `docker/.env.example` is refused when listen is non-loopback
(Compose container bind). Generate unique roots before `compose up`.
Well-known Azurite `devstoreaccount1` credentials are likewise refused on
non-loopback listen.

## Authorization

- Azure RBAC role assignments and custom role definitions are stored in SQLite.
- Deny by default.
- Group principal assignments expand `entra_group_members` (nested groups, depth 8).
- The authenticated root principal bypasses RBAC evaluation. This matches lab
  operator convenience in the AWS/GCP sibling products and is intentional.
  Documented here so operators do not treat root as a normal app registration.
- Built-in GUIDs include Owner, Contributor, Reader, Role Based Access Control
  Administrator, Storage Account Key Operator Service Role, Log Analytics
  Reader, Monitoring Reader, Log Analytics Data Reader, AcrPull, Container
  Registry Repository Reader / Catalog Lister, Storage Blob / Queue / Table
  Data Owner/Contributor/Reader (Azure published GUIDs), Event Hubs Data
  Sender / Receiver / Owner, Key Vault Secrets User / Officer / Administrator,
  Service Bus Data Owner / Sender / Receiver, App Configuration Data Owner /
  Reader, Cognitive OpenAI User, Cosmos Data Reader / Contributor, and AKS
  Cluster Admin / User credential roles.
  Contributor cannot mutate role assignments. Role Based Access Control
  Administrator grants role assignment write/delete plus control-plane read
  actions only (no data-plane actions or secrets). Storage Account Key Operator
  Service Role grants only storage account `listKeys` and `regenerateKey`.
  Reader is ARM read-only plus Resource Graph. Workspace KQL is Log Analytics
  Reader or Data Reader. Event Hubs AMQP send/receive requires the matching
  Event Hubs data roles (`send/action` / `receive/action`) plus a strict
  `https://eventhubs.azure.net` token audience, or a valid SAS rule unless
  namespace `disableLocalAuth=true`. Event Grid event-subscription list/get
  requires `Microsoft.EventGrid/eventSubscriptions/read` at the topic or RG
  scope; generic Reader wildcard and topic-only read grants do not cover the
  child extension resource. Event Grid topic `listKeys` requires
  `Microsoft.EventGrid/topics/listKeys/action` (Owner/Contributor) and Reader
  and Event Grid Data Sender are denied.
  AcrPull and Container Registry Repository Reader grant Registry V2 pull on
  `/v2/` and deny push; Container Registry Repository Catalog Lister grants
  catalog read only; AcrPull alone is denied catalog.
  Dedicated data-plane roles (Storage blob/queue/table, Key Vault, App Config,
  Cosmos, Service Bus HTTP, Event Hubs, Cognitive, Event Grid send) are
  isolated from Owner/Contributor.
- Custom role definitions are created and deleted through
  `Microsoft.Authorization/roleDefinitions` at subscription/provider scopes; list/get
  reads are also served at resource group and resource scopes with the same
  `Microsoft.Authorization/roleDefinitions/read` authorization check.
  The evaluator resolves role assignment ids by last path segment
  case-insensitively (full roleDefinitions paths or bare names/GUIDs) and
  matches custom `actions`/`notActions` and `dataActions`/`notDataActions`
  using case-insensitive `*` wildcards. NotAction/NotDataAction exclusions
  override allow patterns.
- Listing role assignments at a scope includes assignments at that scope and
  its descendants plus assignments inherited from ancestor scopes,
  deduplicated and ordered by id.

## Secrets at rest

- Master key file defaults to a sibling path outside the data root
  (`…/noctaxris-az-secrets/master.key`).
- ChaCha20-Poly1305 seals storage account keys, Key Vault secret/key material,
  and Service Bus / Event Hubs SAS keys.
- Compose mounts a dedicated secrets volume and runs the API with `read_only: true`
  when Compose is present.

## Container

- Distroless `nonroot` (UID 65532) when the image is built.
- No host `docker.sock`.
- Healthcheck uses the binary (`noctaxris-az healthcheck`), not curl.

## Vulnerability scan (govulncheck)

- CI installs `govulncheck` at a pinned module version (not `@latest`) and runs
  `go run ./scripts/govulncheck-ci`, which fails on any symbol-reachable finding
  whose OSV ID is not listed in `scripts/govulncheck-allowlist.txt`.
- Prefer toolchain and dependency upgrades over allowlisting. The allowlist is
  only for residuals with no module-path fix (documented when an ID is added).
- Nested compute uses `github.com/moby/moby/client` + `github.com/moby/moby/api`
  (via `client.New` with `WithHost` / `WithAPIVersionNegotiation` /
  `WithTLSClientConfig`). That replaces the frozen `github.com/docker/docker`
  module and clears Scout / Hub Security Insights Highs that pinned Fixed-N/A
  Engine CVEs on the old client module path. `scripts/govulncheck-allowlist.txt`
  is empty for those IDs; new app vulns still fail the job. Distroless OS
  (`gcr.io/distroless/static-debian12:nonroot`) remains a separate scan surface
  from nested `docker:*-dind`. Noctaxris-AZ does not call `CopyToContainer` /
  `CopyFromContainer`; nested one-shots (when the engine overlay is wired) use
  create/start/wait/logs only. AuthZ-plugin bypass findings do not apply to the
  packaged engine path (no AuthZ plugins). Residual is still the nested engine
  binary version and who can talk to it over TLS on the Compose network.
  Re-run `go run ./scripts/govulncheck-ci` after bumps; allowlist only residuals
  with no module-path fix.

- Go toolchain tracks a current patch (see `go.mod`); API image build stage uses
  a digest-pinned `golang` bookworm base matching that version.
