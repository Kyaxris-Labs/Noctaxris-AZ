# Azure Container Registry

Status: **lab**

## Wire protocol

ARM control plane stays on the usual resource-group path. Registry V2 shares HTTP `:4599` (no second port, no nested engine).

| Method | Path |
|--------|------|
| `PUT` / `GET` / `DELETE` | `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ContainerRegistry/registries/{name}` |
| `GET` | `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ContainerRegistry/registries` |
| `POST` | `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ContainerRegistry/registries/{name}/listCredentials` |
| `GET` / `HEAD` | `/v2/` |
| `POST` | `/v2/{name}/blobs/uploads/` |
| `PUT` | `/v2/{name}/blobs/uploads/{uuid}?digest=sha256:...` |
| `HEAD` / `GET` | `/v2/{name}/blobs/{digest}` |
| `PUT` / `HEAD` / `GET` | `/v2/{name}/manifests/{reference}` |
| `GET` | `/acr/v1/_catalog`, `/acr/v1/{repo}/_tags`, `/acr/v1/{repo}/_tags/{tag}`, `/acr/v1/{repo}/_manifests`, `/acr/v1/{repo}/_manifests/{tagOrDigest}` |
| `GET` / `POST` | `/oauth2/token?service=&scope=` |

`{name}` may include `/` (nested repositories). Blob and manifest bodies live in SQLite (`acr_blobs`, `acr_uploads`, `acr_manifests`). There is no host `docker.sock` and no DinD daemon.

## Authz

Missing Bearer on `/v2/` and `/oauth2/token` is HTTP 401 with `WWW-Authenticate: Bearer realm="http://{host}/oauth2/token",service="containerregistry.azure.net"` and `Docker-Distribution-API-Version: registry/2.0`.

Authenticated callers:

| Caller | Pull (`GET`/`HEAD`, ping) | Push (`POST` uploads, `PUT` blob/manifest) |
|--------|---------------------------|--------------------------------------------|
| Root Bearer | yes | yes |
| AcrPull (`7f951dda-4ed3-4680-a7ca-43fe172d538d`) | yes (`registries/pull/read`, `registries/read`) | no |
| Reader (and other `*/read` roles) | no | no |
| Contributor / Owner | requires AcrPull or explicit pull/read for pull/ping; an AcrPull grant is the documented pull path | yes (`registries/push/write`, `registries/write`) |
| Container Registry Repository Catalog Lister | catalog only (`registries/catalog/read`), not pull | no |

ARM evaluation uses the registry resource id when an ARM row matches. Host resolution accepts `{name}.azurecr.io`, `{name}.containerregistry.azure.net`, and Azure CLI cloud-registration suffix hosts of the form `{name}.{ip}.nip.io:{port}` (also dashed IPv4 labels such as `{name}.127-0-0-1.nip.io`, plus `sslip.io` and `xip.io`). The same normalized registry name drives `/v2/` ping, OAuth exchange/token, catalog, tags, manifests, and blobs; `{name}` is resolved from the Host for all of them, including `/v2/` ping. Hostless or unrecognized pings are HTTP 403 and a staging/internal registry host remains isolated even when the release registry is authorized. Match order: registry Host, then the first repository path segment. PUT the ARM registry first if you want that scoped id. When no row matches, evaluation uses `/subscriptions/{id}` (`NOCTAXRIS_AZ_SUBSCRIPTION_ID` unless the handler overrides it). Graph `aud` is HTTP 403 `DENIED`. Directory ARM Bearer is accepted on V2 (same token as ARM CRUD).

`GET /oauth2/token` (and `POST`) is optional docker-login theatre. `service` must be omitted, `containerregistry.azure.net`, or `https://containerregistry.azure.net` (a trailing slash is accepted), or match the request registry host / the same resolved registry name under a recognized Host suffix. Any other `service` is HTTP 400 and does not mint. Unknown dynamic hosts and the internal loopback listener canonicalize to `containerregistry.azure.net` in signed OAuth claims instead of reflecting arbitrary Host headers; `WWW-Authenticate` challenges avoid the internal listener port. A valid root, ARM, or ACR Bearer (or Basic where the password is that token) returns `token` / `access_token` as an RS256 lab JWT whose `aud` is always `https://containerregistry.azure.net`. `/v2/` accepts that JWT. RBAC still runs on each V2 call; the JWT `scope` query string does not grant push.

`POST /oauth2/token` with `grant_type=password&username=...&password=...&service=...&scope=...` supports Azure CLI `--username/--password` admin flows. The username is the registry name and the password must match one of the registry's generated admin passwords; admin credentials only work when the registry ARM resource has `adminUserEnabled=true`. `POST .../registries/{name}/listCredentials` returns `{"username":..., "passwords":[{"name":"password","value":...},{"name":"password2","value":...}]}` for admin-enabled registries and fails closed when admin access is disabled. Resource and V2 metadata responses use the standard ACR shapes: single tag metadata wraps the object under `tag` (for `az acr manifest show-metadata` on a tag), single manifest metadata wraps it under `manifest` (digest reference), list responses use `tags`/`manifests` arrays, and manifest metadata includes `digest`, `imageSize`, `createdTime`, `lastUpdateTime`, `architecture`, `os`, `mediaType`, `configMediaType`, `tags`, `signed`, and `changeableAttributes` (architecture/os are read from the stored image config blob when available). Timestamps are stored when a manifest or blob is uploaded/seeded; legacy rows with empty timestamps fall back to the image config `created` time instead of the Unix epoch. `changeableAttributes` reflects the caller's effective permissions for the repository (`readEnabled`/`listEnabled` true after pull authorization; `writeEnabled`/`deleteEnabled` only when the caller has push/write capability or an admin/root token), so a pull-only token reports write/delete false. `signed` is derived from stored signature referrers (Notation/COSIGN-style signature artifacts whose subject digest matches the manifest) and is false when no signature artifact is stored.

`GET /v2/_catalog` and `GET /acr/v1/_catalog` require `Microsoft.ContainerRegistry/registries/catalog/read` (Container Registry Repository Catalog Lister or higher). AcrPull alone receives HTTP 403 `DENIED access denied`. Azure CLI `az acr repository list` can fall back to an interactive admin-credential prompt after that token-scope denial when the registry ARM resource is not in the current subscription; supply `--username`/`--password`, use a catalog-capable role, or call the catalog route directly. The catalog authorization gate is intentionally not weakened to silence that CLI fallback.

## Detailed actions

- ARM CRUD for `Microsoft.ContainerRegistry/registries` with JSON properties theatre, admin credential `listCredentials`, and admin password OAuth grant
- Monolithic blob upload (`POST` then `PUT ?digest=`) and manifest put/get by tag or digest
- Registry V1 metadata (`_tags`, `_manifests`) compatible with Azure CLI `az acr manifest show-metadata` / `list-metadata` and repository tag listing, with real stored/derived timestamps, per-caller `changeableAttributes`, and signature-referrer-derived `signed`
- Registry host normalization for `*.azurecr.io`/`*.containerregistry.azure.net` and Azure CLI challenge suffix hosts (`{name}.{ip}.nip.io:<port>`) across ping, OAuth, catalog, tags, manifests, and blobs
- AcrPull and Reader pull-only on V2 (Reader remains pull-only; pull-only metadata reports write/delete false)

## Not implemented

- Chunked `PATCH` blob uploads
- Nested engine image build or host Docker socket
- ACR credential regeneration (`regenerateCredential`) and non-admin token credentials

## CLI smoke

```bash
# Requires NOCTAXRIS_AZ root Bearer and running emulator on :4599
curl -H "Authorization: Bearer $ROOT_TOKEN" \
  -X PUT -d '{"location":"eastus"}' \
  "http://127.0.0.1:4599/subscriptions/$SUB/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/demo?api-version=2023-07-01"

curl -i http://127.0.0.1:4599/v2/
# 401 WWW-Authenticate Bearer realm=... service=containerregistry.azure.net

curl -H "Authorization: Bearer $ROOT_TOKEN" http://127.0.0.1:4599/v2/
# 200 {}

# With a logged-in Azure CLI profile and a cloud suffix pointing at the lab host:
az acr manifest show-metadata -r demo -n demo/app:latest -o json
az acr manifest list-metadata -r demo -n demo/app -o json
az acr credential show -n demo -o json   # when adminUserEnabled=true
az acr manifest show-metadata -r demo -n demo/app:latest --username demo --password <admin-password> -o json
```

## Deferred depth

Geo-replication, retention policies, and admin-user passwords stay out of this cut. Live `az acr` / `docker login` against a TLS login host is optional operator smoke.
