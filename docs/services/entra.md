# Microsoft Entra ID

Lab Entra OIDC / OAuth2 and Microsoft Graph theatre on the shared HTTP listener (`:4599` by default). Optional cloud-hosts TLS is documented in [configuration.md](../configuration.md).

## Status

**lab.** v1 and v2 token endpoints on the configured tenant plus `common` and `organizations`; RS256 lab JWTs. User lists, directory role lists, and SOAP `ListUsers` require a directory role or the process root token. `GET /users/{id}` also allows the caller's own object id. Enabled Conditional Access policies run at token mint (`AADSTS53003`). Federated credentials honor Graph `claimsMatchingExpression` (`eq`, `matches`, `and`). Graph `addPassword` / `addKey` / `owners/$ref` require an application owner or Application Administrator, and Application Administrator assignments honor `directoryScopeId`. `client_credentials` needs a stored `client_secret`, a cert assertion, or a federated jwt-bearer assertion. jwt-bearer with `requested_token_use=on_behalf_of` exchanges a live ARM access token for `https://vault.azure.net` or `https://storage.azure.com` only. Entra on-behalf-of requires confidential-client authentication (`client_secret` or `client_assertion`) and an assertion `aud` equal to the middle-tier application client id. This grant does not perform that exchange. Tokens are lab-signed, not Microsoft-signed.

## Wire protocol

| Method | Path |
|--------|------|
| `GET` | `/{tenant}/v2.0/.well-known/openid-configuration` |
| `GET` | `/{tenant}/.well-known/openid-configuration` |
| `GET` | `/{tenant}/discovery/v2.0/keys` |
| `GET` | `/{tenant}/discovery/keys` |
| `GET` | `/{tenant}/discovery/instance` |
| `POST` | `/{tenant}/oauth2/v2.0/token` |
| `POST` | `/{tenant}/oauth2/token` |
| `POST` | `/{tenant}/oauth2/v2.0/devicecode` |
| `POST` | `/{tenant}/oauth2/devicecode` |
| `GET` | `/v1.0/` and `/beta/` Graph collections (users, groups, applications, servicePrincipals, devices, directoryRoles, organization, directoryObjects, roleManagement, conditionalAccess) |
| `GET` | `/v1.0/me`, `/v1.0/directoryObjects`, `/v1.0/directoryObjects/{id}` |
| `GET` | `/v1.0/applications/{id}/ownedObjects`, `passwordCredentials`, `keyCredentials` (same under `servicePrincipals/{id}`) |
| `POST` | `/v1.0/servicePrincipals` (create from existing `appId`; `/beta` too) |
| `POST` | `/v1.0/identity/conditionalAccess/policies` (create; list is GET on the same collection) |
| `POST` | `/v1.0/applications/{id}/addPassword`, `addKey`, `owners/$ref`, `federatedIdentityCredentials` |
| `GET` | `/{tenant}/users?api-version=1.6` (AAD Graph) |
| `POST` | `/provisioningwebservice.svc` (SOAP `ListUsers`) |
| `GET` | `/api/Users` (IAM portal lite) |
| `GET` | `/_noctaxris-az/oidc-lab/.well-known/openid-configuration` (also `/_lab/oidc-lab/...`) |
| `GET` | `/_noctaxris-az/oidc-lab/keys` (also `/_lab/oidc-lab/keys`) |
| `POST` | `/_noctaxris-az/oidc-lab/token` (also `/_lab/oidc-lab/token`) |

`{tenant}` is a literal path: `NOCTAXRIS_AZ_TENANT_ID`, `common`, or `organizations`. Handlers remap `common` / `organizations` to the lab tenant. Wildcards are not used; they collide with Graph `/v1.0/{path...}` in Go ServeMux.

Form body: `grant_type=client_credentials` or `password` (ROPC) or `refresh_token` or `urn:ietf:params:oauth:grant-type:device_code` or `urn:ietf:params:oauth:grant-type:jwt-bearer`. `client_credentials` requires `client_secret` (bcrypt-hashed against Graph `addPassword` rows; legacy SHA-256 hex still verifies) or a jwt-bearer `client_assertion`. `client_secret` and `client_id` may also arrive with HTTP Basic client authentication (`client_secret_basic`). Missing proof is HTTP 401 `invalid_client` (`AADSTS7000218`); a secret that does not match is `AADSTS7000215`. ROPC verifies `username` against a directory user and checks `password` against stored `password_hash` (bcrypt; legacy unsalted SHA-256 hex still verifies). Seeded `lab-admin@lab.local` / `lab-user@lab.local` use `LabAdmin!Pass1` / `LabUser!Pass1`; `NOCTAXRIS_AZ_DISABLE_DEFAULT_USERS=1` skips seeding them. Missing hash or mismatch is `invalid_grant` (`AADSTS50126`). Optional `scope` or `resource`; empty audience is not defaulted to ARM. `client_credentials` requires a non-empty supported lab resource audience (ARM, ARM legacy, Graph/AAD Graph and their app ids, Key Vault, Storage, Service Bus, Event Hubs, Event Grid, Cosmos, App Configuration, Cognitive, Communication, ACR); unknown or issuer-shaped audiences are HTTP 400 and do not mint. Scope parsing skips `openid`/`profile`/`email`/`offline_access`, takes the first resource scope, strips `/.default`, and drops a trailing slash. Refresh tokens store the original audience and the `client_id` that received them. A `refresh_token` grant requires `client_id` and rejects missing, mismatched, or legacy unbound bindings (`invalid_grant`) without minting; public clients refresh with the same `client_id` and no secret. `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer` with `requested_token_use=on_behalf_of` exchanges a delegated user `assertion` for `https://vault.azure.net` or `https://storage.azure.com`. An app-only/client-credentials assertion, refresh token, or Graph, Event Grid, vault, or storage token is not accepted (`invalid_grant`). `assertion` must be a live stored access token whose `aud` is `https://management.azure.com` or `https://management.core.windows.net`. `client_secret` and `client_assertion` are not required. Entra on-behalf-of requires one of those authenticators, and the assertion `aud` must be the middle-tier application client id. This grant does not perform that confidential-client exchange. Audience is `scope` when set, otherwise `resource`: trim, drop a trailing `/.default`, keep the first resource token, and drop a trailing slash. An empty audience is not defaulted to ARM. ARM, Microsoft Graph, Event Grid, and any other unsupported audience are HTTP 400 `invalid_grant` and do not mint. The new access token uses the assertion principal id and the response includes a refresh token bound to that audience and the request `client_id`. A later refresh keeps the stored audience and requires the same `client_id`. The same grant without `requested_token_use=on_behalf_of` is rejected. An empty, unknown, or expired `assertion` is HTTP 400 `invalid_grant`. Workload identity federation uses `client_credentials` plus `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer` and requires form `client_id`.

## Authz

Public: discovery, JWKS, instance discovery (`GET /{tenant}/discovery/instance`), token, device code, `POST /device` (device-code approval), lab OIDC issuer (including `POST /_noctaxris-az/oidc-lab/token` and `/_lab/oidc-lab/token`). Graph, AAD Graph, SOAP `POST /provisioningwebservice.svc`, and `/api/Users` require a Bearer principal. SOAP `ListUsers` is a directory read: the token `aud` must be Microsoft Graph (`https://graph.microsoft.com`) or Azure AD Graph (`https://graph.windows.net`), not ARM and not the token `iss`, and the caller must hold a directory role (see Directory reads). SOAP company information stays on that audience check. Graph handlers reject ARM and issuer audiences (HTTP 403 `InvalidAuthenticationToken`). ARM control-plane handlers reject Graph audiences (HTTP 403 `InvalidAuthenticationTokenAudience`). Key Vault data plane requires vault `aud` (`https://vault.azure.net`). Storage Shared Key/SAS, table/blob, and Event Hubs HTTP data plane do not require ARM `aud`. Hash lookup of a lab JWT still reads `aud` from the compact token; it does not skip claims. Root Bearer skips audience. Token errors use the OAuth JSON envelope (`error` / `error_description`). Graph errors use the Graph envelope.

Device code: `POST .../devicecode` returns `device_code` and `user_code`. Token exchange with that `device_code` returns `authorization_pending` until `POST /device` (`user_code`, `username`, `password`) approves a directory user. Exchange then mints for the approving principal.

`addPassword`, `addKey`, `owners/$ref`, Create FIC, and application `PATCH` / `DELETE` keep the Graph audience check, then allow the write when the caller is root, an owner of that application or service principal, or Application Administrator (directory role template `9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3`, seeded role id `99999999-9999-9999-9999-999999999999`). Unified role assignments with `directoryScopeId` `/` (or directory role membership with no scoped App Admin assignment) stay tenant-wide. `directoryScopeId` `/<application-object-id>` (or the client id) limits those writes to that application; other apps return Graph 403 `Authorization_RequestDenied`. Other principals get the same 403.

Directory mutators (`directoryRoles/.../members/$ref`, group members `$ref`, user/device/group `PATCH`, `POST /applications`, Conditional Access policy create) require Graph audience plus a matching directory role (Global Administrator and/or User Administrator / Application Administrator / Conditional Access Administrator as appropriate). Audience alone is not enough.

Player-facing directory names are neutral by default: organization display name `Contoso` (override with `NOCTAXRIS_AZ_ORGANIZATION`), verified domain `contoso.onmicrosoft.com` (derived from the organization name), seeded security group `Identity Administrators` with nested group `Operations`, and seeded application/service principal `Directory Portal`. The seeded development accounts keep their stable login UPNs (`lab-admin@lab.local` / `lab-user@lab.local`) when default users are enabled, with neutral display names. `GET /v1.0/me` requires delegated user context: a token whose principal id resolves to a directory user returns that user object; an application-only token returns HTTP 400 `Request_BadRequest` instead of an empty collection.

## Directory reads

Listing users, directory roles, group members, resource owners, directory objects, or role-management collections uses the same directory-role check as those writes, on `/v1.0` and `/beta`. The routes are `GET /users`, `GET /directoryObjects`, `GET /directoryObjects/{id}`, `GET /directoryRoles`, `GET /directoryRoles/{id}/members`, `GET /groups/{id}/members`, `GET /groups/{id}/owners`, `GET /applications/{id}/owners`, `GET /servicePrincipals/{id}/owners`, `GET /roleManagement/directory/roleDefinitions`, `GET /roleManagement/directory/roleAssignments`, `GET /roleManagement/directory/roleEligibilityScheduleInstances`, and `GET /policies/roleManagementPolicyAssignments`. AAD Graph `GET /{tenant}/users` and `GET /{tenant}/directoryRoles` (members are inline on the role objects), SOAP `ListUsers`, and `GET /api/Users` use that check too. `{tenant}` includes `common` and `organizations`. The caller must hold some directory role, or be the process root token (`IsRoot` only when the bearer token is the process root access token). A subscription Owner assignment is ARM RBAC and does not pass. An unauthorized `/directoryObjects` request returns HTTP 403 `Authorization_RequestDenied`, not an empty collection.

Application and service principal reads are narrower than a generic directory role. `GET /applications`, `GET /servicePrincipals`, `GET /applications/{id}`, `GET /applications/{id}/federatedIdentityCredentials`, `GET /applications/{id}/ownedObjects`, `GET /applications/{id}/passwordCredentials`, `GET /applications/{id}/keyCredentials`, `GET /servicePrincipals/{id}`, `GET /servicePrincipals/{id}/ownedObjects`, `GET /servicePrincipals/{id}/passwordCredentials`, `GET /servicePrincipals/{id}/keyCredentials`, and `GET /servicePrincipals/{id}/appRoleAssignedTo` require the process root token or a directory role that reads applications: Global Administrator, Application Administrator, Cloud Application Administrator, Global Reader, or Directory Readers. User Administrator and other directory roles do not pass. An application owner can read its own application item, its FIC list, its service principal, and its owned/credential collections; a service principal can read itself (by object id or `appId`). Ownership never grants collection listing. Application writes keep the owner/Application Administrator gate. `ownedObjects` resolves stored application/SP owners to their directory objects. `passwordCredentials` and `keyCredentials` return metadata only (`keyId`, displayName/hint/dates or type/usage) for credentials added via `addPassword`/`addKey`/`PATCH keyCredentials`; secret text and PEM/key material are never listed.

`GET /v1.0/users/{id}` and `GET /beta/users/{id}` return that user when `{id}` is the caller's own object id, even with no directory role. The handler trims the principal id and the path segment, requires both to be GUID-shaped (36 characters with hyphens in the UUID positions), and compares them case-insensitively. A user principal name is not an object id. Callers without a directory role receive HTTP 400 `Request_BadRequest` for a non-GUID id and HTTP 403 `Authorization_RequestDenied` for any other object id, including one that is not in the directory. A directory role holder or the process root token still receives HTTP 404 `Request_ResourceNotFound` when the id is missing. None of those cases returns HTTP 200 with an empty directory.

Self get uses the existing user object: `id`, `displayName`, `userPrincipalName`, `mail`, `department`, `jobTitle`, `accountEnabled`. Password hashes and password profiles are not included.

## Detailed actions

- Client credentials, ROPC with bcrypt (or legacy SHA-256) password check, refresh (SHA-256 hash of refresh token plus audience stored once), and device code with `POST /device` approval before exchange
- jwt-bearer `requested_token_use=on_behalf_of` mints only `https://vault.azure.net` or `https://storage.azure.com` from a live access token whose `aud` is `https://management.azure.com` or `https://management.core.windows.net`, plus a refresh token for that new audience. A Graph, Event Grid, vault, or storage assertion is `invalid_grant`. Other requested audiences, including an empty audience, are `invalid_grant`. Every `aud` value on the assertion must be `https://management.azure.com` or `https://management.core.windows.net`; a mixed audience does not pass. An empty `aud` does not default to ARM. Entra confidential-client on-behalf-of requires `client_secret` or `client_assertion` and an assertion `aud` equal to the middle-tier client id. This grant does not do that.
- Graph list pages include `@odata.context` and paginate with `@odata.nextLink`. When `NOCTAXRIS_AZ_PUBLIC_URL` is unset and cloud-hosts mode is off, both URLs use the request Host (`http` unless the request is TLS). An empty Host falls back to the configured public base. A set public URL and cloud-hosts mode stay pinned.
- Workload identity federation: lab OIDC issuer prints `/_noctaxris-az/oidc-lab` by default, or `/_lab/oidc-lab` when `NOCTAXRIS_AZ_STRIP_PRODUCT=1`. Both path prefixes are registered and public; jwt-bearer verify accepts either issuer. `POST …/oidc-lab/token` mints `id_token` and `access_token` (same JWT) signed with the lab OIDC key. Form `subject`/`sub` is required and preserved byte-for-byte; whitespace is not trimmed, so a trailing-space subject does not match a credential with the plain subject. `audience`/`aud`/`resource`/`scope` default to `api://AzureADTokenExchange` when omitted, and an explicit audience is preserved. That JWT is what jwt-bearer FIC verifies. `aud` on the FIC defaults to `api://AzureADTokenExchange`. Entra-issued JWTs are rejected as federated assertions. `urn:ietf:params:oauth:grant-type:jwt-bearer` with `requested_token_use=on_behalf_of` is the vault and storage exchange above. It is separate from workload identity federation and from Entra confidential-client on-behalf-of. Form `client_id` is required for federated match; matching uses the FIC whose application equals that `client_id`. A credential with empty `claimsMatchingExpression` still matches `issuer` + `subject` + audience. Lab OIDC issuer URLs require the same scheme, host, port, and lab path; trailing slash and default port normalize, but different hosts, ports, schemes, or the other lab path do not match. Other issuers stay exact strings. `NOCTAXRIS_AZ_LAB_OIDC_ISSUER` pins the lab issuer identity URL (for example `https://ci.northbeam.dev/_lab/oidc-lab`): discovery `issuer` and minted lab OIDC `iss` always use the pinned value, so a spoofed request Host cannot change them; discovered `token_endpoint` and `jwks_uri` stay on the request origin with the issuer path so local clients can reach them. When `NOCTAXRIS_AZ_PUBLIC_URL` is unset and cloud-hosts mode is off, discovery `issuer` and `token_endpoint`, and minted lab OIDC `iss`, use the request Host (`http` unless the request is TLS). An empty Host falls back to the configured public base. Set `NOCTAXRIS_AZ_PUBLIC_URL` or `NOCTAXRIS_AZ_LAB_OIDC_ISSUER` when clients reach a different public host than the stored credential issuer. When Graph stores `{ "value", "languageVersion" }` (FFL `languageVersion` 1), the lab matches issuer and audience and evaluates `claims['name'] eq '…'` / `matches 'glob'` with `*` / `?`, joined by `and`.
- Conditional Access: Graph list and POST `/identity/conditionalAccess/policies`. Enabled policies run at token mint. `conditions.applications.includeApplications` is compared to form `client_id` (`All` / `AllApplications` include every client). Omitting `client_id` does not bypass application-scoped policies. A policy that lists specific apps does not apply to other non-empty `client_id` values. `excludeApplications` wins. `conditions.userAgents.include` (string list) or a non-enum `conditions.clientAppTypes` entry is a User-Agent prefix; the header must match when the policy applies. Matching UA plus an included client succeeds. Wrong UA on an included client returns OAuth `invalid_grant` with `AADSTS53003` and `BlockedByConditionalAccess` in `error_description`. Disabled policies are skipped.
- Certificate assertion (`private_key_jwt`): `iss`/`sub` equal the app client id; `aud` is the token endpoint. Signatures accept `RS256` and `PS256` (MSAL.NET certificate credentials such as `Connect-AzAccount -CertificateThumbprint` / `-CertificatePath` sign with `PS256`); `alg=none`, HMAC, and unknown algorithms are rejected. Registered key PEMs may be a public key, a certificate, or an exported PKCS#8 private key (public key is derived).
- RS256 access_token claims: `tid`, `oid`, `sub`, `appid`, `azp`, `iss`, `aud`, `exp`, `ver`. For client credentials, `oid`/`sub` are the service principal object id when one exists; `appid`/`azp` stay the application (client) id. Empty `aud` is omitted rather than defaulted to ARM.
- Graph lists for organization, groups, applications, service principals, and devices stay on Graph audience. Application and service principal reads (including `ownedObjects`, `passwordCredentials`, and `keyCredentials`) require an application-capable directory role or item ownership (see Directory reads). User list, another user's object, directory role reads, directory object reads, group member lists, and owner lists require a directory role (see Directory reads)
- `POST /v1.0/servicePrincipals` creates a service principal from an existing application (`appId` in the body, or the application object id which is resolved to `appId`). HTTP 201. A second create for the same `appId` is 400 `Request_MultipleObjectsWithSameKeyValue`. Unknown `appId` is 400 `Request_BadRequest`. GET `/servicePrincipals/{id}` still accepts object id or `appId`.
- `addPassword` returns one-time `secretText` and `keyId`. `addKey` skips proof when the app or SP has no key credentials. After a key exists, proof is an RS256 or PS256 JWT verified against stored key PEMs: `aud` `00000002-0000-0000-c000-000000000000`, `iss` equal to the app or SP object id, plus `nbf`/`exp`. `DecodeJWTUnverified` is not enough. `PATCH /applications/{id}` with `keyCredentials` after a key exists requires that same proof and otherwise fails closed. Those writes, plus `owners/$ref`, require an application owner or Application Administrator (root Bearer still provisions; scoped App Admin cannot write apps outside `directoryScopeId`).
- `POST .../owners/$ref` and `POST .../members/$ref` (official Graph `$ref`). Application and service principal owners keep the App Admin / owner gate. Group owners require Global Administrator, Groups Administrator, or User Administrator (Application Administrator alone is not enough). `/applications/{id}` and `/servicePrincipals/{id}` take directory object id. Client id (`appId`) in that slot 404s. `POST /servicePrincipals/{appId}/owners/$ref` does not write application owners. `applications(appId='...')` remains the OData client-id form on GET.
- Unknown Graph POST under `/v1.0/{path...}` and `/beta/{path...}` returns 404 and does not substring-dispatch `addPassword`, `addKey`, `owners/$ref`, or `members/$ref`.
- Federated identity credentials create with HTTP 201; default audience `api://AzureADTokenExchange`. Graph accepts `claimsMatchingExpression` as `{ "value", "languageVersion" }`; `subject` may be empty when the expression is set.
- Known directory collections enforce the directory-role check; `directoryObjects` returns the stored users/groups/applications/service principals/devices, and `/me` returns HTTP 400 for application-only tokens. Other unknown Graph collection GETs return `200` and `"value": []`. Item GET by GUID returns Graph 404
- AAD Graph `api-version=1.6` tenantDetails stays on Graph audience. User and directoryRole lists, and SOAP `ListUsers`, require a directory role. SOAP company information stays on Graph audience
- Client-credentials token mint appends a row to Log Analytics table `AADServicePrincipalSignInLogs` on workspace `default` (`TimeGenerated`, `AppId`, `IPAddress`, `ResourceDisplayName`). Secrets are not stored. `TimeGenerated` follows the lab clock when freeze/set is on. See [monitor.md](monitor.md).

OIDC paths follow the Microsoft identity platform v1 and v2 layout. Literal tenant prefixes plus Graph `/v1.0` and `/beta` catch-alls avoid ServeMux conflicts with ARM `/subscriptions/...` and storage `/blob/...`.

## Not implemented

- Authorization code
- Entra confidential-client on-behalf-of (`client_secret` or `client_assertion`, assertion `aud` equal to the middle-tier client id), including any exchange whose audience is not `https://vault.azure.net` or `https://storage.azure.com`
- Microsoft-signed JWTs / real Microsoft identity platform
- MFA, device compliance, and PIM grant controls on Conditional Access

## Emulator limits

- Lab-signed JWTs only
- Tenant id defaults to `NOCTAXRIS_AZ_TENANT_ID`
- Device approval is form `POST /device` (no interactive browser UX)
- IAM portal is `GET /api/Users` only (no `/api/{path...}` catch-all)

## Deferred depth

- Broader Graph write coverage (PIM schedules, app role assignment writes)
- Conditional Access MFA, device compliance, and PIM
- Live Microsoft Graph SDK / AzureHound / `az` / `prowler` smokes (soft-skip when the binary is missing; not executed in this cut)

## Verification / CLI smoke

```bash
TENANT=${NOCTAXRIS_AZ_TENANT_ID:-00000000-0000-0000-0000-000000000001}
APP_OBJ=55555555-5555-5555-5555-555555555555
APP_ID=66666666-6666-6666-6666-666666666666
curl -fsS "http://127.0.0.1:4599/$TENANT/v2.0/.well-known/openid-configuration"
curl -fsS "http://127.0.0.1:4599/common/v2.0/.well-known/openid-configuration"
curl -fsS "http://127.0.0.1:4599/_noctaxris-az/oidc-lab/.well-known/openid-configuration"
# With NOCTAXRIS_AZ_STRIP_PRODUCT=1, prefer /_lab/oidc-lab (product path still serves the same document).
curl -s -X POST "http://127.0.0.1:4599/$TENANT/oauth2/v2.0/token" \
  -d "grant_type=client_credentials&client_id=$APP_ID&scope=https://graph.microsoft.com/.default"
# expect HTTP 401 invalid_client (AADSTS7000218) without client_secret or client_assertion
SECRET=$(curl -s -X POST "http://127.0.0.1:4599/v1.0/applications/$APP_OBJ/addPassword" \
  -H "Authorization: Bearer $NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"passwordCredential":{"displayName":"lab"}}' \
  | python -c "import sys,json; print(json.load(sys.stdin).get('secretText',''))")
TOKEN=$(curl -s -X POST "http://127.0.0.1:4599/$TENANT/oauth2/v2.0/token" \
  -d "grant_type=client_credentials&client_id=$APP_ID&client_secret=$SECRET&scope=https://graph.microsoft.com/.default" \
  | python -c "import sys,json; print(json.load(sys.stdin).get('access_token',''))")
curl -s -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:4599/v1.0/users"
# expect HTTP 403 Authorization_RequestDenied (Graph audience, no directory role)
curl -s -H "Authorization: Bearer $NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN" "http://127.0.0.1:4599/v1.0/users"
curl -s -H "Authorization: Bearer $NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN" \
  "http://127.0.0.1:4599/$TENANT/users?api-version=1.6"
curl -s -H "Authorization: Bearer $NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"appId\":\"$APP_ID\"}" \
  -X POST "http://127.0.0.1:4599/v1.0/servicePrincipals"
# seeded Directory Portal app already has a service principal; expect 400 Request_MultipleObjectsWithSameKeyValue
```

Soft-skip live Azure CLI / AzureHound / Microsoft Graph PowerShell / `prowler` runs when those tools are not installed. Those live runs are not executed in this cut. `az cloud register` and `Add-MgEnvironment` examples are in [configuration.md](../configuration.md) and the root README.
