# Managed Identity

User-assigned Managed Identity ARM lite plus IMDS token theatre on the lab listener.

## Status

**lab.** User-assigned identity CRUD/list; `GET /metadata/identity/oauth2/token` mints lab JWTs via Entra signing material.

## Wire protocol

| Surface | Path |
|---------|------|
| ARM identity | `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}` |
| List | `GET .../userAssignedIdentities` |
| IMDS theatre | `GET /metadata/identity/oauth2/token?api-version=...&resource=...&client_id=...` |

IMDS skips Bearer. `Metadata: true` (exact lowercase) is required, plus
`api-version` (>= `2018-02-01`) and `resource`. `client_id` / `object_id` must resolve to a
stored user-assigned or system-assigned identity (unknown ids are rejected). When omitted,
mint requires exactly one system-assigned identity.
Tokens are RS256 lab JWTs accepted as ARM Bearer. Response fields follow the
IMDS shape (`expires_in`/`expires_on`/`not_before` as strings).

Path is on the API listener. Mint allows a loopback or link-local peer. A peer inside
`NOCTAXRIS_AZ_IMDS_TRUSTED_CIDR` may mint too (comma-separated CIDRs; default empty).
A CIDR that matches every address is rejected at startup.
An address outside that list, including other RFC1918 peers, is denied even when `Host`
is `169.254.169.254` (or `metadata` / `metadata.azure.com`).
Empty `RemoteAddr` fails closed. Other remote addresses receive HTTP 403.

## Authz / authn

- ARM routes: Bearer + RBAC (`Microsoft.ManagedIdentity/...`)
- IMDS: no Bearer; Metadata header; known identity; loopback, link-local, or trusted-CIDR peer

## Detailed actions

- Create / get / delete / list user-assigned identities. Create stores `properties.principalId` and `properties.clientId` when both are valid UUIDs. Omitted values are generated. A later put keeps the stored pair.
- Mint access token for a `resource` audience for a resolved managed identity
- IMDS mint appends a row to Log Analytics table `AADManagedIdentitySignInLogs` on workspace `default` (no secrets). `TimeGenerated` follows the lab clock when freeze/set is on. `expires_on` / `not_before` stay wall clock.

## Not implemented

- System-assigned identities on compute resources
- Federated identity credentials / workload identity federation
- Real host IMDS binding to `169.254.169.254`

## Emulator limits

- IMDS shares the ARM HTTP port; mint is limited to loopback / link-local peers (plus `NOCTAXRIS_AZ_IMDS_TRUSTED_CIDR` when set) and known identities
- Soft-delete / recover not applicable

## Deferred depth

- Attach identities to VMs / Function Apps / Container Apps when those surfaces deepen

## Verification / CLI smoke

```bash
curl -H "Authorization: Bearer $ROOT_TOKEN" -X PUT \
  "http://127.0.0.1:4599/subscriptions/$SUB/resourceGroups/rg1/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id1?api-version=2023-01-31" \
  -d '{"location":"eastus"}'
curl -H "Metadata: true" \
  "http://127.0.0.1:4599/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/"
```
