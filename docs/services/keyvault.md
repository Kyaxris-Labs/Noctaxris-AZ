# Key Vault

ARM vault CRUD lite plus data-plane secrets and keys with sealed storage.

## Status

**lab.** Vault create/get; secret set/get/soft-delete/recover (immediate lab theatre); key create/get; certificates (public `cer`, exportable private key via the same-name secret); values sealed with master key.

## Wire protocol

| Method | Path |
|--------|------|
| `PUT`/`GET` | `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.KeyVault/vaults/{name}` |
| Data plane | `/keyvault/{name}/secrets/{secret}` , `/keyvault/{name}/keys/{key}` , `/keyvault/{name}/certificates/{cert}` |
| Soft-delete | `DELETE /keyvault/{name}/secrets/{secret}` ; `POST /keyvault/{name}/deletedsecrets/{secret}/recover` |

Bearer required on data plane (WWW-Authenticate on 401). Data plane resource / token `aud` is `https://vault.azure.net` (not ARM or Graph `aud`). A valid token minted for another audience returns HTTP 401 `InvalidAuthenticationTokenAudience` with the vault challenge and an audience error message, not the missing-Bearer `AKV10000` error.

Data-plane routes require `api-version` and accept `7.0`, `7.1`, `7.2`, `7.3`, `7.4`, `7.5`, `7.6`, `2016-10-01`, and `2026-04-01` (the default used by `azure-keyvault-secrets` 4.12). A missing or unsupported `api-version` returns HTTP 400 `BadParameter` on secret, key, and certificate routes, including certificate set and key encrypt/decrypt. The query parameter is required for both path-style `/keyvault/{name}/...` and host-root requests.

Secret, key, and certificate `id`/`kid`/`sid`/`recoveryId` values follow the route shape: path-style requests return `{scheme}://{host}/keyvault/{name}/...`, while host-root requests return `{scheme}://{host}/...`. `X-Forwarded-Proto` and `X-Forwarded-Host` take precedence when present, otherwise the request scheme and `Host` are used. `WWW-Authenticate` `authorization` uses the same request origin (or the configured `AuthorizationURL`), never an internal listener address.

## Authz

- ARM vault CRUD: token `aud` must be `https://management.azure.com` or `https://management.core.windows.net` (Graph `aud` is HTTP 403 `InvalidAuthenticationTokenAudience`). Root Bearer skips audience.
- Vault names are unique across subscriptions. Creating a vault whose name is already stored is HTTP 409. Putting the same vault again updates it. A data-plane name that matches more than one vault is HTTP 404.
- `Microsoft.KeyVault/vaults/read|write`
- Data plane: vault `aud` plus Azure RBAC on the vault scope. Key Vault Secrets User can get secrets; Secrets Officer covers secret set/delete/recover; keys and certificates require Key Vault Administrator (or root). Control-plane Owner / Contributor / Reader alone do not grant data-plane secret access. Root Bearer still succeeds.

## Detailed actions

- Create vault metadata
- Set/get secret versions (sealed)
- Soft-delete and recover secrets (timers are immediate in lab). Recover applies the same non-exportable certificate gate as GET secret.
- Create/get key material (sealed)
- PUT/GET certificates. GET certificate returns public `cer` only. When policy `key_props.exportable` (or `keyProperties.exportable`) is true, the private key is stored as the addressable secret of the same name (PKCS#8 PEM). GET secret and recover without an exportable policy are denied. The exported PEM can be registered with Graph `addKey` and used as `private_key_jwt`.

## Not implemented

- HSM, managed HSM
- Soft-delete retention timers / purge protection delays
- Access policies vs RBAC dual mode beyond lab Bearer
- Full Key Vault REST version matrix beyond the documented data-plane versions above

## Emulator limits

- Path-style vault prefix `/keyvault/{name}` plus host-root compatibility routes (not per-vault TLS hostnames)
- No real FIPS HSM

## Deferred depth

- Certificate issuance from a public CA and rotation
- Private endpoints / network ACLs theatre

## Verification / CLI smoke

```bash
TOKEN=$NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN
SUB=$NOCTAXRIS_AZ_SUBSCRIPTION_ID
curl -s -H "Authorization: Bearer $TOKEN" -X PUT \
  -H "Content-Type: application/json" \
  -d '{"location":"eastus","properties":{}}' \
  "http://127.0.0.1:4599/subscriptions/$SUB/resourcegroups/rg1/providers/Microsoft.KeyVault/vaults/kv1?api-version=2022-07-01"
curl -s -H "Authorization: Bearer $TOKEN" -X PUT \
  -H "Content-Type: application/json" \
  -d '{"value":"s3cret"}' \
  "http://127.0.0.1:4599/keyvault/kv1/secrets/demo?api-version=7.4"
```
