# Authorization (RBAC)

Azure RBAC role assignments and role definitions lite on ARM scopes.

## Status

**lab.** Create, get, list, and delete role assignments. Create, get, list, and delete custom role definitions. The evaluator expands Entra group members and resolves stored built-in and custom role definitions with Azure-style case-insensitive wildcard matching.

## Wire protocol

| Method | Path |
|--------|------|
| `PUT` | `/{scope}/providers/Microsoft.Authorization/roleAssignments/{name}` |
| `GET` | `/{scope}/providers/Microsoft.Authorization/roleAssignments/{name}` |
| `DELETE` | `/{scope}/providers/Microsoft.Authorization/roleAssignments/{name}` |
| `GET` | `/{scope}/providers/Microsoft.Authorization/roleAssignments` |
| `GET` | `/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions` |
| `GET` | `/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}` |
| `PUT` | `/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}` |
| `DELETE` | `/subscriptions/{sub}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}` |
| `GET` | `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Authorization/roleDefinitions` |
| `GET` | `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}` |
| `GET` | `/subscriptions/{sub}/resourceGroups/{rg}/providers/{resourceProvider}/{resourceType}/{resourceName}/providers/Microsoft.Authorization/roleDefinitions` |
| `GET` | `/subscriptions/{sub}/resourceGroups/{rg}/providers/{resourceProvider}/{resourceType}/{resourceName}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}` |
| `GET` | `/providers/Microsoft.Authorization/roleDefinitions` |
| `GET` | `/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}` |
| `PUT` | `/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}` |
| `DELETE` | `/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}` |

`scope` is `/subscriptions/{sub}`, `/subscriptions/{sub}/resourceGroups/{rg}`, or a resource id such as `/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.KeyVault/vaults/{name}`. ARM scope matching is case-insensitive for subscription, resource group, and resource ids, so an uppercase RG path matches a lowercase stored assignment. Role definition list/get resolves at subscription, resource group, resource, and tenant scopes with the same built-in catalogue and stored custom roles; list responses use the requested scope in `id`, and path segments keep request casing with ARM `resourceGroups`/`Microsoft.Authorization`/`roleDefinitions` canonicalization applied by the server. Built-in role responses include realistic `properties.permissions` entries with `actions`, `notActions`, `dataActions`, and `notDataActions` arrays. `$filter` supports `roleName eq '...'` and `type eq '...'` (including combined filters and case-insensitive matching), which is what Azure CLI and Az PowerShell use to resolve role names at `--scope`/`-Scope`. `api-version` is required. Role definition reads authorize `Microsoft.Authorization/roleDefinitions/read` at the requested scope; writes and deletes authorize `Microsoft.Authorization/roleDefinitions/write` and `Microsoft.Authorization/roleDefinitions/delete`. Owner, Contributor, Reader, and Role Based Access Control Administrator can read role definitions at resource group and resource scopes (inherited from ancestor assignments in the normal RBAC scope chain).

Role assignment names must be GUIDs: a non-GUID `roleAssignmentName` returns HTTP 400 `InvalidRoleAssignmentName` on get/put/delete. When `principalId` resolves to a stored directory user, group, or application/service principal, `principalType` must match that object kind (`User`, `Group`, or `ServicePrincipal`); a mismatch returns HTTP 400 `InvalidPrincipalType`. Unknown synthetic principals keep the supplied/default `principalType`.

Custom role definition body:

```json
{
  "properties": {
    "roleName": "Example Reader",
    "description": "Read accounts and list keys",
    "type": "CustomRole",
    "permissions": [
      {
        "actions": ["Microsoft.DocumentDB/databaseAccounts/read"],
        "notActions": [],
        "dataActions": [],
        "notDataActions": []
      }
    ],
    "assignableScopes": ["/subscriptions/{sub}"]
  }
}
```

`PUT` returns HTTP 200 with the ARM resource (`id`, `name`, `type`, and `properties` containing `roleName`, `type`, `description`, `permissions`, and `assignableScopes`). Role definition ids normalize to the last path segment and match case-insensitively, so assignments may reference either `/providers/Microsoft.Authorization/roleDefinitions/{id}`, a subscription-scoped path, or the bare name/GUID. Role definition lists at subscription, resource group, resource, and tenant scopes include built-ins plus stored custom roles.

## Authz

- Bearer required. Token `aud` must be `https://management.azure.com` or `https://management.core.windows.net` (Graph `aud` is HTTP 403 `InvalidAuthenticationTokenAudience`). Root Bearer skips audience.
- Role assignment writes and deletes require Owner, Role Based Access Control Administrator (`f58310d9-a9f6-439a-9e8d-f62e7b41a168`), or root bypass. Contributor cannot mutate role assignments.
- Role definition writes and deletes require `Microsoft.Authorization/roleDefinitions/write` or `/delete` (Owner or root). Reader can read role definitions.
- A user in a group that holds Reader on a resource group is authorized as that member. A principal that is not a member is HTTP 403.
- `POST /_noctaxris-az/lab/subscriptions:seedStandalone` (flag `NOCTAXRIS_AZ_LAB_STANDALONE`, root bearer) writes one Owner assignment (`8e3af657-a8ff-443c-a75c-2fe8c4bcb635`) at `/subscriptions/{newId}` with principal type User. That grant does not extend to another subscription. Owner still does not grant blob data actions or Key Vault `getSecret`. The user has no directory role.
- `POST /_noctaxris-az/lab/roleAssignmentAllowlist` uses the same flag and root bearer. It is not a public path. `resourceType` must be `Microsoft.KeyVault/vaults` (it is the allowlist key for a writer's condition stand-in). After registration, that `writerPrincipalId` is constrained for role-assignment writes at any scope: `principalId` must be in `allowedPrincipalIds`, and when `allowedRoleDefinitionIds` is supplied (including an empty array), the requested `roleDefinitionId` last path segment must match one allowed role definition id case-insensitively. Omitted `allowedRoleDefinitionIds` leaves roles unrestricted; the response echoes the field only when provided. Deletes by a constrained writer are denied with HTTP 403 `AuthorizationFailed` when the stored assignment falls outside the allowed principal/role rules (HTTP 404 when the assignment is missing). Other callers, the root principal, and `{"clear":true}` are not limited; clearing resets both principal and role restrictions.

## Detailed actions

- Upsert role assignment with `roleDefinitionId` + `principalId`
- Delete a role assignment (HTTP 200 with the deleted body). Appends Activity Log `Microsoft.Authorization/roleAssignments/delete`
- List role assignments at a scope includes assignments at that scope and its descendants plus assignments inherited from ancestor scopes (for example a resource group or subscription assignment when listing a vault), deduplicated and ordered deterministically by id
- List/get built-in and custom role definitions; built-ins expose `properties.permissions` arrays with control-plane and data-plane actions; create/delete custom role definitions stored in SQLite
- Exact scope match for each ancestor in the ARM scope chain (case-insensitive; sibling resource group names do not share a prefix)
- Role definition IDs match built-in GUIDs or custom role names/GUIDs by last path segment (or full roleDefinitions path), case-insensitively. Display-name substrings such as `owner` are not Owner.
- Custom role permissions match control-plane actions against `actions`/`notActions` and data-plane actions against `dataActions`/`notDataActions`, using case-insensitive `*` wildcards (`*`, `*/read`, prefix/suffix patterns). Exclusions deny matching actions even when an allow pattern also matches.
- Group principal assignments expand `entra_group_members` (nested groups, depth cap 8)
- Deny by default for non-root principals without a grant

Built-in GUIDs the evaluator maps (full `/providers/Microsoft.Authorization/roleDefinitions/{guid}` or the guid alone):

| Role | GUID | Lab grant |
|------|------|-----------|
| Owner | `8e3af657-a8ff-443c-a75c-2fe8c4bcb635` | all control-plane actions |
| Contributor | `b24988ac-6180-42a0-ab88-20f7382dd24c` | all control-plane actions except roleAssignments mutate |
| Reader | `acdd72a7-3385-48ef-bd42-f606fba81ae7` | ARM `*/read` and Resource Graph read. Not workspace KQL. |
| Role Based Access Control Administrator | `f58310d9-a9f6-439a-9e8d-f62e7b41a168` | described as Manage user access to Azure resources; grants `Microsoft.Authorization/roleAssignments/write` and `/delete` plus control-plane read-like actions; no direct data-plane actions or secrets |
| Storage Account Key Operator Service Role | `81a9662b-bebf-436f-a333-f67b29880f12` | only `Microsoft.Storage/storageAccounts/listKeys/action` and `.../regenerateKey/action` (not account read, ListAccountSas, or write) |
| Log Analytics Reader | `73c42c96-874c-492b-b04d-ab87d138a893` (also `73c42c96-874c-492b-b04d-ab87d988a1e9`) | ARM `*/read` plus workspace `query/read` and `query/action` |
| Monitoring Reader | `43d0d8ad-25c7-4714-9337-8ba259a9fe05` | ARM `*/read`. Not workspace KQL. |
| Log Analytics Data Reader | `3b03c2da-16b3-4a49-8834-0f8130efdd3b` | workspace read/query only |
| AcrPull | `7f951dda-4ed3-4680-a7ca-43fe172d538d` | `Microsoft.ContainerRegistry/registries` read/pull. Registry V2 pull on `/v2/`; push denied |
| Container Registry Repository Reader | `b93aa761-3e63-49ed-ac28-beffa264f7ac` | Registry pull/read equivalent to AcrPull; push denied |
| Container Registry Repository Catalog Lister | `bfdb9389-c9a5-478a-bb2f-ba9ca092c3c7` | Catalog entry only; grants no action while no catalog route exists |
| Azure Event Hubs Data Owner | `f526a384-b230-433a-b45c-95f59c4a2dec` (alias `f526a384-b744-4348-a86b-d3d1f7ce3260`) | Event Hubs send/receive/read data plane (not ARM namespace write) |
| Azure Event Hubs Data Sender | `2b629674-e913-4c01-ae53-ef4638d8f975` | Event Hubs send data plane |
| Azure Event Hubs Data Receiver | `a638d3c7-ab3a-418d-83e6-5f17a39d4fde` (alias `a638d3c7-ad44-4d07-a2c2-6d98be95d4e5`) | Event Hubs receive data plane |
| Key Vault Secrets Officer | `b86a8fe4-44ce-4948-aee5-eccb2c155cd7` | Key Vault secrets get/set/delete/recover (not keys or certificates) |
| Key Vault Secrets User | `4633458b-17de-408a-b874-0445c86b69e6` | Key Vault secrets get |
| Key Vault Administrator | `00482a5a-887f-4fb3-b363-3b7fe8e74483` | Key Vault data-plane administration |

## Not implemented

- Deny assignments
- PIM eligible / active assignment schedules
- Conditional Access integration
- Container registry catalog route

## Emulator limits

- Built-in GUIDs listed above and stored custom role definitions. Unknown role definition IDs deny.
- Custom role definition PUT/DELETE remains subscription/tenant scoped; list/get works at subscription, resource group, resource, and tenant scopes.
- Root principal bypasses all RBAC checks (documented in security-defaults)

## Deferred depth

- Management group scoped assignments
- ABAC condition expressions beyond the lab allowlist stand-in
- Container registry catalog listing enforcement

## Verification / CLI smoke

```bash
TOKEN=$NOCTAXRIS_AZ_ROOT_ACCESS_TOKEN
SUB=$NOCTAXRIS_AZ_SUBSCRIPTION_ID
SCOPE="/subscriptions/$SUB"
BASE="${NOCTAXRIS_AZ_PUBLIC_URL:-https://127.0.0.1:4599}"
curl -s --cacert lab-ca.pem -H "Authorization: Bearer $TOKEN" \
  "$BASE$SCOPE/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01"
curl -s --cacert lab-ca.pem -H "Authorization: Bearer $TOKEN" \
  "$BASE$SCOPE/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01"
# Resource-group and vault scope name resolution used by Azure CLI role assignment create
az role assignment create --role "Key Vault Secrets User" \
  --scope "/subscriptions/$SUB/resourceGroups/rg1/providers/Microsoft.KeyVault/vaults/kv1" \
  --assignee-object-id <principal-id> --assignee-principal-type ServicePrincipal
```
