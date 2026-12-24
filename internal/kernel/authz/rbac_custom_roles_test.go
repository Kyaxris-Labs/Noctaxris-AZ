package authz_test

import (
	"errors"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
)

type customRoleMemStore struct {
	memStore
	roles map[string]authz.CustomRoleDefinition
	err   error
}

func (c customRoleMemStore) GetCustomRoleDefinition(id string) (authz.CustomRoleDefinition, bool, error) {
	if c.err != nil {
		return authz.CustomRoleDefinition{}, false, c.err
	}
	key := authz.RoleDefinitionIDName(id)
	for name, role := range c.roles {
		if authz.RoleDefinitionIDName(name) == key {
			return role, true, nil
		}
	}
	return authz.CustomRoleDefinition{}, false, nil
}

func TestEvaluateCustomRoleWildcardsAndExclusions(t *testing.T) {
	scope := "/subscriptions/s/resourceGroups/rg"
	role := authz.CustomRoleDefinition{
		Name: "Custom_Storage_Operator",
		Permissions: []authz.Permission{{
			Actions: []string{
				"Microsoft.DocumentDB/databaseAccounts/read",
				"Microsoft.DocumentDB/databaseAccounts/listKeys/action",
				"Microsoft.Compute/*",
			},
			NotActions: []string{"Microsoft.Compute/virtualMachines/delete"},
			DataActions: []string{
				"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/*",
			},
			NotDataActions: []string{
				"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete",
			},
		}},
	}
	store := customRoleMemStore{
		memStore: memStore{byScope: map[string][]authz.Assignment{
			scope: {{
				PrincipalID:      "p",
				RoleDefinitionID: "/subscriptions/s/providers/Microsoft.Authorization/roleDefinitions/CUSTOM_STORAGE_OPERATOR",
				Scope:            scope,
			}},
		}},
		roles: map[string]authz.CustomRoleDefinition{"Custom_Storage_Operator": role},
	}
	ev := &authz.Evaluator{Assignments: store}

	allowed := []string{
		"Microsoft.DocumentDB/databaseAccounts/read",
		"Microsoft.DocumentDB/databaseAccounts/listKeys/action",
		"Microsoft.Compute/virtualMachines/write",
		"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
		"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
	}
	for _, act := range allowed {
		if ok, err := ev.Evaluate("p", false, act, scope); err != nil || !ok {
			t.Fatalf("custom role must allow %s: ok=%v err=%v", act, ok, err)
		}
	}
	denied := []string{
		"Microsoft.Compute/virtualMachines/delete",
		"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete",
		"Microsoft.Storage/storageAccounts/read",
		"Microsoft.Authorization/roleAssignments/write",
		"Microsoft.KeyVault/vaults/secrets/getSecret/action",
	}
	for _, act := range denied {
		if ok, err := ev.Evaluate("p", false, act, scope); err != nil || ok {
			t.Fatalf("custom role must deny %s: ok=%v err=%v", act, ok, err)
		}
	}
}

func TestEvaluateCustomRoleWildcardReadAndNotActions(t *testing.T) {
	scope := "/subscriptions/s"
	store := customRoleMemStore{
		memStore: memStore{byScope: map[string][]authz.Assignment{
			scope: {{
				PrincipalID:      "p",
				RoleDefinitionID: "read_everything",
				Scope:            scope,
			}},
		}},
		roles: map[string]authz.CustomRoleDefinition{
			"read_everything": {
				Name: "read_everything",
				Permissions: []authz.Permission{{
					Actions:    []string{"*/read"},
					NotActions: []string{"Microsoft.KeyVault/*"},
				}},
			},
		},
	}
	ev := &authz.Evaluator{Assignments: store}
	if ok, err := ev.Evaluate("p", false, "Microsoft.Storage/storageAccounts/read", scope); err != nil || !ok {
		t.Fatalf("wildcard */read: ok=%v err=%v", ok, err)
	}
	if ok, err := ev.Evaluate("p", false, "Microsoft.Storage/storageAccounts/write", scope); err != nil || ok {
		t.Fatalf("wildcard */read must not write: ok=%v err=%v", ok, err)
	}
	if ok, err := ev.Evaluate("p", false, "Microsoft.KeyVault/vaults/read", scope); err != nil || ok {
		t.Fatalf("notActions must exclude key vault: ok=%v err=%v", ok, err)
	}
	// Data-plane actions are not granted by a control-plane actions wildcard.
	if ok, err := ev.Evaluate("p", false, "Microsoft.KeyVault/vaults/secrets/getSecret/action", scope); err != nil || ok {
		t.Fatalf("actions must not grant data plane: ok=%v err=%v", ok, err)
	}
}

func TestEvaluateCustomRoleStarActionsDoNotGrantDataPlane(t *testing.T) {
	scope := "/subscriptions/s"
	store := customRoleMemStore{
		memStore: memStore{byScope: map[string][]authz.Assignment{
			scope: {{
				PrincipalID:      "p",
				RoleDefinitionID: "everything_control_plane",
				Scope:            scope,
			}},
		}},
		roles: map[string]authz.CustomRoleDefinition{
			"everything_control_plane": {
				Name: "everything_control_plane",
				Permissions: []authz.Permission{{
					Actions: []string{"*"},
				}},
			},
		},
	}
	ev := &authz.Evaluator{Assignments: store}
	if ok, err := ev.Evaluate("p", false, "Microsoft.Authorization/roleDefinitions/write", scope); err != nil || !ok {
		t.Fatalf("actions * must grant control plane: ok=%v err=%v", ok, err)
	}
	if ok, err := ev.Evaluate("p", false, "Microsoft.Storage/storageAccounts/listKeys/action", scope); err != nil || !ok {
		t.Fatalf("actions * must grant control-plane listKeys: ok=%v err=%v", ok, err)
	}
	for _, act := range []string{
		"Microsoft.KeyVault/vaults/secrets/getSecret/action",
		"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
		"Microsoft.EventHub/namespaces/eventhubs/send/action",
	} {
		if ok, err := ev.Evaluate("p", false, act, scope); err != nil || ok {
			t.Fatalf("actions * must not grant data plane %s: ok=%v err=%v", act, ok, err)
		}
	}
}

func TestEvaluateCustomRoleLookupError(t *testing.T) {
	scope := "/subscriptions/s"
	store := customRoleMemStore{
		memStore: memStore{byScope: map[string][]authz.Assignment{
			scope: {{PrincipalID: "p", RoleDefinitionID: "custom-role", Scope: scope}},
		}},
		err: errors.New("lookup failed"),
	}
	ev := &authz.Evaluator{Assignments: store}
	if _, err := ev.Evaluate("p", false, "Microsoft.Storage/storageAccounts/read", scope); err == nil {
		t.Fatal("expected custom role lookup error")
	}
}

func TestBuiltInRoleBasedAccessControlAdministrator(t *testing.T) {
	scope := "/subscriptions/s/resourceGroups/rg"
	store := memStore{byScope: map[string][]authz.Assignment{
		scope: {{PrincipalID: "p", RoleDefinitionID: authz.RoleRoleBasedAccessControlAdministrator, Scope: scope}},
	}}
	ev := &authz.Evaluator{Assignments: store}
	for _, act := range []string{
		"Microsoft.Authorization/roleAssignments/write",
		"Microsoft.Authorization/roleAssignments/delete",
		"Microsoft.Authorization/roleAssignments/read",
		"Microsoft.Authorization/roleDefinitions/read",
		"Microsoft.Storage/storageAccounts/read",
		"Microsoft.Resources/subscriptions/resourceGroups/read",
	} {
		if ok, err := ev.Evaluate("p", false, act, scope); err != nil || !ok {
			t.Fatalf("RBAC administrator must allow %s: ok=%v err=%v", act, ok, err)
		}
	}
	for _, act := range []string{
		"Microsoft.Authorization/roleDefinitions/write",
		"Microsoft.Authorization/roleDefinitions/delete",
		"Microsoft.Storage/storageAccounts/write",
		"Microsoft.Storage/storageAccounts/listKeys/action",
		"Microsoft.KeyVault/vaults/secrets/getSecret/action",
		"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
	} {
		if ok, err := ev.Evaluate("p", false, act, scope); err != nil || ok {
			t.Fatalf("RBAC administrator must deny %s: ok=%v err=%v", act, ok, err)
		}
	}
}

func TestBuiltInStorageAccountKeyOperator(t *testing.T) {
	scope := "/subscriptions/s/resourceGroups/rg"
	store := memStore{byScope: map[string][]authz.Assignment{
		scope: {{PrincipalID: "p", RoleDefinitionID: authz.RoleStorageAccountKeyOperator, Scope: scope}},
	}}
	ev := &authz.Evaluator{Assignments: store}
	if ok, err := ev.Evaluate("p", false, "Microsoft.Storage/storageAccounts/listKeys/action", scope); err != nil || !ok {
		t.Fatalf("key operator must listKeys: ok=%v err=%v", ok, err)
	}
	if ok, err := ev.Evaluate("p", false, "Microsoft.Storage/storageAccounts/regenerateKey/action", scope); err != nil || !ok {
		t.Fatalf("key operator must regenerateKey: ok=%v err=%v", ok, err)
	}
	for _, act := range []string{
		"Microsoft.Storage/storageAccounts/read",
		"Microsoft.Storage/storageAccounts/write",
		"Microsoft.Storage/storageAccounts/listAccountSas/action",
		"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
		"Microsoft.KeyVault/vaults/secrets/getSecret/action",
	} {
		if ok, err := ev.Evaluate("p", false, act, scope); err != nil || ok {
			t.Fatalf("key operator must deny %s: ok=%v err=%v", act, ok, err)
		}
	}
}

func TestBuiltInContainerRegistryRepositoryRoles(t *testing.T) {
	scope := "/subscriptions/s"
	store := memStore{byScope: map[string][]authz.Assignment{
		scope: {
			{PrincipalID: "repo-reader", RoleDefinitionID: authz.RoleContainerRegistryRepositoryReader, Scope: scope},
			{PrincipalID: "catalog", RoleDefinitionID: authz.RoleContainerRegistryRepositoryCatalogLister, Scope: scope},
		},
	}}
	ev := &authz.Evaluator{Assignments: store}
	if ok, err := ev.Evaluate("repo-reader", false, "Microsoft.ContainerRegistry/registries/pull/read", scope); err != nil || !ok {
		t.Fatalf("repository reader must pull: ok=%v err=%v", ok, err)
	}
	for _, act := range []string{
		"Microsoft.ContainerRegistry/registries/push/write",
		"Microsoft.ContainerRegistry/registries/write",
		"Microsoft.Storage/storageAccounts/read",
	} {
		if ok, err := ev.Evaluate("repo-reader", false, act, scope); err != nil || ok {
			t.Fatalf("repository reader must deny %s: ok=%v err=%v", act, ok, err)
		}
	}
	if ok, err := ev.Evaluate("catalog", false, "Microsoft.ContainerRegistry/registries/pull/read", scope); err != nil || ok {
		t.Fatalf("catalog lister grants nothing currently: ok=%v err=%v", ok, err)
	}
	found := false
	for _, role := range authz.BuiltInRoles() {
		if role.RoleName == "Container Registry Repository Catalog Lister" && authz.RoleDefinitionIDName(role.Name) == "bfdb9389-c9a5-478a-bb2f-ba9ca092c3c7" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("catalog lister missing from built-in roles catalog")
	}
}
