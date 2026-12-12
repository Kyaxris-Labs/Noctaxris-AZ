package authz_test

import (
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
)

func TestStorageDataRolesAndOwnerDenied(t *testing.T) {
	scope := "/subscriptions/s/resourceGroups/rg"
	store := memStore{byScope: map[string][]authz.Assignment{
		scope: {
			{PrincipalID: "owner", RoleDefinitionID: authz.RoleOwner, Scope: scope},
			{PrincipalID: "reader", RoleDefinitionID: authz.RoleReader, Scope: scope},
			{PrincipalID: "blob", RoleDefinitionID: authz.RoleStorageBlobDataContributor, Scope: scope},
			{PrincipalID: "bread", RoleDefinitionID: authz.RoleStorageBlobDataReader, Scope: scope},
			{PrincipalID: "table", RoleDefinitionID: authz.RoleStorageTableDataContributor, Scope: scope},
			{PrincipalID: "tread", RoleDefinitionID: authz.RoleStorageTableDataReader, Scope: scope},
		},
	}}
	ev := &authz.Evaluator{Assignments: store}
	blobRead := "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"
	blobWrite := "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write"
	tableRead := "Microsoft.Storage/storageAccounts/tableServices/tables/entities/read"
	tableWrite := "Microsoft.Storage/storageAccounts/tableServices/tables/entities/write"
	acctRead := "Microsoft.Storage/storageAccounts/read"
	listKeys := "Microsoft.Storage/storageAccounts/listKeys/action"
	kvGet := "Microsoft.KeyVault/vaults/secrets/getSecret/action"

	if ok, err := ev.Evaluate("owner", false, blobRead, scope); err != nil || ok {
		t.Fatal("Owner must not get blob data read")
	}
	if ok, err := ev.Evaluate("owner", false, kvGet, scope); err != nil || ok {
		t.Fatal("Owner must not get key vault secrets")
	}
	if ok, err := ev.Evaluate("owner", false, listKeys, scope); err != nil || !ok {
		t.Fatal("Owner must list storage account keys")
	}
	if ok, err := ev.Evaluate("reader", false, listKeys, scope); err != nil || ok {
		t.Fatal("Reader must not list storage account keys")
	}
	if ok, err := ev.Evaluate("reader", false, acctRead, scope); err != nil || !ok {
		t.Fatal("Reader must keep account read")
	}
	if ok, err := ev.Evaluate("owner", false, acctRead, scope); err != nil || !ok {
		t.Fatal("Owner must keep account read")
	}
	if ok, err := ev.Evaluate("blob", false, blobWrite, scope); err != nil || !ok {
		t.Fatal("Blob Data Contributor must write")
	}
	if ok, err := ev.Evaluate("bread", false, blobRead, scope); err != nil || !ok {
		t.Fatal("Blob Data Reader must read")
	}
	if ok, err := ev.Evaluate("bread", false, blobWrite, scope); err != nil || ok {
		t.Fatal("Blob Data Reader must not write")
	}
	if ok, err := ev.Evaluate("table", false, tableWrite, scope); err != nil || !ok {
		t.Fatal("Table Data Contributor must write")
	}
	if ok, err := ev.Evaluate("tread", false, tableRead, scope); err != nil || !ok {
		t.Fatal("Table Data Reader must read")
	}
	if ok, err := ev.Evaluate("tread", false, tableWrite, scope); err != nil || ok {
		t.Fatal("Table Data Reader must not write")
	}
}

func TestAcrPullDoesNotGrantRegistriesReadAlone(t *testing.T) {
	scope := "/subscriptions/s"
	store := memStore{byScope: map[string][]authz.Assignment{
		scope: {
			{PrincipalID: "pull", RoleDefinitionID: authz.RoleAcrPull, Scope: scope},
			{PrincipalID: "reader", RoleDefinitionID: authz.RoleReader, Scope: scope},
		},
	}}
	ev := &authz.Evaluator{Assignments: store}
	pull := "Microsoft.ContainerRegistry/registries/pull/read"
	regRead := "Microsoft.ContainerRegistry/registries/read"
	if ok, err := ev.Evaluate("pull", false, pull, scope); err != nil || !ok {
		t.Fatal("AcrPull must grant pull/read")
	}
	if ok, err := ev.Evaluate("pull", false, regRead, scope); err != nil || ok {
		t.Fatal("AcrPull must not grant ARM registries/read via pull helper")
	}
	if ok, err := ev.Evaluate("reader", false, regRead, scope); err != nil || !ok {
		t.Fatal("Reader must keep registries/read")
	}
	if ok, err := ev.Evaluate("reader", false, pull, scope); err != nil || ok {
		t.Fatal("Reader must not pull")
	}
}

func TestBlobReadAtAccountScopeIgnoresContainerAssignment(t *testing.T) {
	account := "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct"
	container := account + "/blobServices/default/containers/archive"
	blobRead := "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"
	role := authz.RoleStorageBlobDataReader
	principal := "blob-reader"

	childOnly := memStore{byScope: map[string][]authz.Assignment{
		container: {{PrincipalID: principal, RoleDefinitionID: role, Scope: container}},
	}}
	if ok, err := (&authz.Evaluator{Assignments: childOnly}).Evaluate(principal, false, blobRead, account); err != nil || ok {
		t.Fatalf("container assignment must not authorize account scope: ok=%v err=%v", ok, err)
	}

	accountOnly := memStore{byScope: map[string][]authz.Assignment{
		account: {{PrincipalID: principal, RoleDefinitionID: role, Scope: account}},
	}}
	if ok, err := (&authz.Evaluator{Assignments: accountOnly}).Evaluate(principal, false, blobRead, account); err != nil || !ok {
		t.Fatalf("account assignment must authorize account scope: ok=%v err=%v", ok, err)
	}
}

func TestListKeysAllowsContributorDeniesReaderAndBlobDataReader(t *testing.T) {
	scope := "/subscriptions/s/resourceGroups/rg"
	store := memStore{byScope: map[string][]authz.Assignment{
		scope: {
			{PrincipalID: "contrib", RoleDefinitionID: authz.RoleContributor, Scope: scope},
			{PrincipalID: "reader", RoleDefinitionID: authz.RoleReader, Scope: scope},
			{PrincipalID: "bread", RoleDefinitionID: authz.RoleStorageBlobDataReader, Scope: scope},
		},
	}}
	ev := &authz.Evaluator{Assignments: store}
	storageKeys := "Microsoft.Storage/storageAccounts/listKeys/action"
	cosmosKeys := "Microsoft.DocumentDB/databaseAccounts/listKeys/action"
	for _, act := range []string{storageKeys, cosmosKeys} {
		if ok, err := ev.Evaluate("contrib", false, act, scope); err != nil || !ok {
			t.Fatalf("Contributor must allow %s: ok=%v err=%v", act, ok, err)
		}
		if ok, err := ev.Evaluate("reader", false, act, scope); err != nil || ok {
			t.Fatalf("Reader must deny %s: ok=%v err=%v", act, ok, err)
		}
	}
	if ok, err := ev.Evaluate("bread", false, storageKeys, scope); err != nil || ok {
		t.Fatal("Storage Blob Data Reader must not list storage account keys")
	}
}
