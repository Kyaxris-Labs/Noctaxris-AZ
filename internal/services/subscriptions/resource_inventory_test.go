package subscriptions_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/subscriptions"
)

func TestListSubscriptionResourcesPopulatedAndReaderAllowed(t *testing.T) {
	st := openStore(t)
	sub := config.DefaultSubscriptionID
	otherSub := "11111111-2222-3333-4444-555555555555"
	if err := st.UpsertResourceGroup(sub, "rg-a", "eastus"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertStorageAccount(sub, "rg-a", "sa1", "eastus", "127.0.0.1:4599"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertKeyVault(sub, "rg-a", "kv1", "westus"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEventHubsNamespace(sub, "rg-a", "eh1", "eastus"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertServiceBusNamespace(sub, "rg-a", "sb1", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEventGridTopic(sub, "rg-a", "eg1", "eastus"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertCosmosAccount(sub, "rg-a", "cos1", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertManagedIdentity(sub, "rg-a", "mi1", "eastus", "prin-mi1", "client-mi1"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertAppConfig(sub, "rg-a", "appc1", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertFunctionApp(sub, "rg-a", "fa1", "eastus", "ok"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProviderResource("Microsoft.ContainerRegistry/registries", sub, "rg-a", "acr1", "eastus", "{}"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertProviderResource("Microsoft.Compute/virtualMachines", sub, "rg-a", "vm1", "westus", "{}"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutSubscription(otherSub, "Other", "Enabled", config.DefaultTenantID); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertResourceGroup(otherSub, "rg-other", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertKeyVault(otherSub, "rg-other", "kv-other", "eastus"); err != nil {
		t.Fatal(err)
	}

	const readerID = "sp-sub-resource-reader"
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID:               "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleAssignments/ra-res-reader",
		Scope:            "/subscriptions/" + sub,
		RoleDefinitionID: authz.RoleReader,
		PrincipalID:      readerID,
		PrincipalType:    "ServicePrincipal",
	}); err != nil {
		t.Fatal(err)
	}

	svc := &subscriptions.Service{
		Store:          st,
		Authz:          &authz.Evaluator{Assignments: st},
		PrincipalFrom:  authn.PrincipalFromContext,
		SubscriptionID: sub,
		TenantID:       config.DefaultTenantID,
	}
	mux := http.NewServeMux()
	svc.Mount(mux)
	rootHandler := withAuth(st, mux)
	path := "/subscriptions/" + sub + "/resources?api-version=2022-12-01"

	rec := armGET(t, rootHandler, path)
	if rec.Code != http.StatusOK {
		t.Fatalf("root list resources %d body=%s", rec.Code, rec.Body.String())
	}
	var rootBody map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &rootBody); err != nil {
		t.Fatal(err)
	}
	rootValues, _ := rootBody["value"].([]any)
	byID := map[string]map[string]any{}
	for _, raw := range rootValues {
		m, _ := raw.(map[string]any)
		id, _ := m["id"].(string)
		if id == "" {
			t.Fatalf("resource missing id: %#v", m)
		}
		byID[id] = m
	}
	expected := []struct {
		typ, name, location string
	}{
		{"Microsoft.Storage/storageAccounts", "sa1", "eastus"},
		{"Microsoft.KeyVault/vaults", "kv1", "westus"},
		{"Microsoft.EventHub/namespaces", "eh1", "eastus"},
		{"Microsoft.ServiceBus/namespaces", "sb1", "eastus"},
		{"Microsoft.EventGrid/topics", "eg1", "eastus"},
		{"Microsoft.DocumentDB/databaseAccounts", "cos1", "eastus"},
		{"Microsoft.ManagedIdentity/userAssignedIdentities", "mi1", "eastus"},
		{"Microsoft.AppConfiguration/configurationStores", "appc1", "eastus"},
		{"Microsoft.Web/sites", "fa1", "eastus"},
		{"Microsoft.ContainerRegistry/registries", "acr1", "eastus"},
		{"Microsoft.Compute/virtualMachines", "vm1", "westus"},
	}
	for _, exp := range expected {
		id := "/subscriptions/" + sub + "/resourceGroups/rg-a/providers/" + exp.typ + "/" + exp.name
		item, ok := byID[id]
		if !ok {
			t.Fatalf("missing resource %s in %#v", id, rootBody)
		}
		if item["name"] != exp.name || item["type"] != exp.typ || item["location"] != exp.location {
			t.Fatalf("resource %s = %#v", id, item)
		}
	}
	rgID := "/subscriptions/" + sub + "/resourceGroups/rg-a"
	if rgItem, ok := byID[rgID]; !ok || rgItem["type"] != "Microsoft.Resources/resourceGroups" {
		t.Fatalf("resource group item missing: %#v", rootBody)
	}
	for id := range byID {
		if strings.Contains(id, otherSub) || strings.Contains(id, "kv-other") || strings.Contains(id, "rg-other") {
			t.Fatalf("cross-subscription resource leaked: %s", id)
		}
	}

	valuesFor := func(principalID string) (int, []any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req = req.WithContext(authn.WithPrincipal(req.Context(), authn.Principal{
			ID: principalID, Audiences: []string{authn.AudienceARM},
		}))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		vals, _ := body["value"].([]any)
		return rec.Code, vals
	}

	code, readerVals := valuesFor(readerID)
	if code != http.StatusOK {
		t.Fatalf("subscription reader list resources %d", code)
	}
	if len(readerVals) != len(rootValues) {
		t.Fatalf("reader saw %d resources, want %d", len(readerVals), len(rootValues))
	}
	foundVault := false
	for _, raw := range readerVals {
		m, _ := raw.(map[string]any)
		if m["name"] == "kv1" && m["type"] == "Microsoft.KeyVault/vaults" {
			foundVault = true
		}
	}
	if !foundVault {
		t.Fatalf("reader list missing vault: %#v", readerVals)
	}

	code, _ = valuesFor("sp-no-sub-read")
	if code != http.StatusForbidden {
		t.Fatalf("non-reader list resources %d", code)
	}
}
