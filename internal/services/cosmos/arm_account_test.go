package cosmos_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/cosmos"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
)

func TestCosmosARMAccountShapeListAndBackupPolicy(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if err := st.EnsureRoot(config.DefaultTenantID, config.DefaultSubscriptionID, "root"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertCosmosAccount("sub", "rg1", "acct1", "eastus"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertCosmosAccount("sub", "rg2", "acct2", "westus"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertCosmosAccount("other", "rg1", "acct3", "eastus"); err != nil {
		t.Fatal(err)
	}
	es := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-reader-rg1", Scope: "/subscriptions/sub/resourceGroups/rg1",
		RoleDefinitionID: authz.RoleReader, PrincipalID: "reader", PrincipalType: "User",
	}); err != nil {
		t.Fatal(err)
	}
	h := &cosmos.Handler{
		Store: st,
		Auth:  &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-tok", Tokens: st, JWT: es},
		Authz: &authz.Evaluator{Assignments: st},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	readerTok, _, err := es.MintAccessToken("reader", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	doGET := func(path, bearer string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+bearer)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}

	base := "/subscriptions/sub/resourceGroups/rg1/providers/Microsoft.DocumentDB/databaseAccounts"
	code, acct := doGET(base+"/acct1", readerTok)
	if code != http.StatusOK {
		t.Fatalf("account get status=%d body=%#v", code, acct)
	}
	if acct["id"] != base+"/acct1" || acct["kind"] != "GlobalDocumentDB" || acct["location"] != "eastus" {
		t.Fatalf("account top-level=%#v", acct)
	}
	if _, ok := acct["tags"].(map[string]any); !ok {
		t.Fatalf("account tags=%#v", acct["tags"])
	}
	props, _ := acct["properties"].(map[string]any)
	if props["provisioningState"] != "Succeeded" || props["databaseAccountOfferType"] != "Standard" ||
		props["publicNetworkAccess"] != "Enabled" || props["documentEndpoint"] == "" {
		t.Fatalf("account properties=%#v", props)
	}
	backup, _ := props["backupPolicy"].(map[string]any)
	if backup["type"] != "Periodic" {
		t.Fatalf("backupPolicy=%#v", props["backupPolicy"])
	}
	periodic, _ := backup["periodicModeProperties"].(map[string]any)
	if periodic["backupIntervalInMinutes"] == nil || periodic["backupRetentionIntervalInHours"] == nil ||
		periodic["backupStorageRedundancy"] != "Geo" {
		t.Fatalf("periodicModeProperties=%#v", backup["periodicModeProperties"])
	}
	for _, key := range []string{"locations", "writeLocations", "readLocations"} {
		locs, _ := props[key].([]any)
		if len(locs) != 1 {
			t.Fatalf("%s=%#v", key, props[key])
		}
		loc, _ := locs[0].(map[string]any)
		if loc["locationName"] != "eastus" || loc["documentEndpoint"] == "" || loc["provisioningState"] != "Succeeded" {
			t.Fatalf("%s[0]=%#v", key, loc)
		}
		if loc["failoverPriority"] == nil || loc["id"] == nil {
			t.Fatalf("%s[0] missing failover/id: %#v", key, loc)
		}
	}
	failover, _ := props["failoverPolicies"].([]any)
	if len(failover) != 1 {
		t.Fatalf("failoverPolicies=%#v", props["failoverPolicies"])
	}

	code, list := doGET(base, readerTok)
	if code != http.StatusOK {
		t.Fatalf("rg list status=%d body=%#v", code, list)
	}
	vals, _ := list["value"].([]any)
	if len(vals) != 1 {
		t.Fatalf("rg list=%#v", list)
	}
	if item, _ := vals[0].(map[string]any); item["name"] != "acct1" {
		t.Fatalf("rg list item=%#v", vals[0])
	}

	// A Reader at the resource group cannot list the whole subscription.
	code, _ = doGET("/subscriptions/sub/providers/Microsoft.DocumentDB/databaseAccounts", readerTok)
	if code != http.StatusForbidden {
		t.Fatalf("subscription list with rg-scoped reader status=%d want 403", code)
	}

	// Subscription-level list requires subscription-scope read.
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-reader-sub", Scope: "/subscriptions/sub", RoleDefinitionID: authz.RoleReader, PrincipalID: "reader", PrincipalType: "User",
	}); err != nil {
		t.Fatal(err)
	}
	code, list = doGET("/subscriptions/sub/providers/Microsoft.DocumentDB/databaseAccounts", readerTok)
	if code != http.StatusOK {
		t.Fatalf("subscription list status=%d body=%#v", code, list)
	}
	vals, _ = list["value"].([]any)
	if len(vals) != 2 {
		t.Fatalf("subscription list want 2 accounts, got %#v", list)
	}
	code, _ = doGET("/subscriptions/sub/providers/Microsoft.DocumentDB/databaseAccounts?api-version=2024-05-15", readerTok)
	if code != http.StatusOK {
		t.Fatalf("subscription list with api-version status=%d", code)
	}
}
