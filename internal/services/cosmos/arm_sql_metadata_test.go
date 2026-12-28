package cosmos_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/cosmos"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
)

func TestCosmosARMSQLDatabaseAndContainerShapes(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if err := st.EnsureRoot(config.DefaultTenantID, config.DefaultSubscriptionID, "root"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.UpsertCosmosAccount("sub", "rg", "cdb", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCosmosDatabase("cdb", "db1"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCosmosContainer("cdb", "db1", "inventory", "/store_code"); err != nil {
		t.Fatal(err)
	}
	es := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-owner", Scope: "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.DocumentDB/databaseAccounts/cdb",
		RoleDefinitionID: authz.RoleOwner, PrincipalID: "sp-owner", PrincipalType: "ServicePrincipal",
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

	ownerTok, _, err := es.MintAccessToken("sp-owner", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	doGET := func(path string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+ownerTok)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}

	armDB := "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.DocumentDB/databaseAccounts/cdb/sqlDatabases/db1"
	code, body := doGET(armDB)
	if code != http.StatusOK {
		t.Fatalf("sql database show %d %v", code, body)
	}
	props, _ := body["properties"].(map[string]any)
	resource, _ := props["resource"].(map[string]any)
	if resource["id"] != "db1" || resource["_self"] != "dbs/db1/" {
		t.Fatalf("database resource %#v", resource)
	}

	armColl := armDB + "/containers/inventory"
	code, body = doGET(armColl)
	if code != http.StatusOK {
		t.Fatalf("sql container show %d %v", code, body)
	}
	props, _ = body["properties"].(map[string]any)
	resource, _ = props["resource"].(map[string]any)
	pk, _ := resource["partitionKey"].(map[string]any)
	paths, _ := pk["paths"].([]any)
	if len(paths) != 1 || paths[0] != "/store_code" || pk["kind"] != "Hash" {
		t.Fatalf("container partitionKey %#v", pk)
	}
	code, _ = doGET(armColl + "-missing")
	if code != http.StatusNotFound {
		t.Fatalf("missing container %d", code)
	}

	// Master-key point read and query work via the SDK wire path.
	_, _, _, acctKey, found, err := st.GetCosmosAccountByName("cdb")
	if err != nil || !found {
		t.Fatal(err)
	}
	date := "Mon, 28 Dec 2026 09:00:00 GMT"
	req := httptest.NewRequest(http.MethodPut,
		"/cosmos/cdb/dbs/db1/colls/inventory/docs/doc1", strings.NewReader(`{"id":"doc1","store_code":"ST-042","stock_ref":"REF"}`))
	req.Header.Set("x-ms-date", date)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-ms-documentdb-partitionkey", `["ST-042"]`)
	req.Header.Set("Authorization", cosmosMasterAuthHeader(t, acctKey, "PUT", "docs", "dbs/db1/colls/inventory/docs/doc1", date))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		b, _ := io.ReadAll(rec.Body)
		t.Fatalf("seed doc %d %s", rec.Code, b)
	}
	// Query POST with application/query+json signs the parent collection link.
	req = httptest.NewRequest(http.MethodPost, "/cosmos/cdb/dbs/db1/colls/inventory/docs/",
		strings.NewReader(`{"query":"SELECT * FROM c WHERE c.id = @id","parameters":[{"name":"@id","value":"doc1"}]}`))
	req.Header.Set("x-ms-date", date)
	req.Header.Set("Content-Type", "application/query+json")
	req.Header.Set("x-ms-documentdb-isquery", "true")
	req.Header.Set("Authorization", cosmosMasterAuthHeader(t, acctKey, "POST", "docs", "dbs/db1/colls/inventory", date))
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"stock_ref"`) {
		t.Fatalf("query %d %s", rec.Code, rec.Body.String())
	}
}
