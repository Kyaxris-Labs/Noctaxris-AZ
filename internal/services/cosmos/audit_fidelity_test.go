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

func newCosmosTestServer(t *testing.T, h *cosmos.Handler) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func cosmosQueryPost(t *testing.T, srv *httptest.Server, account, db, coll, key, query string, params []map[string]any) []map[string]any {
	t.Helper()
	bodyObj := map[string]any{"query": query}
	if params != nil {
		bodyObj["parameters"] = params
	}
	body, _ := json.Marshal(bodyObj)
	date := "Mon, 28 Dec 2026 09:00:00 GMT"
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/cosmos/"+account+"/dbs/"+db+"/colls/"+coll+"/docs/", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/query+json")
	req.Header.Set("x-ms-documentdb-isquery", "true")
	req.Header.Set("x-ms-date", date)
	req.Header.Set("Authorization", cosmosMasterAuthHeader(t, key, "POST", "docs", "dbs/"+db+"/colls/"+coll, date))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("query %q status=%d body=%s", query, res.StatusCode, raw)
	}
	var out struct {
		Documents []json.RawMessage `json:"Documents"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode query response %q: %v body=%s", query, err, raw)
	}
	docs := make([]map[string]any, 0, len(out.Documents))
	for _, d := range out.Documents {
		var m map[string]any
		if err := json.Unmarshal(d, &m); err != nil {
			t.Fatalf("decode doc %s: %v", d, err)
		}
		docs = append(docs, m)
	}
	return docs
}

func TestCosmosSDKDiscoveryRoutes(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	key, err := st.UpsertCosmosAccount("sub", "rg", "cdb", "eastus")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCosmosDatabase("cdb", "db1"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCosmosDatabase("cdb", "db2"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCosmosContainer("cdb", "db1", "c1", "/store_code"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCosmosContainer("cdb", "db1", "c2", "/id"); err != nil {
		t.Fatal(err)
	}
	h := &cosmos.Handler{Store: st, Auth: &authn.Authenticator{RootClientID: "root", RootAccessToken: "tok"}}
	srv := newCosmosTestServer(t, h)
	date := "Mon, 28 Dec 2026 09:00:00 GMT"

	doGET := func(path, rt, link string) map[string]any {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("x-ms-date", date)
		req.Header.Set("Authorization", cosmosMasterAuthHeader(t, key, "GET", rt, link, date))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d body=%s", path, res.StatusCode, raw)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	for _, path := range []string{"/cosmos/cdb/dbs", "/cosmos/cdb/dbs/"} {
		out := doGET(path, "dbs", "")
		dbs, _ := out["Databases"].([]any)
		if len(dbs) != 2 || out["_rid"] == "" {
			t.Fatalf("GET %s databases=%#v full=%#v", path, dbs, out)
		}
		first, _ := dbs[0].(map[string]any)
		if first["id"] != "db1" || first["_self"] != "dbs/db1/" || first["_rid"] == "" || first["_etag"] == "" {
			t.Fatalf("database resource %#v", first)
		}
		if out["_count"] != float64(2) {
			t.Fatalf("_count=%#v", out["_count"])
		}
	}
	for _, path := range []string{"/cosmos/cdb/dbs/db1/colls", "/cosmos/cdb/dbs/db1/colls/"} {
		out := doGET(path, "colls", "dbs/db1")
		colls, _ := out["DocumentCollections"].([]any)
		if len(colls) != 2 || out["_rid"] == "" {
			t.Fatalf("GET %s colls=%#v full=%#v", path, colls, out)
		}
		first, _ := colls[0].(map[string]any)
		pk, _ := first["partitionKey"].(map[string]any)
		paths, _ := pk["paths"].([]any)
		if first["id"] != "c1" || first["_self"] != "dbs/db1/colls/c1/" || len(paths) != 1 || paths[0] != "/store_code" {
			t.Fatalf("container resource %#v", first)
		}
	}
	// Legacy account-key header continues to work for discovery routes.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/cosmos/cdb/dbs", nil)
	req.Header.Set("x-ms-cosmos-account-key", key)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("legacy key discovery %d", res.StatusCode)
	}
	// Missing database for list containers is 404.
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/cosmos/cdb/dbs/missing/colls", nil)
	req.Header.Set("x-ms-cosmos-account-key", key)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("missing db list containers %d", res.StatusCode)
	}
}

func TestCosmosQueryFiltersParamsAndAggregates(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	key, err := st.UpsertCosmosAccount("sub", "rg", "cdb", "eastus")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCosmosDatabase("cdb", "db1"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCosmosContainer("cdb", "db1", "c1", "/store_code"); err != nil {
		t.Fatal(err)
	}
	items := []struct {
		id, pk, body string
	}{
		{"d1", "ST-118", `{"id":"d1","store_code":"ST-118","status":"variance","amount":5}`},
		{"d2", "ST-118", `{"id":"d2","store_code":"ST-118","status":"ok","amount":10}`},
		{"d3", "ST-200", `{"id":"d3","store_code":"ST-200","status":"variance","amount":7}`},
	}
	for _, it := range items {
		if err := st.UpsertCosmosItem("cdb", "db1", "c1", it.id, it.pk, it.body); err != nil {
			t.Fatal(err)
		}
	}
	h := &cosmos.Handler{Store: st, Auth: &authn.Authenticator{RootClientID: "root", RootAccessToken: "tok"}}
	srv := newCosmosTestServer(t, h)

	all := cosmosQueryPost(t, srv, "cdb", "db1", "c1", key, "SELECT * FROM c", nil)
	if len(all) != 3 {
		t.Fatalf("SELECT * returned %d docs: %#v", len(all), all)
	}
	byStore := cosmosQueryPost(t, srv, "cdb", "db1", "c1", key, "SELECT * FROM c WHERE c.store_code = 'ST-118'", nil)
	if len(byStore) != 2 {
		t.Fatalf("store filter returned %d: %#v", len(byStore), byStore)
	}
	byStatus := cosmosQueryPost(t, srv, "cdb", "db1", "c1", key, "SELECT * FROM c WHERE c.status = 'variance'", nil)
	if len(byStatus) != 2 {
		t.Fatalf("status filter returned %d: %#v", len(byStatus), byStatus)
	}
	param := cosmosQueryPost(t, srv, "cdb", "db1", "c1", key,
		"SELECT * FROM c WHERE c.store_code = @code AND c.status = @status",
		[]map[string]any{{"name": "@code", "value": "ST-118"}, {"name": "@status", "value": "variance"}})
	if len(param) != 1 || param[0]["id"] != "d1" {
		t.Fatalf("parameter query returned %#v", param)
	}
	// Existing id equality query path over GET query parameter.
	date := "Mon, 28 Dec 2026 09:00:00 GMT"
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/cosmos/cdb/dbs/db1/colls/c1/docs?query="+
		strings.ReplaceAll("SELECT * FROM c WHERE c.id = 'd2'", " ", "%20"), nil)
	req.Header.Set("x-ms-date", date)
	req.Header.Set("Authorization", cosmosMasterAuthHeader(t, key, "GET", "docs", "dbs/db1/colls/c1", date))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"id":"d2"`) || strings.Contains(string(raw), `"id":"d1"`) {
		t.Fatalf("GET id query %d %s", res.StatusCode, raw)
	}

	scalar := cosmosQueryRaw(t, srv, "cdb", "db1", "c1", key, "SELECT VALUE COUNT(1) FROM c", nil)
	if len(scalar) != 1 || string(scalar[0]) != "3" {
		t.Fatalf("count scalar = %#v", scalar)
	}
	scalarFiltered := cosmosQueryRaw(t, srv, "cdb", "db1", "c1", key,
		"SELECT VALUE COUNT(1) FROM c WHERE c.status = 'variance'", nil)
	if len(scalarFiltered) != 1 || string(scalarFiltered[0]) != "2" {
		t.Fatalf("filtered count scalar = %#v", scalarFiltered)
	}
	proj := cosmosQueryPost(t, srv, "cdb", "db1", "c1", key, "SELECT c.id, c.status FROM c WHERE c.status = 'variance'", nil)
	if len(proj) != 2 || proj[0]["status"] != "variance" {
		t.Fatalf("projection query = %#v", proj)
	}
}

func cosmosQueryRaw(t *testing.T, srv *httptest.Server, account, db, coll, key, query string, params []map[string]any) []json.RawMessage {
	t.Helper()
	bodyObj := map[string]any{"query": query}
	if params != nil {
		bodyObj["parameters"] = params
	}
	body, _ := json.Marshal(bodyObj)
	date := "Mon, 28 Dec 2026 09:00:00 GMT"
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/cosmos/"+account+"/dbs/"+db+"/colls/"+coll+"/docs/", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/query+json")
	req.Header.Set("x-ms-documentdb-isquery", "true")
	req.Header.Set("x-ms-date", date)
	req.Header.Set("Authorization", cosmosMasterAuthHeader(t, key, "POST", "docs", "dbs/"+db+"/colls/"+coll, date))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("query %q status=%d body=%s", query, res.StatusCode, raw)
	}
	var out struct {
		Documents []json.RawMessage `json:"Documents"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode raw query: %v body=%s", err, raw)
	}
	return out.Documents
}

func TestCosmosDistinctKeysReadOnlyConnectionStringsAndAuth(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if err := st.EnsureRoot(config.DefaultTenantID, config.DefaultSubscriptionID, "root"); err != nil {
		t.Fatal(err)
	}
	primary, err := st.UpsertCosmosAccount("sub", "rg", "cdb", "eastus")
	if err != nil {
		t.Fatal(err)
	}
	es := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	h := &cosmos.Handler{
		Store: st,
		Auth:  &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-tok", Tokens: st, JWT: es},
		Authz: &authz.Evaluator{Assignments: st},
	}
	srv := newCosmosTestServer(t, h)
	base := srv.URL + "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.DocumentDB/databaseAccounts/cdb"

	do := func(method, url, token string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(method, url, nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return res.StatusCode, out
	}
	code, keys := do(http.MethodPost, base+"/listKeys", "root-tok")
	if code != http.StatusOK {
		t.Fatalf("listKeys %d %#v", code, keys)
	}
	p := keys["primaryMasterKey"].(string)
	s := keys["secondaryMasterKey"].(string)
	pr := keys["primaryReadonlyMasterKey"].(string)
	sr := keys["secondaryReadonlyMasterKey"].(string)
	if p != primary || p == "" || s == "" || pr == "" || sr == "" ||
		p == s || p == pr || p == sr || s == pr || s == sr || pr == sr {
		t.Fatalf("keys not distinct/stable: primary=%q secondary=%q read1=%q read2=%q", p, s, pr, sr)
	}
	// Updating the account preserves all keys.
	if _, err := st.UpsertCosmosAccount("sub", "rg", "cdb", "westus"); err != nil {
		t.Fatal(err)
	}
	_, keysAgain := do(http.MethodPost, base+"/listKeys", "root-tok")
	if keysAgain["primaryMasterKey"] != p || keysAgain["secondaryMasterKey"] != s ||
		keysAgain["primaryReadonlyMasterKey"] != pr || keysAgain["secondaryReadonlyMasterKey"] != sr {
		t.Fatalf("keys changed after update: %#v", keysAgain)
	}

	for _, path := range []string{"/readonlykeys", "/readonlyKeys", "/listReadOnlyKeys"} {
		code, ro := do(http.MethodGet, base+path, "root-tok")
		if code != http.StatusOK || ro["primaryReadonlyMasterKey"] != pr || ro["secondaryReadonlyMasterKey"] != sr {
			t.Fatalf("GET %s %d %#v", path, code, ro)
		}
		code, ro = do(http.MethodPost, base+path, "root-tok")
		if code != http.StatusOK || ro["primaryReadonlyMasterKey"] != pr || ro["secondaryReadonlyMasterKey"] != sr {
			t.Fatalf("POST %s %d %#v", path, code, ro)
		}
	}
	code, csDoc := do(http.MethodPost, base+"/listConnectionStrings", "root-tok")
	if code != http.StatusOK {
		t.Fatalf("listConnectionStrings %d %#v", code, csDoc)
	}
	items, _ := csDoc["connectionStrings"].([]any)
	if len(items) != 4 {
		t.Fatalf("connectionStrings len=%d %#v", len(items), csDoc)
	}
	seenKeys := map[string]bool{}
	for _, item := range items {
		m, _ := item.(map[string]any)
		cs, _ := m["connectionString"].(string)
		if !strings.Contains(cs, "AccountEndpoint="+srv.URL+"/cosmos/cdb/;") || !strings.HasPrefix(cs, "AccountEndpoint=") {
			t.Fatalf("connection string %#v", m)
		}
		for _, k := range []string{p, s, pr, sr} {
			if strings.Contains(cs, "AccountKey="+k+";") {
				seenKeys[k] = true
			}
		}
	}
	if len(seenKeys) != 4 {
		t.Fatalf("connection strings did not use all 4 keys: %#v", seenKeys)
	}
	code, csDoc2 := do(http.MethodGet, base+"/connectionStrings", "root-tok")
	if code != http.StatusOK || len(csDoc2["connectionStrings"].([]any)) != 4 {
		t.Fatalf("GET connectionStrings %d %#v", code, csDoc2)
	}

	// Secondary and read-only master keys authenticate standard HMAC data-plane calls.
	date := "Mon, 28 Dec 2026 09:00:00 GMT"
	for _, k := range []string{s, pr, sr} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/cosmos/cdb", nil)
		req.Header.Set("x-ms-date", date)
		req.Header.Set("Authorization", cosmosMasterAuthHeader(t, k, "GET", "databaseaccount", "", date))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("key %q account read %d %s", k[:6], res.StatusCode, raw)
		}
	}

	// Reader is denied all key material actions.
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-reader", Scope: "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.DocumentDB/databaseAccounts/cdb",
		RoleDefinitionID: authz.RoleReader, PrincipalID: "sp-reader", PrincipalType: "ServicePrincipal",
	}); err != nil {
		t.Fatal(err)
	}
	readerTok, _, err := es.MintAccessToken("sp-reader", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, "/listKeys"},
		{http.MethodGet, "/readonlykeys"},
		{http.MethodPost, "/readonlykeys"},
		{http.MethodPost, "/listConnectionStrings"},
	} {
		code, _ := do(tc.method, base+tc.path, readerTok)
		if code != http.StatusForbidden {
			t.Fatalf("reader %s %s status=%d want 403", tc.method, tc.path, code)
		}
	}
}
