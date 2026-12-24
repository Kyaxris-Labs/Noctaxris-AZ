package cosmos_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/cosmos"
)

func cosmosDo(t *testing.T, client *http.Client, method, path, authHeader, authValue, body string) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if authHeader != "" {
		req.Header.Set(authHeader, authValue)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

func TestCosmosContainerMetadataAndPartitionKeyForms(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	h := &cosmos.Handler{
		Store: st,
		Auth:  &authn.Authenticator{RootClientID: "root", RootAccessToken: "tok"},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := srv.Client()
	bearer := func(method, path, body string) (int, []byte) {
		return cosmosDo(t, client, method, path, "Authorization", "Bearer tok", body)
	}

	arm := srv.URL + "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.DocumentDB/databaseAccounts/cdb"
	if code, body := bearer(http.MethodPut, arm, `{"location":"eastus"}`); code != http.StatusOK {
		t.Fatalf("put account %d %s", code, body)
	}
	_, _, _, key, ok, err := st.GetCosmosAccountByName("cdb")
	if err != nil || !ok || key == "" {
		t.Fatal(err)
	}
	if code, body := cosmosDo(t, client, http.MethodPut, srv.URL+"/cosmos/cdb/dbs/db1", "x-ms-cosmos-account-key", key, ""); code != http.StatusOK {
		t.Fatalf("put db %d %s", code, body)
	}

	cases := []struct {
		coll string
		body string
		want string
	}{
		{"c-object", `{"partitionKey":{"paths":["/tenantId"],"kind":"Hash","version":2}}`, "/tenantId"},
		{"c-default", `{}`, "/id"},
		{"c-string", `{"partitionKey":"/pk"}`, "/pk"},
		{"c-normalize", `{"partitionKey":{"paths":["tenantNoSlash"]}}`, "/tenantNoSlash"},
		{"c-empty-paths", `{"partitionKey":{"paths":[]}}`, "/id"},
	}
	for _, tc := range cases {
		code, body := bearer(http.MethodPut, srv.URL+"/cosmos/cdb/dbs/db1/colls/"+tc.coll, tc.body)
		if code != http.StatusOK {
			t.Fatalf("put coll %s %d %s", tc.coll, code, body)
		}
		code, body = bearer(http.MethodGet, srv.URL+"/cosmos/cdb/dbs/db1/colls/"+tc.coll, "")
		if code != http.StatusOK {
			t.Fatalf("get coll %s %d %s", tc.coll, code, body)
		}
		var resp struct {
			ID           string `json:"id"`
			PartitionKey struct {
				Paths   []string `json:"paths"`
				Kind    string   `json:"kind"`
				Version int      `json:"version"`
			} `json:"partitionKey"`
		}
		if err := json.Unmarshal(body, &resp); err != nil {
			t.Fatalf("decode coll %s: %v body=%s", tc.coll, err, body)
		}
		if resp.ID != tc.coll || len(resp.PartitionKey.Paths) != 1 || resp.PartitionKey.Paths[0] != tc.want ||
			resp.PartitionKey.Kind != "Hash" || resp.PartitionKey.Version != 2 {
			t.Fatalf("coll %s metadata %#v", tc.coll, resp)
		}
		stored, found, err := st.GetCosmosContainer("cdb", "db1", tc.coll)
		if err != nil || !found || stored != tc.want {
			t.Fatalf("store container %s = %q ok=%v err=%v", tc.coll, stored, found, err)
		}
	}

	if _, found, err := st.GetCosmosContainer("cdb", "db1", "missing"); err != nil || found {
		t.Fatalf("missing container ok=%v err=%v", found, err)
	}
	if code, body := bearer(http.MethodGet, srv.URL+"/cosmos/cdb/dbs/db1/colls/missing", ""); code != http.StatusNotFound {
		t.Fatalf("missing coll %d %s", code, body)
	}
	if code, body := cosmosDo(t, client, http.MethodGet, srv.URL+"/cosmos/cdb/dbs/db1/colls/c-object", "x-ms-cosmos-account-key", "wrong", ""); code != http.StatusUnauthorized {
		t.Fatalf("wrong key coll %d %s", code, body)
	}
}

func TestCosmosPointReadPartitionKeyHeaderAndDefault(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if _, err := st.UpsertCosmosAccount("sub", "rg", "cdb", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCosmosDatabase("cdb", "db1"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCosmosContainer("cdb", "db1", "c1", "/pk"); err != nil {
		t.Fatal(err)
	}
	_, _, _, key, ok, err := st.GetCosmosAccountByName("cdb")
	if err != nil || !ok {
		t.Fatal(err)
	}
	h := &cosmos.Handler{
		Store: st,
		Auth:  &authn.Authenticator{RootClientID: "root", RootAccessToken: "tok"},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := srv.Client()

	docsBase := srv.URL + "/cosmos/cdb/dbs/db1/colls/c1/docs/"
	putDoc := func(id, pkHeader, query, body string) {
		t.Helper()
		u := docsBase + id
		if query != "" {
			u += "?" + query
		}
		req, err := http.NewRequest(http.MethodPut, u, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("x-ms-cosmos-account-key", key)
		req.Header.Set("Content-Type", "application/json")
		if pkHeader != "" {
			req.Header.Set("x-ms-documentdb-partitionkey", pkHeader)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("put doc %s %d %s", id, res.StatusCode, b)
		}
	}
	putDoc("i1", `["p1"]`, "", `{"id":"i1","v":1}`)
	putDoc("i2", `["p2"]`, "", `{"id":"i2","v":2}`)
	putDoc("i3", "", "pk=q3", `{"id":"i3","v":3}`)
	putDoc("i4", "", "", `{"id":"i4","v":4}`)

	getDoc := func(id, header, query, authHeader, authValue string) (int, []byte) {
		t.Helper()
		u := docsBase + id
		if query != "" {
			u += "?" + query
		}
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		if authHeader != "" {
			req.Header.Set(authHeader, authValue)
		}
		if header != "" {
			req.Header.Set("x-ms-documentdb-partitionkey", header)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res.StatusCode, b
	}

	code, body := getDoc("i1", `["p1"]`, "", "x-ms-cosmos-account-key", key)
	if code != http.StatusOK || !strings.Contains(string(body), `"i1"`) {
		t.Fatalf("header array point read %d %s", code, body)
	}
	code, body = getDoc("i1", "p1", "", "x-ms-cosmos-account-key", key)
	if code != http.StatusOK || !strings.Contains(string(body), `"i1"`) {
		t.Fatalf("bare header point read %d %s", code, body)
	}
	code, body = getDoc("i1", "", "pk=p1", "Authorization", "Bearer tok")
	if code != http.StatusOK || !strings.Contains(string(body), `"i1"`) {
		t.Fatalf("pk query point read %d %s", code, body)
	}
	code, body = getDoc("i1", `["other"]`, "", "x-ms-cosmos-account-key", key)
	if code != http.StatusNotFound {
		t.Fatalf("wrong header pk %d %s", code, body)
	}
	code, body = getDoc("i1", "", "", "x-ms-cosmos-account-key", key)
	if code != http.StatusNotFound {
		t.Fatalf("default pk=id for stored p1 %d %s", code, body)
	}
	code, body = getDoc("i2", `["p2"]`, "", "Authorization", "Bearer tok")
	if code != http.StatusOK || !strings.Contains(string(body), `"i2"`) {
		t.Fatalf("bearer header point read %d %s", code, body)
	}
	code, body = getDoc("i3", `["q3"]`, "", "x-ms-cosmos-account-key", key)
	if code != http.StatusOK || !strings.Contains(string(body), `"i3"`) {
		t.Fatalf("header reads query-pk doc %d %s", code, body)
	}
	code, body = getDoc("i4", "", "", "x-ms-cosmos-account-key", key)
	if code != http.StatusOK || !strings.Contains(string(body), `"i4"`) {
		t.Fatalf("default pk=id point read %d %s", code, body)
	}

	code, body = cosmosDo(t, client, http.MethodGet,
		srv.URL+"/cosmos/cdb/dbs/db1/colls/c1/docs?query=SELECT%20*%20FROM%20c%20WHERE%20c.id%20=%20'i1'",
		"x-ms-cosmos-account-key", key, "")
	if code != http.StatusOK || !strings.Contains(string(body), `"i1"`) {
		t.Fatalf("id equality query %d %s", code, body)
	}
	code, body = cosmosDo(t, client, http.MethodGet, srv.URL+"/cosmos/cdb/dbs/db1/colls/c1/changefeed",
		"x-ms-cosmos-account-key", key, "")
	if code != http.StatusOK || !strings.Contains(string(body), `"i4"`) {
		t.Fatalf("change feed %d %s", code, body)
	}
}
