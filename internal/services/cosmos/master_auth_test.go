package cosmos_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/cosmos"
)

func cosmosMasterAuthHeader(t *testing.T, key, method, resourceType, resourceLink, date string) string {
	t.Helper()
	rawKey, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(method) + "\n" + strings.ToLower(resourceType) + "\n" + resourceLink + "\n" +
		strings.ToLower(date) + "\n\n"
	mac := hmac.New(sha256.New, rawKey)
	_, _ = mac.Write([]byte(text))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return url.PathEscape("type=master&ver=1.0&sig=" + sig)
}

func TestCosmosMasterKeyHmacAuth(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	key, err := st.UpsertCosmosAccount("sub", "rg", "cdb", "eastus")
	if err != nil {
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

	date := "Mon, 28 Dec 2026 09:00:00 GMT"

	// Database account read (SDK initialization): resource link empty.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/cosmos/cdb", nil)
	req.Header.Set("x-ms-date", date)
	req.Header.Set("Authorization", cosmosMasterAuthHeader(t, key, "GET", "databaseaccount", "", date))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 2048)
	n, _ := res.Body.Read(body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body[:n]), "writableLocations") {
		t.Fatalf("account read %d %s", res.StatusCode, body[:n])
	}

	// Create database: POST /dbs signs resource link empty.
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/cosmos/cdb/dbs", strings.NewReader(`{"id":"db1"}`))
	req.Header.Set("x-ms-date", date)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", cosmosMasterAuthHeader(t, key, "POST", "dbs", "", date))
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create database %d", res.StatusCode)
	}

	// Create container: POST /dbs/db1/colls/ signs parent database link.
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/cosmos/cdb/dbs/db1/colls/",
		strings.NewReader(`{"id":"c1","partitionKey":{"paths":["/pk"],"kind":"Hash","version":2}}`))
	req.Header.Set("x-ms-date", date)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", cosmosMasterAuthHeader(t, key, "POST", "colls", "dbs/db1", date))
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create container %d", res.StatusCode)
	}

	// Upsert item: POST /docs/ signs collection link.
	req, _ = http.NewRequest(http.MethodPost, srv.URL+"/cosmos/cdb/dbs/db1/colls/c1/docs/",
		strings.NewReader(`{"id":"i1","pk":"p1","v":1}`))
	req.Header.Set("x-ms-date", date)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("x-ms-documentdb-is-upsert", "True")
	req.Header.Set("Authorization", cosmosMasterAuthHeader(t, key, "POST", "docs", "dbs/db1/colls/c1", date))
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("upsert item %d", res.StatusCode)
	}

	// Point read: GET /docs/i1/ signs full document link and partition key header.
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/cosmos/cdb/dbs/db1/colls/c1/docs/i1/", nil)
	req.Header.Set("x-ms-date", date)
	req.Header.Set("x-ms-documentdb-partitionkey", `["p1"]`)
	req.Header.Set("Authorization", cosmosMasterAuthHeader(t, key, "GET", "docs", "dbs/db1/colls/c1/docs/i1", date))
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	n, _ = res.Body.Read(body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body[:n]), `"i1"`) {
		t.Fatalf("point read %d %s", res.StatusCode, body[:n])
	}

	// Wrong signature and unencoded missing type are rejected.
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/cosmos/cdb", nil)
	req.Header.Set("x-ms-date", date)
	req.Header.Set("Authorization", "type=master&ver=1.0&sig=AAAA")
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad master signature %d", res.StatusCode)
	}
	if !authn.LooksLikeCosmosMasterAuthorization("type%3Dmaster%26ver%3D1.0%26sig%3Dabc") {
		t.Fatal("encoded master header must be detected")
	}
	if _, ok := authn.ParseCosmosMasterAuthorization("type%3Dmaster%26ver%3D1.0%26sig%3Da%2Bb%3D"); !ok {
		t.Fatal("encoded master header must parse")
	}
}
