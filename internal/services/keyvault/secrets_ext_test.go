package keyvault_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/keyvault"
)

func kvServer(t *testing.T, rootToken string) (*httptest.Server, *keyvault.Handler) {
	t.Helper()
	st := openStore(t)
	t.Cleanup(func() { _ = st.Close() })
	if err := st.UpsertKeyVault("sub", "rg", "kv1", "eastus"); err != nil {
		t.Fatal(err)
	}
	h := &keyvault.Handler{
		Store: st,
		Auth:  &authn.Authenticator{RootClientID: "root", RootAccessToken: rootToken},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, h
}

func TestKeyVaultSecretListVersionsPagingAndStableMetadata(t *testing.T) {
	srv, _ := kvServer(t, "root-token")
	auth := func(req *http.Request) { req.Header.Set("Authorization", "Bearer root-token") }
	put := func(name, value string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPut, srv.URL+"/keyvault/kv1/secrets/"+name+"?api-version=7.4", strings.NewReader(`{"value":"`+value+`"}`))
		auth(req)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("put %s %d", name, res.StatusCode)
		}
	}
	put("s1", "one")
	put("s1", "two")
	put("s2", "three")

	// Latest and specific versions.
	get := func(path string) (int, map[string]any) {
		t.Helper()
		target := path
		if !strings.HasPrefix(path, "http://") && !strings.HasPrefix(path, "https://") {
			target = srv.URL + path
		}
		req, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		auth(req)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		return res.StatusCode, doc
	}
	code, latest := get("/keyvault/kv1/secrets/s1?api-version=7.4")
	if code != http.StatusOK || latest["value"] != "two" {
		t.Fatalf("latest %d %#v", code, latest)
	}
	firstID, _ := latest["id"].(string)
	if !strings.Contains(firstID, "/secrets/s1/") {
		t.Fatalf("id %q", firstID)
	}
	// Read twice and verify metadata is stable.
	_, again := get("/keyvault/kv1/secrets/s1?api-version=7.4")
	attrs1, _ := latest["attributes"].(map[string]any)
	attrs2, _ := again["attributes"].(map[string]any)
	if attrs1["created"] != attrs2["created"] || attrs1["updated"] != attrs2["updated"] {
		t.Fatalf("metadata not stable: %#v %#v", attrs1, attrs2)
	}
	// List versions yields both s1 versions and no value.
	code, versions := get("/keyvault/kv1/secrets/s1/versions?api-version=7.4")
	if code != http.StatusOK {
		t.Fatalf("versions %d", code)
	}
	vals, _ := versions["value"].([]any)
	if len(vals) != 2 {
		t.Fatalf("versions %#v", versions)
	}
	for _, raw := range vals {
		if _, hasValue := raw.(map[string]any)["value"]; hasValue {
			t.Fatalf("version metadata leaked value: %#v", raw)
		}
	}
	var firstVersion string
	firstItem, _ := vals[0].(map[string]any)
	if id, ok := firstItem["id"].(string); ok {
		parts := strings.Split(id, "/")
		firstVersion = parts[len(parts)-1]
	}
	code, old := get("/keyvault/kv1/secrets/s1/" + firstVersion + "?api-version=7.4")
	if code != http.StatusOK || old["value"] != "two" {
		t.Fatalf("explicit version %d %#v", code, old)
	}

	// List pagination maxresults=1.
	code, page1 := get("/keyvault/kv1/secrets?api-version=7.4&maxresults=1")
	if code != http.StatusOK {
		t.Fatalf("list %d", code)
	}
	if len(page1["value"].([]any)) != 1 || page1["nextLink"] == nil {
		t.Fatalf("page1 %#v", page1)
	}
	next, _ := page1["nextLink"].(string)
	code, page2 := get(next)
	if code != http.StatusOK || len(page2["value"].([]any)) != 1 {
		t.Fatalf("page2 %d %#v", code, page2)
	}

	// Invalid api-version returns KV BadParameter.
	code, bad := get("/keyvault/kv1/secrets/s1?api-version=1999-01-01")
	if code != http.StatusBadRequest {
		t.Fatalf("bad version %d %#v", code, bad)
	}
}

func TestKeyVaultHostRootRouteAndDeleteRecoverBackup(t *testing.T) {
	srv, _ := kvServer(t, "root-token")
	auth := func(req *http.Request) { req.Header.Set("Authorization", "Bearer root-token") }
	do := func(method, path, body string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		auth(req)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res.StatusCode, raw
	}
	if code, raw := do(http.MethodPut, "/keyvault/kv1/secrets/s1?api-version=7.4", `{"value":"hello","contentType":"text/plain"}`); code != http.StatusOK {
		t.Fatalf("put %d %s", code, raw)
	}
	// Host-root data plane route: no /keyvault/kv1 in the request path.
	code, raw := do(http.MethodGet, "/secrets/s1?api-version=7.4", "")
	if code != http.StatusOK {
		t.Fatalf("root route get %d %s", code, raw)
	}
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	id, _ := doc["id"].(string)
	if !strings.HasPrefix(id, srv.URL+"/secrets/s1/") || strings.Contains(id, "/keyvault/") {
		t.Fatalf("root route id %q", id)
	}
	// Require Key Vault shaped 401 with resource challenge instead of ARM envelope.
	unauth, _ := http.NewRequest(http.MethodGet, srv.URL+"/secrets/s1?api-version=7.4", nil)
	res, err := http.DefaultClient.Do(unauth)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(res.Header.Get("WWW-Authenticate"), `resource="https://vault.azure.net"`) {
		t.Fatalf("unauth root route %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}

	// Back up and restore.
	code, backupRaw := do(http.MethodPost, "/keyvault/kv1/secrets/s1/backup?api-version=7.4", "")
	if code != http.StatusOK {
		t.Fatalf("backup %d %s", code, backupRaw)
	}
	var backup struct {
		Value string `json:"value"`
	}
	_ = json.Unmarshal(backupRaw, &backup)
	if backup.Value == "" {
		t.Fatalf("empty backup %s", backupRaw)
	}
	code, restored := do(http.MethodPost, "/keyvault/kv1/secrets/restore?api-version=7.4", `{"value":"`+backup.Value+`"}`)
	if code != http.StatusOK || !strings.Contains(string(restored), `"value":"hello"`) {
		t.Fatalf("restore %d %s", code, restored)
	}
	// Delete, list deleted, recover, and purge path.
	if code, raw := do(http.MethodDelete, "/keyvault/kv1/secrets/s1?api-version=7.4", ""); code != http.StatusOK {
		t.Fatalf("delete %d %s", code, raw)
	}
	code, deleted := do(http.MethodGet, "/keyvault/kv1/deletedsecrets?api-version=7.4", "")
	if code != http.StatusOK || !strings.Contains(string(deleted), "s1") {
		t.Fatalf("deleted list %d %s", code, deleted)
	}
	if code, raw := do(http.MethodPost, "/keyvault/kv1/deletedsecrets/s1/recover?api-version=7.4", ""); code != http.StatusOK {
		t.Fatalf("recover %d %s", code, raw)
	}
	if code, _ := do(http.MethodGet, "/keyvault/kv1/secrets/s1?api-version=7.4", ""); code != http.StatusOK {
		t.Fatalf("get after recover %d", code)
	}
}
