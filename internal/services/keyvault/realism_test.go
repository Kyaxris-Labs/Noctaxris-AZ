package keyvault_test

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
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/keyvault"
)

func TestKeyVaultDataPlaneRequiresAPIVersion(t *testing.T) {
	srv, _ := kvServer(t, "root-token")
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer root-token")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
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
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPut, "/keyvault/kv1/secrets/s1", `{"value":"v"}`},
		{http.MethodGet, "/keyvault/kv1/secrets/s1", ""},
		{http.MethodPut, "/keyvault/kv1/keys/k1", `{}`},
		{http.MethodGet, "/keyvault/kv1/keys/k1", ""},
		{http.MethodPut, "/keyvault/kv1/certificates/c1", `{"value":"-----BEGIN CERTIFICATE-----\nLAB\n-----END CERTIFICATE-----"}`},
		{http.MethodGet, "/keyvault/kv1/certificates/c1", ""},
		{http.MethodGet, "/secrets/s1", ""},
	} {
		code, doc := do(tc.method, tc.path, tc.body)
		if code != http.StatusBadRequest {
			t.Fatalf("%s %s missing api-version status=%d body=%v", tc.method, tc.path, code, doc)
		}
		errObj, _ := doc["error"].(map[string]any)
		if errObj["code"] != "BadParameter" || !strings.Contains(strings.ToLower(string(mustJSON(errObj["message"]))), "api-version") {
			t.Fatalf("%s %s error=%v", tc.method, tc.path, doc)
		}
	}
	// A valid version still works.
	if code, doc := do(http.MethodPut, "/keyvault/kv1/secrets/s1?api-version=2016-10-01", `{"value":"ok"}`); code != http.StatusOK || doc["value"] != "ok" {
		t.Fatalf("valid version put status=%d body=%v", code, doc)
	}
}

func TestKeyVaultPathStyleAndForwardedIDs(t *testing.T) {
	srv, _ := kvServer(t, "root-token")
	do := func(method, path, body string, headers map[string]string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer root-token")
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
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

	code, secret := do(http.MethodPut, "/keyvault/kv1/secrets/s1?api-version=7.4", `{"value":"v"}`, nil)
	if code != http.StatusOK {
		t.Fatalf("put secret status=%d body=%v", code, secret)
	}
	wantSecretPrefix := srv.URL + "/secrets/s1/"
	secretID, _ := secret["id"].(string)
	if !strings.HasPrefix(secretID, wantSecretPrefix) || strings.Contains(secretID, "/keyvault/") {
		t.Fatalf("host-root secret id=%q want prefix %q", secretID, wantSecretPrefix)
	}

	code, key := do(http.MethodPut, "/keyvault/kv1/keys/k1?api-version=7.4", `{}`, nil)
	if code != http.StatusOK {
		t.Fatalf("put key status=%d body=%v", code, key)
	}
	keyObj, _ := key["key"].(map[string]any)
	if kid, _ := keyObj["kid"].(string); !strings.HasPrefix(kid, srv.URL+"/keys/k1/") || strings.Contains(kid, "/keyvault/") {
		t.Fatalf("host-root kid=%q", kid)
	}

	code, cert := do(http.MethodPut, "/keyvault/kv1/certificates/c1?api-version=7.4",
		`{"value":"-----BEGIN CERTIFICATE-----\nLAB\n-----END CERTIFICATE-----","policy":{"key_props":{"exportable":false}}}`, nil)
	if code != http.StatusOK {
		t.Fatalf("put cert status=%d body=%v", code, cert)
	}
	for _, field := range []string{"id", "kid", "sid"} {
		val, _ := cert[field].(string)
		if !strings.HasPrefix(val, srv.URL+"/") || strings.Contains(val, "/keyvault/") {
			t.Fatalf("host-root cert %s=%q", field, val)
		}
	}

	code, list := do(http.MethodGet, "/keyvault/kv1/secrets?api-version=7.4", "", nil)
	if code != http.StatusOK {
		t.Fatalf("list secrets status=%d body=%v", code, list)
	}
	vals, _ := list["value"].([]any)
	if len(vals) != 1 {
		t.Fatalf("list secrets=%#v", list)
	}
	item, _ := vals[0].(map[string]any)
	if id, _ := item["id"].(string); !strings.HasPrefix(id, wantSecretPrefix) {
		t.Fatalf("listed secret id=%q", id)
	}

	fwd := map[string]string{
		"X-Forwarded-Proto": "https",
		"X-Forwarded-Host":  "vault.example.test:8443",
	}
	code, fwdSecret := do(http.MethodGet, "/keyvault/kv1/secrets/s1?api-version=7.4", "", fwd)
	if code != http.StatusOK {
		t.Fatalf("forwarded get status=%d body=%v", code, fwdSecret)
	}
	if id, _ := fwdSecret["id"].(string); !strings.HasPrefix(id, "https://vault.example.test:8443/secrets/s1/") || strings.Contains(id, "/keyvault/") {
		t.Fatalf("forwarded secret id=%q", id)
	}
	// Host-root route keeps the host-root id shape with forwarded headers and
	// the returned path is dereferenceable.
	code, fwdRoot := do(http.MethodGet, "/secrets/s1?api-version=7.4", "", fwd)
	if code != http.StatusOK {
		t.Fatalf("forwarded root get status=%d body=%v", code, fwdRoot)
	}
	if id, _ := fwdRoot["id"].(string); !strings.HasPrefix(id, "https://vault.example.test:8443/secrets/s1/") || strings.Contains(id, "/keyvault/") {
		t.Fatalf("forwarded root secret id=%q", id)
	}

	// Missing bearer challenge uses the forwarded origin, never internal 4599.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/keyvault/kv1/secrets/s1?api-version=7.4", nil)
	for k, v := range fwd {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("challenge status=%d", res.StatusCode)
	}
	wa := res.Header.Get("WWW-Authenticate")
	if !strings.Contains(wa, `authorization="https://vault.example.test:8443"`) ||
		!strings.Contains(wa, `resource="https://vault.azure.net"`) || strings.Contains(wa, "4599") {
		t.Fatalf("WWW-Authenticate=%q", wa)
	}
}

func TestKeyVaultWrongAudienceErrorMessageAndPrecedence(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if err := st.EnsureRoot(config.DefaultTenantID, config.DefaultSubscriptionID, "root"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertKeyVault("sub", "rg", "kv1", "eastus"); err != nil {
		t.Fatal(err)
	}
	es := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	graphTok, _, err := es.MintAccessToken("sp-graph", authn.AudienceGraph)
	if err != nil {
		t.Fatal(err)
	}
	armTok, _, err := es.MintAccessToken("sp-arm", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	h := &keyvault.Handler{
		Store: st,
		Auth:  &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token", Tokens: st, JWT: es},
		Authz: &authz.Evaluator{Assignments: st},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, tc := range []struct {
		name, token, path string
	}{
		{"graph token with api-version", graphTok, "/keyvault/kv1/secrets/missing?api-version=7.4"},
		{"arm token with api-version", armTok, "/keyvault/kv1/secrets/missing?api-version=7.4"},
		{"arm token missing api-version", armTok, "/keyvault/kv1/secrets/missing"},
		{"arm token host-root", armTok, "/secrets/missing?api-version=7.4"},
	} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+tc.path, nil)
		req.Header.Set("Authorization", "Bearer "+tc.token)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s status=%d body=%s", tc.name, res.StatusCode, raw)
		}
		var env map[string]any
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatal(err)
		}
		errObj, _ := env["error"].(map[string]any)
		if errObj["code"] != "InvalidAuthenticationTokenAudience" {
			t.Fatalf("%s code=%v body=%s", tc.name, errObj["code"], raw)
		}
		msg, _ := errObj["message"].(string)
		if !strings.Contains(msg, "audience") || !strings.Contains(msg, "vault.azure.net") || strings.Contains(msg, "AKV10000") {
			t.Fatalf("%s message=%q", tc.name, msg)
		}
		wa := res.Header.Get("WWW-Authenticate")
		if !strings.Contains(wa, `resource="https://vault.azure.net"`) || strings.Contains(wa, "4599") {
			t.Fatalf("%s challenge=%q", tc.name, wa)
		}
	}
}

func TestKeyVaultHostRootIDDereferencesAcrossMultipleVaults(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if err := st.EnsureRoot(config.DefaultTenantID, config.DefaultSubscriptionID, "root"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"kv1", "kv2"} {
		if err := st.UpsertKeyVault("sub", "rg", name, "eastus"); err != nil {
			t.Fatal(err)
		}
	}
	es := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	h := &keyvault.Handler{
		Store: st,
		Auth:  &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token", Tokens: st, JWT: es},
		Authz: &authz.Evaluator{Assignments: st},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	put, _ := http.NewRequest(http.MethodPut, srv.URL+"/keyvault/kv2/secrets/unique?api-version=7.4", strings.NewReader(`{"value":"v"}`))
	put.Header.Set("Authorization", "Bearer root-token")
	put.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(put)
	if err != nil {
		t.Fatal(err)
	}
	var created map[string]any
	_ = json.NewDecoder(res.Body).Decode(&created)
	res.Body.Close()
	id, _ := created["id"].(string)
	if !strings.HasPrefix(id, srv.URL+"/secrets/unique/") {
		t.Fatalf("id=%q want host-root id", id)
	}
	getReq, _ := http.NewRequest(http.MethodGet, id+"?api-version=7.4", nil)
	getReq.Header.Set("Authorization", "Bearer root-token")
	getRes, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal(err)
	}
	var fetched map[string]any
	_ = json.NewDecoder(getRes.Body).Decode(&fetched)
	getRes.Body.Close()
	if getRes.StatusCode != http.StatusOK || fetched["value"] != "v" {
		t.Fatalf("dereference id status=%d body=%v", getRes.StatusCode, fetched)
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}
