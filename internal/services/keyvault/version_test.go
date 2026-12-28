package keyvault_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestKeyVaultDataPlaneAPIVersionCompatibility(t *testing.T) {
	srv, _ := kvServer(t, "root-token")
	auth := func(req *http.Request) { req.Header.Set("Authorization", "Bearer root-token") }
	do := func(method, path, body string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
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
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		return res.StatusCode, doc
	}

	versions := []string{"7.0", "7.1", "7.2", "7.3", "7.4", "7.5", "7.6", "2026-04-01", "2016-10-01"}
	for _, version := range versions {
		if code, doc := do(http.MethodPut, "/keyvault/kv1/secrets/s-"+strings.ReplaceAll(version, ".", "-")+"?api-version="+version, `{"value":"v"}`); code != http.StatusOK {
			t.Fatalf("secret put api-version=%s code=%d body=%v", version, code, doc)
		}
		if code, doc := do(http.MethodGet, "/keyvault/kv1/secrets/s-"+strings.ReplaceAll(version, ".", "-")+"?api-version="+version, ""); code != http.StatusOK || doc["value"] != "v" {
			t.Fatalf("secret get api-version=%s code=%d body=%v", version, code, doc)
		}
		if code, doc := do(http.MethodPut, "/keyvault/kv1/keys/k-"+strings.ReplaceAll(version, ".", "-")+"?api-version="+version, `{}`); code != http.StatusOK {
			t.Fatalf("key put api-version=%s code=%d body=%v", version, code, doc)
		}
		if code, doc := do(http.MethodGet, "/keyvault/kv1/keys/k-"+strings.ReplaceAll(version, ".", "-")+"?api-version="+version, ""); code != http.StatusOK {
			t.Fatalf("key get api-version=%s code=%d body=%v", version, code, doc)
		}
		if code, doc := do(http.MethodPut, "/keyvault/kv1/certificates/c-"+strings.ReplaceAll(version, ".", "-")+"?api-version="+version, `{"value":"-----BEGIN CERTIFICATE-----\nLAB\n-----END CERTIFICATE-----","policy":{"key_props":{"exportable":false}}}`); code != http.StatusOK {
			t.Fatalf("cert put api-version=%s code=%d body=%v", version, code, doc)
		}
		if code, doc := do(http.MethodGet, "/keyvault/kv1/certificates/c-"+strings.ReplaceAll(version, ".", "-")+"?api-version="+version, ""); code != http.StatusOK {
			t.Fatalf("cert get api-version=%s code=%d body=%v", version, code, doc)
		}
	}

	for _, version := range []string{"1999-01-01", "8.0", "7.7", "2026-05-01"} {
		for _, path := range []string{
			"/keyvault/kv1/secrets/s-7-4?api-version=" + version,
			"/keyvault/kv1/keys/k-7-4?api-version=" + version,
			"/keyvault/kv1/certificates/c-7-4?api-version=" + version,
		} {
			code, doc := do(http.MethodGet, path, "")
			if code != http.StatusBadRequest {
				t.Fatalf("invalid api-version=%s path=%s code=%d doc=%v", version, path, code, doc)
			}
			errObj, _ := doc["error"].(map[string]any)
			if errObj["code"] != "BadParameter" {
				t.Fatalf("invalid api-version=%s path=%s error=%v", version, path, doc)
			}
		}
	}

	// Key encrypt/decrypt also enforce the data-plane version allow-list.
	code, enc := do(http.MethodPost, "/keyvault/kv1/keys/k-2026-04-01/encrypt?api-version=2026-04-01", `{"alg":"RSA-OAEP","value":"aGVsbG8="}`)
	if code != http.StatusOK {
		t.Fatalf("encrypt 2026-04-01 code=%d body=%v", code, enc)
	}
	ct, _ := enc["value"].(string)
	if ct == "" {
		t.Fatalf("encrypt missing value: %v", enc)
	}
	code, dec := do(http.MethodPost, "/keyvault/kv1/keys/k-2026-04-01/decrypt?api-version=2026-04-01", `{"alg":"RSA-OAEP","value":"`+ct+`"}`)
	if code != http.StatusOK || dec["value"] != "aGVsbG8=" {
		t.Fatalf("decrypt 2026-04-01 code=%d body=%v", code, dec)
	}
	code, bad := do(http.MethodPost, "/keyvault/kv1/keys/k-2026-04-01/encrypt?api-version=2026-05-01", `{"alg":"RSA-OAEP","value":"aGVsbG8="}`)
	if code != http.StatusBadRequest {
		t.Fatalf("encrypt invalid version code=%d body=%v", code, bad)
	}
}
