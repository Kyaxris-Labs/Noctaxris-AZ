package server_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestLabControlsDisabledAreNotFound(t *testing.T) {
	srv, cfg := standaloneServer(t, false)
	h := srv.Handler()
	paths := []string{
		"/_noctaxris-az/lab/roleAssignmentAllowlist",
		"/_noctaxris-az/lab/eventgrid/heldEvents",
	}
	for _, path := range paths {
		for _, token := range []string{"", cfg.RootAccessToken} {
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
			if token != "" {
				req.Header.Set("Authorization", "Bearer "+token)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("%s token set=%v status=%d body=%s", path, token != "", rec.Code, rec.Body.String())
			}
		}
	}
}

func TestLabControlsRootOnly(t *testing.T) {
	srv, cfg, st := standaloneServerStore(t, true)
	h := srv.Handler()
	allowBody := `{"writerPrincipalId":"writer-1","resourceType":"Microsoft.KeyVault/vaults","allowedPrincipalIds":["user-1"]}`
	denied := postLab(t, h, "/_noctaxris-az/lab/roleAssignmentAllowlist", labAdminToken(t, h, cfg), allowBody)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("allowlist non-root status=%d body=%s", denied.Code, denied.Body.String())
	}
	ok := postLab(t, h, "/_noctaxris-az/lab/roleAssignmentAllowlist", cfg.RootAccessToken, allowBody)
	if ok.Code != http.StatusOK {
		t.Fatalf("allowlist status=%d body=%s", ok.Code, ok.Body.String())
	}
	allowed, restricted, err := st.RoleAssignmentAllowlist("writer-1", "Microsoft.KeyVault/vaults")
	if err != nil || !restricted || len(allowed) != 1 || allowed[0] != "user-1" {
		t.Fatalf("stored allowlist restricted=%v ids=%v err=%v", restricted, allowed, err)
	}
	cleared := postLab(t, h, "/_noctaxris-az/lab/roleAssignmentAllowlist", cfg.RootAccessToken, `{"writerPrincipalId":"writer-1","clear":true}`)
	if cleared.Code != http.StatusOK {
		t.Fatalf("clear status=%d body=%s", cleared.Code, cleared.Body.String())
	}
	if _, restricted, err := st.RoleAssignmentAllowlist("writer-1", "Microsoft.KeyVault/vaults"); err != nil || restricted {
		t.Fatalf("clear restricted=%v err=%v", restricted, err)
	}

	held := `{"topic":"orders","events":[{"eventType":"Contoso.Incident","subject":"a","data":{"marker":"held"}}]}`
	denied = postLab(t, h, "/_noctaxris-az/lab/eventgrid/heldEvents", labAdminToken(t, h, cfg), held)
	if denied.Code != http.StatusForbidden {
		t.Fatalf("held non-root status=%d body=%s", denied.Code, denied.Body.String())
	}
	ok = postLab(t, h, "/_noctaxris-az/lab/eventgrid/heldEvents", cfg.RootAccessToken, held)
	if ok.Code != http.StatusOK {
		t.Fatalf("held status=%d body=%s", ok.Code, ok.Body.String())
	}
	body, found, err := st.GetHeldEventGridEvents("orders")
	if err != nil || !found || !strings.Contains(body, "Contoso.Incident") {
		t.Fatalf("held body=%s found=%v err=%v", body, found, err)
	}
	bad := postLab(t, h, "/_noctaxris-az/lab/eventgrid/heldEvents", cfg.RootAccessToken, `{"topic":"orders","events":[{"subject":"a"}]}`)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("held missing type status=%d body=%s", bad.Code, bad.Body.String())
	}
}

func postLab(t *testing.T, h http.Handler, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
