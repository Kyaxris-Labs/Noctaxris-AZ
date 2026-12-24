package server_test

import (
	"encoding/json"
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

func TestLabControlsRoleAssignmentAllowlistRoles(t *testing.T) {
	srv, cfg, st := standaloneServerStore(t, true)
	h := srv.Handler()
	roleID := "/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6"
	allowBody := `{"writerPrincipalId":"writer-1","resourceType":"Microsoft.KeyVault/vaults","allowedPrincipalIds":["user-1"],"allowedRoleDefinitionIds":["` + roleID + `"]}`
	ok := postLab(t, h, "/_noctaxris-az/lab/roleAssignmentAllowlist", cfg.RootAccessToken, allowBody)
	if ok.Code != http.StatusOK {
		t.Fatalf("role allowlist status=%d body=%s", ok.Code, ok.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(ok.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	echoed, _ := resp["allowedRoleDefinitionIds"].([]any)
	if len(echoed) != 1 || echoed[0] != roleID {
		t.Fatalf("response role echo = %#v", resp)
	}
	principals, roles, restricted, err := st.RoleAssignmentAllowlistWithRoles("writer-1", "Microsoft.KeyVault/vaults")
	if err != nil || !restricted || len(principals) != 1 || principals[0] != "user-1" {
		t.Fatalf("stored principals=%v restricted=%v err=%v", principals, restricted, err)
	}
	if roles == nil || len(roles) != 1 || roles[0] != roleID {
		t.Fatalf("stored roles=%#v", roles)
	}

	// Omitted allowedRoleDefinitionIds leaves role restriction inactive.
	noRolesBody := `{"writerPrincipalId":"writer-2","resourceType":"Microsoft.KeyVault/vaults","allowedPrincipalIds":["user-1"]}`
	noRoles := postLab(t, h, "/_noctaxris-az/lab/roleAssignmentAllowlist", cfg.RootAccessToken, noRolesBody)
	if noRoles.Code != http.StatusOK {
		t.Fatalf("no role allowlist status=%d body=%s", noRoles.Code, noRoles.Body.String())
	}
	var noRolesResp map[string]any
	if err := json.Unmarshal(noRoles.Body.Bytes(), &noRolesResp); err != nil {
		t.Fatal(err)
	}
	if _, present := noRolesResp["allowedRoleDefinitionIds"]; present {
		t.Fatalf("omitted roles must not be echoed: %#v", noRolesResp)
	}
	if _, roles, restricted, err := st.RoleAssignmentAllowlistWithRoles("writer-2", "Microsoft.KeyVault/vaults"); err != nil || !restricted || roles != nil {
		t.Fatalf("writer-2 roles=%#v restricted=%v err=%v", roles, restricted, err)
	}

	// Explicit empty array activates role restriction with no allowed roles.
	emptyRolesBody := `{"writerPrincipalId":"writer-3","resourceType":"Microsoft.KeyVault/vaults","allowedPrincipalIds":["user-1"],"allowedRoleDefinitionIds":[]}`
	emptyRoles := postLab(t, h, "/_noctaxris-az/lab/roleAssignmentAllowlist", cfg.RootAccessToken, emptyRolesBody)
	if emptyRoles.Code != http.StatusOK {
		t.Fatalf("empty role allowlist status=%d body=%s", emptyRoles.Code, emptyRoles.Body.String())
	}
	if _, roles, restricted, err := st.RoleAssignmentAllowlistWithRoles("writer-3", "Microsoft.KeyVault/vaults"); err != nil || !restricted || roles == nil || len(roles) != 0 {
		t.Fatalf("writer-3 roles=%#v restricted=%v err=%v", roles, restricted, err)
	}

	cleared := postLab(t, h, "/_noctaxris-az/lab/roleAssignmentAllowlist", cfg.RootAccessToken, `{"writerPrincipalId":"writer-1","clear":true}`)
	if cleared.Code != http.StatusOK {
		t.Fatalf("clear status=%d body=%s", cleared.Code, cleared.Body.String())
	}
	if principals, roles, restricted, err := st.RoleAssignmentAllowlistWithRoles("writer-1", "Microsoft.KeyVault/vaults"); err != nil || restricted || principals != nil || roles != nil {
		t.Fatalf("clear principals=%v roles=%#v restricted=%v err=%v", principals, roles, restricted, err)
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
