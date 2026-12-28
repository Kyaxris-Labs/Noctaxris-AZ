package authorization_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/authorization"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
)

func TestRoleDefinitionsList(t *testing.T) {
	st := openStore(t)
	sub := config.DefaultSubscriptionID

	svc := &authorization.Service{
		Store:          st,
		Authz:          &authz.Evaluator{Assignments: st},
		PrincipalFrom:  authn.PrincipalFromContext,
		SubscriptionID: sub,
	}
	mux := http.NewServeMux()
	svc.Mount(mux)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet,
		"/subscriptions/"+sub+"/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01", nil)
	p := authn.Principal{ID: "root", IsRoot: true, Audiences: []string{authn.AudienceARM}}
	mux.ServeHTTP(rec, req.WithContext(authn.WithPrincipal(req.Context(), p)))
	if rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	vals, _ := body["value"].([]any)
	if len(vals) < 3 {
		t.Fatalf("want built-in roles, got %#v", body)
	}
	found := map[string]bool{}
	for _, raw := range vals {
		doc, _ := raw.(map[string]any)
		if name, _ := doc["name"].(string); name != "" {
			found[name] = true
		}
	}
	for _, guid := range []string{
		"f58310d9-a9f6-439a-9e8d-f62e7b41a168",
		"81a9662b-bebf-436f-a333-f67b29880f12",
		"b93aa761-3e63-49ed-ac28-beffa264f7ac",
		"bfdb9389-c9a5-478a-bb2f-ba9ca092c3c7",
	} {
		if !found[guid] {
			t.Fatalf("missing built-in role %s in %#v", guid, vals)
		}
	}
}

func TestCustomRoleDefinitionsCRUDAndAssignmentEvaluation(t *testing.T) {
	st := openStore(t)
	sub := config.DefaultSubscriptionID
	svc := &authorization.Service{
		Store:          st,
		Authz:          &authz.Evaluator{Assignments: st},
		PrincipalFrom:  authn.PrincipalFromContext,
		SubscriptionID: sub,
	}
	mux := http.NewServeMux()
	svc.Mount(mux)
	h := withAuth(st, mux)

	roleBody := `{"properties":{"roleName":"Custom Account Reader","description":"Read accounts and list keys","type":"CustomRole","permissions":[{"actions":["Microsoft.DocumentDB/databaseAccounts/read","Microsoft.DocumentDB/databaseAccounts/listKeys/action"],"notActions":[],"dataActions":[],"notDataActions":[]}],"assignableScopes":["/subscriptions/` + sub + `"]}}`
	putPath := "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/custom_account_reader?api-version=2022-04-01"
	req := httptest.NewRequest(http.MethodPut, putPath, strings.NewReader(roleBody))
	req.Header.Set("Authorization", "Bearer "+rootToken)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("put custom role status=%d body=%s", rec.Code, rec.Body.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["id"] != "/subscriptions/"+sub+"/providers/Microsoft.Authorization/roleDefinitions/custom_account_reader" {
		t.Fatalf("id = %#v", doc["id"])
	}
	if doc["name"] != "custom_account_reader" || doc["type"] != "Microsoft.Authorization/roleDefinitions" {
		t.Fatalf("resource = %#v", doc)
	}
	props, _ := doc["properties"].(map[string]any)
	if props["roleName"] != "Custom Account Reader" || props["type"] != "CustomRole" || props["description"] != "Read accounts and list keys" {
		t.Fatalf("properties = %#v", props)
	}
	perms, _ := props["permissions"].([]any)
	if len(perms) != 1 {
		t.Fatalf("permissions = %#v", props["permissions"])
	}
	firstPerm, _ := perms[0].(map[string]any)
	actions, _ := firstPerm["actions"].([]any)
	if len(actions) != 2 || firstPerm["notActions"] == nil || firstPerm["dataActions"] == nil || firstPerm["notDataActions"] == nil {
		t.Fatalf("permission = %#v", firstPerm)
	}
	scopes, _ := props["assignableScopes"].([]any)
	if len(scopes) != 1 || scopes[0] != "/subscriptions/"+sub {
		t.Fatalf("assignableScopes = %#v", props["assignableScopes"])
	}

	getReq := httptest.NewRequest(http.MethodGet, "/subscriptions/"+sub+"/providers/Microsoft.Authorization/roleDefinitions/CUSTOM_ACCOUNT_READER?api-version=2022-04-01", nil)
	getReq.Header.Set("Authorization", "Bearer "+rootToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, getReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("get custom role status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/subscriptions/"+sub+"/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01", nil)
	req.Header.Set("Authorization", "Bearer "+rootToken)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "custom_account_reader") {
		t.Fatalf("subscription list status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01", nil)
	req.Header.Set("Authorization", "Bearer "+rootToken)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "custom_account_reader") {
		t.Fatalf("tenant list status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Assignment references the custom role with a full path; evaluator resolves last segment.
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID:               "ra-custom",
		Scope:            "/subscriptions/" + sub + "/resourceGroups/rg-custom",
		RoleDefinitionID: "/subscriptions/" + sub + "/providers/Microsoft.Authorization/roleDefinitions/CUSTOM_ACCOUNT_READER",
		PrincipalID:      "sp-custom",
		PrincipalType:    "ServicePrincipal",
	}); err != nil {
		t.Fatal(err)
	}
	ev := &authz.Evaluator{Assignments: st}
	scope := "/subscriptions/" + sub + "/resourceGroups/rg-custom/providers/Microsoft.DocumentDB/databaseAccounts/acct"
	if ok, err := ev.Evaluate("sp-custom", false, "Microsoft.DocumentDB/databaseAccounts/read", scope); err != nil || !ok {
		t.Fatalf("custom role read: ok=%v err=%v", ok, err)
	}
	if ok, err := ev.Evaluate("sp-custom", false, "Microsoft.DocumentDB/databaseAccounts/listKeys/action", scope); err != nil || !ok {
		t.Fatalf("custom role listKeys: ok=%v err=%v", ok, err)
	}
	if ok, err := ev.Evaluate("sp-custom", false, "Microsoft.DocumentDB/databaseAccounts/write", scope); err != nil || ok {
		t.Fatalf("custom role write must deny: ok=%v err=%v", ok, err)
	}

	// API version, body validation, and write authorization.
	badReq := httptest.NewRequest(http.MethodPut, "/subscriptions/"+sub+"/providers/Microsoft.Authorization/roleDefinitions/custom_account_reader", strings.NewReader(roleBody))
	badReq.Header.Set("Authorization", "Bearer "+rootToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing api-version status=%d", rec.Code)
	}
	badReq = httptest.NewRequest(http.MethodPut, putPath, strings.NewReader(`{"properties":{}}`))
	badReq.Header.Set("Authorization", "Bearer "+rootToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, badReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing roleName status=%d body=%s", rec.Code, rec.Body.String())
	}
	issuer := &entra.Service{Store: st, TenantID: config.DefaultTenantID}
	token, _, err := issuer.MintAccessToken("reader-user", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-reader", Scope: "/subscriptions/" + sub, RoleDefinitionID: authz.RoleReader, PrincipalID: "reader-user", PrincipalType: "User",
	}); err != nil {
		t.Fatal(err)
	}
	req = httptest.NewRequest(http.MethodPut, putPath, strings.NewReader(roleBody))
	req.Header.Set("Authorization", "Bearer "+token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("reader custom role put status=%d body=%s", rec.Code, rec.Body.String())
	}

	delReq := httptest.NewRequest(http.MethodDelete, putPath, nil)
	delReq.Header.Set("Authorization", "Bearer "+rootToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, delReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete custom role status=%d body=%s", rec.Code, rec.Body.String())
	}
	getReq = httptest.NewRequest(http.MethodGet, "/subscriptions/"+sub+"/providers/Microsoft.Authorization/roleDefinitions/custom_account_reader?api-version=2022-04-01", nil)
	getReq.Header.Set("Authorization", "Bearer "+rootToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, getReq)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("get deleted custom role status=%d", rec.Code)
	}
	delReq = httptest.NewRequest(http.MethodDelete, putPath, nil)
	delReq.Header.Set("Authorization", "Bearer "+rootToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, delReq)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("delete missing custom role status=%d", rec.Code)
	}
	// Assignments whose custom role was deleted are deny-by-default again.
	if ok, err := ev.Evaluate("sp-custom", false, "Microsoft.DocumentDB/databaseAccounts/read", scope); err != nil || ok {
		t.Fatalf("deleted custom role must deny: ok=%v err=%v", ok, err)
	}
}

func TestRoleDefinitionsAtResourceGroupAndResourceScopes(t *testing.T) {
	st := openStore(t)
	sub := config.DefaultSubscriptionID
	for _, rgName := range []string{"rg-role-defs", "rg-other", "RG-Case"} {
		if err := st.UpsertResourceGroup(sub, rgName, "eastus"); err != nil {
			t.Fatal(err)
		}
	}
	svc := &authorization.Service{
		Store:          st,
		Authz:          &authz.Evaluator{Assignments: st},
		PrincipalFrom:  authn.PrincipalFromContext,
		SubscriptionID: sub,
	}
	mux := http.NewServeMux()
	svc.Mount(mux)
	h := withAuth(st, mux)

	doGet := func(path, bearer string) (int, map[string]any) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}

	rgScope := "/subscriptions/" + sub + "/resourceGroups/rg-role-defs"
	filter := "?api-version=2022-04-01&$filter=" + url.QueryEscape("roleName eq 'Key Vault Secrets User'")
	code, body := doGet(rgScope+"/providers/Microsoft.Authorization/roleDefinitions"+filter, rootToken)
	if code != http.StatusOK {
		t.Fatalf("rg roleDefinitions list status=%d body=%#v", code, body)
	}
	vals, _ := body["value"].([]any)
	if len(vals) != 1 {
		t.Fatalf("rg filtered roleDefinitions want 1, got %#v", body)
	}
	first, _ := vals[0].(map[string]any)
	wantID := rgScope + "/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6"
	if first["id"] != wantID {
		t.Fatalf("rg role definition id=%#v want %q", first["id"], wantID)
	}
	props, _ := first["properties"].(map[string]any)
	if props["roleName"] != "Key Vault Secrets User" || props["type"] != "BuiltInRole" {
		t.Fatalf("rg role definition props=%#v", props)
	}

	// Type filter and case-insensitive filter parsing.
	code, body = doGet(rgScope+"/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01&$filter="+
		url.QueryEscape("type eq 'BuiltInRole'"), rootToken)
	if code != http.StatusOK {
		t.Fatalf("rg type filter status=%d body=%#v", code, body)
	}
	if vals, _ := body["value"].([]any); len(vals) < 3 {
		t.Fatalf("rg type filtered roles=%#v", body)
	}

	// Get by uppercase GUID at resource group scope.
	code, body = doGet(rgScope+"/providers/Microsoft.Authorization/roleDefinitions/4633458B-17DE-408A-B874-0445C86B69E6?api-version=2022-04-01", rootToken)
	if code != http.StatusOK {
		t.Fatalf("rg roleDefinitions get status=%d body=%#v", code, body)
	}
	if body["name"] != "4633458b-17de-408a-b874-0445c86b69e6" {
		t.Fatalf("rg roleDefinitions get body=%#v", body)
	}

	// Vault resource scope preserves request path casing and supports filtered list/get.
	vaultScope := "/subscriptions/" + sub + "/resourceGroups/RG-Case/providers/Microsoft.KeyVault/vaults/KV-Case"
	code, body = doGet(vaultScope+"/providers/Microsoft.Authorization/roleDefinitions"+filter, rootToken)
	if code != http.StatusOK {
		t.Fatalf("vault roleDefinitions list status=%d body=%#v", code, body)
	}
	vals, _ = body["value"].([]any)
	if len(vals) != 1 {
		t.Fatalf("vault filtered roleDefinitions want 1, got %#v", body)
	}
	first, _ = vals[0].(map[string]any)
	wantVaultID := vaultScope + "/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6"
	if first["id"] != wantVaultID {
		t.Fatalf("vault role definition id=%#v want %q", first["id"], wantVaultID)
	}
	code, body = doGet(vaultScope+"/providers/Microsoft.Authorization/roleDefinitions/4633458b-17de-408a-b874-0445c86b69e6?api-version=2022-04-01", rootToken)
	if code != http.StatusOK || body["id"] != wantVaultID {
		t.Fatalf("vault roleDefinitions get status=%d body=%#v", code, body)
	}
	code, body = doGet(vaultScope+"/providers/Microsoft.Authorization/roleDefinitions/key%20vault%20secrets%20user?api-version=2022-04-01", rootToken)
	if code != http.StatusOK || body["id"] != wantVaultID {
		t.Fatalf("vault roleDefinitions get by display name status=%d body=%#v", code, body)
	}

	// Missing api-version remains a bad request at both new scopes.
	for _, path := range []string{
		rgScope + "/providers/Microsoft.Authorization/roleDefinitions",
		vaultScope + "/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01",
	} {
		wantCode := http.StatusOK
		if !strings.Contains(path, "api-version") {
			wantCode = http.StatusBadRequest
		}
		code, _ = doGet(path, rootToken)
		if code != wantCode {
			t.Fatalf("path %s status=%d want=%d", path, code, wantCode)
		}
	}

	// Reader granted at the resource group can read role definitions at the RG
	// and inherited vault scope, but not in a sibling resource group.
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-reader-rg", Scope: rgScope, RoleDefinitionID: authz.RoleReader, PrincipalID: "reader-user", PrincipalType: "User",
	}); err != nil {
		t.Fatal(err)
	}
	issuer := &entra.Service{Store: st, TenantID: config.DefaultTenantID}
	readerTok, _, err := issuer.MintAccessToken("reader-user", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	code, body = doGet(rgScope+"/providers/Microsoft.Authorization/roleDefinitions"+filter, readerTok)
	if code != http.StatusOK {
		t.Fatalf("reader rg roleDefinitions status=%d body=%#v", code, body)
	}
	vaultUnderRG := "/subscriptions/" + sub + "/resourceGroups/rg-role-defs/providers/Microsoft.KeyVault/vaults/kv1"
	code, body = doGet(vaultUnderRG+"/providers/Microsoft.Authorization/roleDefinitions"+filter, readerTok)
	if code != http.StatusOK {
		t.Fatalf("reader inherited vault roleDefinitions status=%d body=%#v", code, body)
	}
	siblingRG := "/subscriptions/" + sub + "/resourceGroups/rg-other"
	code, _ = doGet(siblingRG+"/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01", readerTok)
	if code != http.StatusForbidden {
		t.Fatalf("reader sibling rg roleDefinitions status=%d want 403", code)
	}

	// Role Based Access Control Administrator can read role definitions too.
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-rbac-admin", Scope: vaultUnderRG, RoleDefinitionID: authz.RoleRoleBasedAccessControlAdministrator, PrincipalID: "rbac-admin", PrincipalType: "User",
	}); err != nil {
		t.Fatal(err)
	}
	adminTok, _, err := issuer.MintAccessToken("rbac-admin", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	code, body = doGet(vaultUnderRG+"/providers/Microsoft.Authorization/roleDefinitions"+filter, adminTok)
	if code != http.StatusOK {
		t.Fatalf("rbac admin vault roleDefinitions status=%d body=%#v", code, body)
	}
}
