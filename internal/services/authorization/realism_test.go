package authorization_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/authorization"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func TestBuiltInRoleDefinitionsIncludePermissions(t *testing.T) {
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
	p := authn.Principal{ID: "root", IsRoot: true, Audiences: []string{authn.AudienceARM}}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/subscriptions/"+sub+"/providers/Microsoft.Authorization/roleDefinitions?api-version=2022-04-01", nil)
	mux.ServeHTTP(rec, req.WithContext(authn.WithPrincipal(req.Context(), p)))
	if rec.Code != http.StatusOK {
		t.Fatalf("role definitions status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Value []struct {
			Name       string `json:"name"`
			Properties struct {
				RoleName    string           `json:"roleName"`
				Description string           `json:"description"`
				Permissions []map[string]any `json:"permissions"`
			} `json:"properties"`
		} `json:"value"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Value) < 3 {
		t.Fatalf("role definitions=%#v", body)
	}
	byGUID := map[string]map[string]any{}
	foundRBACDescription := false
	for _, role := range body.Value {
		if len(role.Properties.Permissions) == 0 {
			t.Fatalf("role %s omitted properties.permissions", role.Name)
		}
		perm := role.Properties.Permissions[0]
		for _, key := range []string{"actions", "notActions", "dataActions", "notDataActions"} {
			if _, ok := perm[key]; !ok {
				t.Fatalf("role %s permission missing %s: %#v", role.Name, key, perm)
			}
		}
		byGUID[role.Name] = perm
		if role.Properties.RoleName == "Role Based Access Control Administrator" {
			foundRBACDescription = true
			if strings.Contains(strings.ToLower(role.Properties.Description), "without granting data-plane access") ||
				role.Properties.Description != "Manage user access to Azure resources." {
				t.Fatalf("RBAC Administrator description=%q", role.Properties.Description)
			}
		}
	}
	if !foundRBACDescription {
		t.Fatal("Role Based Access Control Administrator not in list")
	}
	if actions, _ := byGUID["acdd72a7-3385-48ef-bd42-f606fba81ae7"]["actions"].([]any); len(actions) == 0 || actions[0] != "*/read" {
		t.Fatalf("Reader permissions=%#v", byGUID["acdd72a7-3385-48ef-bd42-f606fba81ae7"])
	}
	if actions, _ := byGUID["8e3af657-a8ff-443c-a75c-2fe8c4bcb635"]["actions"].([]any); len(actions) == 0 || actions[0] != "*" {
		t.Fatalf("Owner permissions=%#v", byGUID["8e3af657-a8ff-443c-a75c-2fe8c4bcb635"])
	}
	if dataActions, _ := byGUID["4633458b-17de-408a-b874-0445c86b69e6"]["dataActions"].([]any); len(dataActions) == 0 {
		t.Fatalf("Key Vault Secrets User dataActions=%#v", byGUID["4633458b-17de-408a-b874-0445c86b69e6"])
	}
}

func TestRoleAssignmentValidatesPrincipalTypeAndScopeCase(t *testing.T) {
	st := openStore(t)
	sub := config.DefaultSubscriptionID
	if err := st.UpsertResourceGroup(sub, "rg-case", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.InsertDirectoryUser(store.DirectoryUser{
		ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1", TenantID: config.DefaultTenantID,
		UserPrincipalName: "case-user@example.test", DisplayName: "Case User",
	}); err != nil {
		t.Fatal(err)
	}
	sp, err := st.CreateServicePrincipal(config.DefaultTenantID, "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1", "Case SP")
	if err != nil {
		t.Fatal(err)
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

	put := func(path, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+rootToken)
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	pathFor := func(scopeSuffix, name string) string {
		return "/subscriptions/" + sub + scopeSuffix + "/providers/Microsoft.Authorization/roleAssignments/" + name + "?api-version=2022-04-01"
	}

	userMismatch := put(pathFor("/resourceGroups/rg-case", testRoleAssignmentName(101)),
		`{"properties":{"roleDefinitionId":"`+authz.RoleReader+`","principalId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1","principalType":"ServicePrincipal"}}`)
	if userMismatch.Code != http.StatusBadRequest || !strings.Contains(userMismatch.Body.String(), "InvalidPrincipalType") {
		t.Fatalf("user mismatch status=%d body=%s", userMismatch.Code, userMismatch.Body.String())
	}
	spMismatch := put(pathFor("/resourceGroups/rg-case", testRoleAssignmentName(102)),
		`{"properties":{"roleDefinitionId":"`+authz.RoleReader+`","principalId":"`+sp.ID+`","principalType":"User"}}`)
	if spMismatch.Code != http.StatusBadRequest || !strings.Contains(spMismatch.Body.String(), "InvalidPrincipalType") {
		t.Fatalf("SP mismatch status=%d body=%s", spMismatch.Code, spMismatch.Body.String())
	}

	name := testRoleAssignmentName(103)
	okPut := put(pathFor("/resourceGroups/RG-CASE", name),
		`{"properties":{"roleDefinitionId":"`+authz.RoleReader+`","principalId":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1","principalType":"User"}}`)
	if okPut.Code != http.StatusOK {
		t.Fatalf("uppercase scope put status=%d body=%s", okPut.Code, okPut.Body.String())
	}

	ev := &authz.Evaluator{Assignments: st}
	for _, scope := range []string{
		"/subscriptions/" + sub + "/resourceGroups/rg-case/providers/Microsoft.Storage/storageAccounts/sa1",
		"/subscriptions/" + sub + "/resourceGroups/RG-CASE/providers/Microsoft.Storage/storageAccounts/SA1",
	} {
		if allowed, err := ev.Evaluate("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1", false, "Microsoft.Storage/storageAccounts/read", scope); err != nil || !allowed {
			t.Fatalf("case-insensitive evaluator %s allowed=%v err=%v", scope, allowed, err)
		}
	}

	lowerPath := pathFor("/resourceGroups/rg-case", name)
	getReq := httptest.NewRequest(http.MethodGet, lowerPath, nil)
	getReq.Header.Set("Authorization", "Bearer "+rootToken)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("lowercase scope get status=%d body=%s", getRec.Code, getRec.Body.String())
	}
	listReq := httptest.NewRequest(http.MethodGet, "/subscriptions/"+sub+"/resourceGroups/rg-case/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01", nil)
	listReq.Header.Set("Authorization", "Bearer "+rootToken)
	listRec := httptest.NewRecorder()
	h.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), name) {
		t.Fatalf("lowercase scope list status=%d body=%s", listRec.Code, listRec.Body.String())
	}
	delReq := httptest.NewRequest(http.MethodDelete, lowerPath, nil)
	delReq.Header.Set("Authorization", "Bearer "+rootToken)
	delRec := httptest.NewRecorder()
	h.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("lowercase scope delete status=%d body=%s", delRec.Code, delRec.Body.String())
	}
}
