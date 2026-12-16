package authorization_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/authorization"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func TestVaultAssignmentTargetAllowlist(t *testing.T) {
	st := openStore(t)
	issuer := &entra.Service{Store: st, TenantID: config.DefaultTenantID}
	token, _, err := issuer.MintAccessToken("writer-1", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	sub := config.DefaultSubscriptionID
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID:               "owner-writer",
		Scope:            "/subscriptions/" + sub,
		RoleDefinitionID: authz.RoleOwner,
		PrincipalID:      "writer-1",
		PrincipalType:    "User",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceRoleAssignmentAllowlist("writer-1", store.RoleAssignmentAllowlistKeyVault, []string{"allowed-user"}); err != nil {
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

	vault := "/subscriptions/" + sub + "/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/demo/providers/Microsoft.Authorization/roleAssignments/"
	group := "/subscriptions/" + sub + "/resourceGroups/rg/providers/Microsoft.Authorization/roleAssignments/"
	body := func(principal string) string {
		return `{"properties":{"roleDefinitionId":"` + authz.RoleReader + `","principalId":"` + principal + `","principalType":"User"}}`
	}

	denied := putAssignment(t, h, vault+"ra-denied?api-version=2022-04-01", token, body("other-user"))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("foreign target status=%d body=%s", denied.Code, denied.Body.String())
	}
	allowed := putAssignment(t, h, vault+"ra-ok?api-version=2022-04-01", token, body("allowed-user"))
	if allowed.Code != http.StatusOK {
		t.Fatalf("allowed target status=%d body=%s", allowed.Code, allowed.Body.String())
	}
	groupPut := putAssignment(t, h, group+"ra-group?api-version=2022-04-01", token, body("other-user"))
	if groupPut.Code != http.StatusOK {
		t.Fatalf("non-vault scope status=%d body=%s", groupPut.Code, groupPut.Body.String())
	}
	rootPut := putAssignment(t, h, vault+"ra-root?api-version=2022-04-01", rootToken, body("other-user"))
	if rootPut.Code != http.StatusOK {
		t.Fatalf("root status=%d body=%s", rootPut.Code, rootPut.Body.String())
	}

	if err := st.ReplaceRoleAssignmentAllowlist("writer-1", store.RoleAssignmentAllowlistKeyVault, nil); err != nil {
		t.Fatal(err)
	}
	empty := putAssignment(t, h, vault+"ra-empty?api-version=2022-04-01", token, body("allowed-user"))
	if empty.Code != http.StatusForbidden {
		t.Fatalf("empty allowlist status=%d body=%s", empty.Code, empty.Body.String())
	}
}

func putAssignment(t *testing.T, h http.Handler, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
