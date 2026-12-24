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
	if err := st.ReplaceRoleAssignmentAllowlistWithRoles("writer-1", store.RoleAssignmentAllowlistKeyVault,
		[]string{"allowed-user"},
		[]string{"4633458b-17de-408a-b874-0445c86b69e6"}); err != nil {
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
	body := func(principal, role string) string {
		return `{"properties":{"roleDefinitionId":"` + role + `","principalId":"` + principal + `","principalType":"User"}}`
	}

	denied := putAssignment(t, h, vault+"ra-denied?api-version=2022-04-01", token, body("other-user", authz.RoleKeyVaultSecretsUser))
	if denied.Code != http.StatusForbidden {
		t.Fatalf("foreign target status=%d body=%s", denied.Code, denied.Body.String())
	}
	wrongRole := putAssignment(t, h, vault+"ra-wrong-role?api-version=2022-04-01", token, body("allowed-user", authz.RoleReader))
	if wrongRole.Code != http.StatusForbidden {
		t.Fatalf("wrong role status=%d body=%s", wrongRole.Code, wrongRole.Body.String())
	}
	allowed := putAssignment(t, h, vault+"ra-ok?api-version=2022-04-01", token, body("allowed-user", authz.RoleKeyVaultSecretsUser))
	if allowed.Code != http.StatusOK {
		t.Fatalf("allowed target status=%d body=%s", allowed.Code, allowed.Body.String())
	}

	// The condition stand-in applies to role-assignment writes at any scope.
	groupPut := putAssignment(t, h, group+"ra-group?api-version=2022-04-01", token, body("other-user", authz.RoleKeyVaultSecretsUser))
	if groupPut.Code != http.StatusForbidden {
		t.Fatalf("non-vault foreign target status=%d body=%s", groupPut.Code, groupPut.Body.String())
	}
	groupWrongRole := putAssignment(t, h, group+"ra-group-wrong?api-version=2022-04-01", token, body("allowed-user", authz.RoleReader))
	if groupWrongRole.Code != http.StatusForbidden {
		t.Fatalf("non-vault wrong role status=%d body=%s", groupWrongRole.Code, groupWrongRole.Body.String())
	}
	groupAllowed := putAssignment(t, h, group+"ra-group-ok?api-version=2022-04-01", token, body("allowed-user", authz.RoleKeyVaultSecretsUser))
	if groupAllowed.Code != http.StatusOK {
		t.Fatalf("non-vault allowed target status=%d body=%s", groupAllowed.Code, groupAllowed.Body.String())
	}

	rootPut := putAssignment(t, h, vault+"ra-root?api-version=2022-04-01", rootToken, body("other-user", authz.RoleReader))
	if rootPut.Code != http.StatusOK {
		t.Fatalf("root status=%d body=%s", rootPut.Code, rootPut.Body.String())
	}

	// Deletes outside the allowed principal/role condition are denied.
	if rec := putAssignment(t, h, vault+"ra-other-delete?api-version=2022-04-01", rootToken, body("other-user", authz.RoleKeyVaultSecretsUser)); rec.Code != http.StatusOK {
		t.Fatalf("seed other delete target status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := putAssignment(t, h, vault+"ra-wrong-role-delete?api-version=2022-04-01", rootToken, body("allowed-user", authz.RoleReader)); rec.Code != http.StatusOK {
		t.Fatalf("seed wrong role delete target status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := putAssignment(t, h, vault+"ra-allowed-delete?api-version=2022-04-01", token, body("allowed-user", authz.RoleKeyVaultSecretsUser)); rec.Code != http.StatusOK {
		t.Fatalf("seed allowed delete target status=%d body=%s", rec.Code, rec.Body.String())
	}
	delPath := func(name string) string { return vault + name + "?api-version=2022-04-01" }
	if rec := deleteAssignment(t, h, delPath("ra-other-delete"), token); rec.Code != http.StatusForbidden {
		t.Fatalf("foreign delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := deleteAssignment(t, h, delPath("ra-wrong-role-delete"), token); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong role delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := deleteAssignment(t, h, delPath("ra-allowed-delete"), token); rec.Code != http.StatusOK {
		t.Fatalf("allowed delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := deleteAssignment(t, h, delPath("ra-allowed-delete"), token); rec.Code != http.StatusNotFound {
		t.Fatalf("second allowed delete status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := deleteAssignment(t, h, delPath("ra-missing-delete"), token); rec.Code != http.StatusNotFound {
		t.Fatalf("missing delete status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Legacy ReplaceRoleAssignmentAllowlist clears the role restriction (any role allowed).
	if err := st.ReplaceRoleAssignmentAllowlist("writer-1", store.RoleAssignmentAllowlistKeyVault, []string{"allowed-user"}); err != nil {
		t.Fatal(err)
	}
	allowedAnyRole := putAssignment(t, h, vault+"ra-any-role?api-version=2022-04-01", token, body("allowed-user", authz.RoleReader))
	if allowedAnyRole.Code != http.StatusOK {
		t.Fatalf("unrestricted role status=%d body=%s", allowedAnyRole.Code, allowedAnyRole.Body.String())
	}
	stillDenied := putAssignment(t, h, vault+"ra-still-denied?api-version=2022-04-01", token, body("other-user", authz.RoleReader))
	if stillDenied.Code != http.StatusForbidden {
		t.Fatalf("principal restriction status=%d body=%s", stillDenied.Code, stillDenied.Body.String())
	}

	// Explicitly empty role list activates role restriction and allows no role.
	if err := st.ReplaceRoleAssignmentAllowlistWithRoles("writer-1", store.RoleAssignmentAllowlistKeyVault, []string{"allowed-user"}, []string{}); err != nil {
		t.Fatal(err)
	}
	noRolesAllowed := putAssignment(t, h, vault+"ra-no-roles?api-version=2022-04-01", token, body("allowed-user", authz.RoleReader))
	if noRolesAllowed.Code != http.StatusForbidden {
		t.Fatalf("empty role restriction status=%d body=%s", noRolesAllowed.Code, noRolesAllowed.Body.String())
	}

	// Clearing resets principal and role restrictions.
	if err := st.ClearRoleAssignmentAllowlist("writer-1", store.RoleAssignmentAllowlistKeyVault); err != nil {
		t.Fatal(err)
	}
	cleared := putAssignment(t, h, vault+"ra-cleared?api-version=2022-04-01", token, body("other-user", authz.RoleReader))
	if cleared.Code != http.StatusOK {
		t.Fatalf("cleared status=%d body=%s", cleared.Code, cleared.Body.String())
	}

	if err := st.ReplaceRoleAssignmentAllowlist("writer-1", store.RoleAssignmentAllowlistKeyVault, nil); err != nil {
		t.Fatal(err)
	}
	empty := putAssignment(t, h, vault+"ra-empty?api-version=2022-04-01", token, body("allowed-user", authz.RoleReader))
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

func deleteAssignment(t *testing.T, h http.Handler, path, token string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodDelete, path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}
