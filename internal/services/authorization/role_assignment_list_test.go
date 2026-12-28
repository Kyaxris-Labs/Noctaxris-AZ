package authorization_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/authorization"
)

func TestRoleAssignmentListIncludesInheritedAndDescendants(t *testing.T) {
	st := openStore(t)
	sub := config.DefaultSubscriptionID
	for _, rgName := range []string{"rg-lab", "rg-other"} {
		if err := st.UpsertResourceGroup(sub, rgName, "eastus"); err != nil {
			t.Fatal(err)
		}
	}
	subScope := "/subscriptions/" + sub
	rgScope := subScope + "/resourceGroups/rg-lab"
	vaultScope := rgScope + "/providers/Microsoft.KeyVault/vaults/demo"
	siblingRGScope := subScope + "/resourceGroups/rg-other"

	seed := []authz.Assignment{
		{ID: "ra-sub-reader", Scope: subScope, RoleDefinitionID: authz.RoleReader, PrincipalID: "sub-reader"},
		{ID: "ra-rg-contributor", Scope: rgScope, RoleDefinitionID: authz.RoleContributor, PrincipalID: "rg-contributor"},
		{ID: "ra-vault-secret", Scope: vaultScope, RoleDefinitionID: authz.RoleKeyVaultSecretsUser, PrincipalID: "vault-secret"},
		{ID: "ra-sibling", Scope: siblingRGScope, RoleDefinitionID: authz.RoleReader, PrincipalID: "sibling-reader"},
	}
	for _, a := range seed {
		if err := st.UpsertRoleAssignment(a); err != nil {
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

	listNames := func(scope string) []string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, scope+"/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01", nil)
		req.Header.Set("Authorization", "Bearer "+rootToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("list %s status=%d body=%s", scope, rec.Code, rec.Body.String())
		}
		var body struct {
			Value []struct {
				Name string `json:"name"`
			} `json:"value"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		names := make([]string, 0, len(body.Value))
		for _, v := range body.Value {
			names = append(names, v.Name)
		}
		return names
	}

	vaultNames := listNames(vaultScope)
	wantVault := []string{"ra-rg-contributor", "ra-sub-reader", "ra-vault-secret"}
	if len(vaultNames) != len(wantVault) {
		t.Fatalf("vault list = %v, want %v", vaultNames, wantVault)
	}
	for i := range wantVault {
		if vaultNames[i] != wantVault[i] {
			t.Fatalf("vault list order = %v, want %v", vaultNames, wantVault)
		}
	}

	rgNames := listNames(rgScope)
	wantRG := []string{"ra-rg-contributor", "ra-sub-reader", "ra-vault-secret"}
	if len(rgNames) != len(wantRG) {
		t.Fatalf("rg list = %v, want %v", rgNames, wantRG)
	}
	for i := range wantRG {
		if rgNames[i] != wantRG[i] {
			t.Fatalf("rg list order = %v, want %v", rgNames, wantRG)
		}
	}

	siblingNames := listNames(siblingRGScope)
	wantSibling := []string{"ra-sibling", "ra-sub-reader"}
	if len(siblingNames) != len(wantSibling) {
		t.Fatalf("sibling list = %v, want %v", siblingNames, wantSibling)
	}
	for i := range wantSibling {
		if siblingNames[i] != wantSibling[i] {
			t.Fatalf("sibling list order = %v, want %v", siblingNames, wantSibling)
		}
	}
}
