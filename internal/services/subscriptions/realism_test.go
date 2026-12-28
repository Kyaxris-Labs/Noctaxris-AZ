package subscriptions_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/subscriptions"
)

func TestSubscriptionCollectionEndpointsCheckAuthAndExistence(t *testing.T) {
	st := openStore(t)
	sub := config.DefaultSubscriptionID
	svc := &subscriptions.Service{
		Store:          st,
		Authz:          &authz.Evaluator{Assignments: st},
		PrincipalFrom:  authn.PrincipalFromContext,
		SubscriptionID: sub,
		TenantID:       config.DefaultTenantID,
	}
	mux := http.NewServeMux()
	svc.Mount(mux)

	bogus := "99999999-9999-9999-9999-999999999999"
	paths := []string{
		"/resourceGroups",
		"/resources",
		"/providers",
		"/providers/Microsoft.Storage/storageAccounts",
		"/providers/Microsoft.KeyVault/vaults",
		"/providers/Microsoft.Compute/virtualMachines",
		"/providers/Microsoft.Automation/automationAccounts",
	}
	call := func(p authn.Principal, path string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req = req.WithContext(authn.WithPrincipal(req.Context(), p))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	root := authn.Principal{ID: "root", IsRoot: true, Audiences: []string{authn.AudienceARM}}
	noGrant := authn.Principal{ID: "sp-no-grant", Audiences: []string{authn.AudienceARM}}
	reader := authn.Principal{ID: "sp-sub-reader", Audiences: []string{authn.AudienceARM}}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-sub-reader", Scope: "/subscriptions/" + sub,
		RoleDefinitionID: authz.RoleReader, PrincipalID: reader.ID, PrincipalType: "ServicePrincipal",
	}); err != nil {
		t.Fatal(err)
	}

	for _, suffix := range paths {
		withVersion := suffix + "?api-version=2022-12-01"
		existent := "/subscriptions/" + sub + withVersion
		missing := "/subscriptions/" + bogus + withVersion

		if rec := call(noGrant, existent); rec.Code != http.StatusForbidden {
			t.Fatalf("no-grant %s status=%d body=%s", existent, rec.Code, rec.Body.String())
		}
		if rec := call(noGrant, missing); rec.Code != http.StatusForbidden {
			t.Fatalf("no-grant missing sub %s status=%d body=%s", missing, rec.Code, rec.Body.String())
		}
		if rec := call(reader, existent); rec.Code != http.StatusOK {
			t.Fatalf("reader %s status=%d body=%s", existent, rec.Code, rec.Body.String())
		}
		if rec := call(reader, missing); rec.Code != http.StatusForbidden {
			t.Fatalf("reader missing sub %s status=%d body=%s", missing, rec.Code, rec.Body.String())
		}
		if rec := call(root, missing); rec.Code != http.StatusNotFound {
			t.Fatalf("root missing sub %s status=%d body=%s", missing, rec.Code, rec.Body.String())
		}
		if rec := call(root, existent); rec.Code != http.StatusOK {
			t.Fatalf("root %s status=%d body=%s", existent, rec.Code, rec.Body.String())
		}
	}
}

func TestResourceGroupLookupAndRBACScopeCaseInsensitive(t *testing.T) {
	st := openStore(t)
	sub := config.DefaultSubscriptionID
	if err := st.UpsertResourceGroup(sub, "rg-case", "eastus"); err != nil {
		t.Fatal(err)
	}
	const rgReaderID = "sp-rg-case-reader"
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-rg-case", Scope: "/subscriptions/" + sub + "/resourceGroups/rg-case",
		RoleDefinitionID: authz.RoleReader, PrincipalID: rgReaderID, PrincipalType: "ServicePrincipal",
	}); err != nil {
		t.Fatal(err)
	}
	svc := &subscriptions.Service{
		Store:          st,
		Authz:          &authz.Evaluator{Assignments: st},
		PrincipalFrom:  authn.PrincipalFromContext,
		SubscriptionID: sub,
		TenantID:       config.DefaultTenantID,
	}
	mux := http.NewServeMux()
	svc.Mount(mux)
	reader := authn.Principal{ID: rgReaderID, Audiences: []string{authn.AudienceARM}}

	for _, name := range []string{"rg-case", "RG-CASE"} {
		req := httptest.NewRequest(http.MethodGet, "/subscriptions/"+sub+"/resourceGroups/"+name+"?api-version=2022-12-01", nil)
		req = req.WithContext(authn.WithPrincipal(req.Context(), reader))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("RG lookup %s status=%d body=%s", name, rec.Code, rec.Body.String())
		}
	}
	// Subscription id path casing follows the same case-insensitive ARM lookup.
	root := authn.Principal{ID: "root", IsRoot: true, Audiences: []string{authn.AudienceARM}}
	req := httptest.NewRequest(http.MethodGet, "/subscriptions/"+config.DefaultSubscriptionID+"/resourceGroups/RG-CASE?api-version=2022-12-01", nil)
	req = req.WithContext(authn.WithPrincipal(req.Context(), root))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("root uppercase RG status=%d body=%s", rec.Code, rec.Body.String())
	}
}
