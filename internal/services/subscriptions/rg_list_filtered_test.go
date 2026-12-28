package subscriptions_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/subscriptions"
)

// Listing resource groups requires subscription-scope read authorization.
// A scoped Reader of one group cannot list the subscription collection.
func TestListResourceGroupsRequiresSubscriptionReadAndExistence(t *testing.T) {
	st := openStore(t)
	sub := config.DefaultSubscriptionID
	for _, name := range []string{"rg-visible", "rg-hidden"} {
		if err := st.UpsertResourceGroup(sub, name, "eastus"); err != nil {
			t.Fatal(err)
		}
	}
	const scopedReaderID = "sp-scoped-reader"
	const subscriptionReaderID = "sp-sub-reader"
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID:               "ra-visible",
		Scope:            "/subscriptions/" + sub + "/resourceGroups/rg-visible",
		RoleDefinitionID: authz.RoleReader,
		PrincipalID:      scopedReaderID,
		PrincipalType:    "ServicePrincipal",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID:               "ra-sub-reader",
		Scope:            "/subscriptions/" + sub,
		RoleDefinitionID: authz.RoleReader,
		PrincipalID:      subscriptionReaderID,
		PrincipalType:    "ServicePrincipal",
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

	call := func(p authn.Principal, subID string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/subscriptions/"+subID+"/resourceGroups?api-version=2022-12-01", nil)
		req = req.WithContext(authn.WithPrincipal(req.Context(), p))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	reader := func(id string) authn.Principal {
		return authn.Principal{ID: id, Audiences: []string{authn.AudienceARM}}
	}
	root := authn.Principal{ID: "root", IsRoot: true, Audiences: []string{authn.AudienceARM}}

	if rec := call(reader(scopedReaderID), sub); rec.Code != http.StatusForbidden {
		t.Fatalf("scoped reader list status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := call(reader("sp-no-access"), sub); rec.Code != http.StatusForbidden {
		t.Fatalf("no grant list status=%d body=%s", rec.Code, rec.Body.String())
	}
	nonexistent := "99999999-9999-9999-9999-999999999999"
	if rec := call(reader(subscriptionReaderID), nonexistent); rec.Code != http.StatusForbidden {
		t.Fatalf("nonexistent unauthorized list status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := call(root, nonexistent); rec.Code != http.StatusNotFound {
		t.Fatalf("root nonexistent list status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec := call(reader(subscriptionReaderID), sub)
	if rec.Code != http.StatusOK {
		t.Fatalf("subscription reader list status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Value []struct {
			Name string `json:"name"`
		} `json:"value"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Value) != 2 {
		t.Fatalf("subscription reader saw %#v, want 2 groups", body.Value)
	}
}
