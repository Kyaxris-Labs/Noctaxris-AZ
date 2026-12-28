package entra_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
)

func testGraphMux(t *testing.T) (*entra.Service, *http.ServeMux) {
	t.Helper()
	st := openStore(t)
	svc := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	mux := http.NewServeMux()
	svc.Mount(mux)
	return svc, mux
}

func graphReqAs(t *testing.T, mux http.Handler, p authn.Principal, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body == "" {
		r = httptest.NewRequest(method, path, nil)
	} else {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, r.WithContext(authn.WithPrincipal(r.Context(), p)))
	return rec
}

func TestGraphOrganizationAndSeededNamesAreNeutral(t *testing.T) {
	root := authn.Principal{ID: "root", IsRoot: true}

	t.Run("default", func(t *testing.T) {
		t.Setenv(config.EnvOrganization, "")
		st := openStore(t)
		svc := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
		mux := http.NewServeMux()
		svc.Mount(mux)

		rec := graphReqAs(t, mux, root, http.MethodGet, "/v1.0/organization", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("organization status=%d body=%s", rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		items, _ := body["value"].([]any)
		if len(items) != 1 {
			t.Fatalf("organization value=%#v", body)
		}
		org, _ := items[0].(map[string]any)
		if org["displayName"] != "Contoso" {
			t.Fatalf("organization displayName=%#v", org["displayName"])
		}
		domains, _ := org["verifiedDomains"].([]any)
		if len(domains) != 1 {
			t.Fatalf("verifiedDomains=%#v", org["verifiedDomains"])
		}
		dom, _ := domains[0].(map[string]any)
		if dom["name"] != "contoso.onmicrosoft.com" {
			t.Fatalf("verified domain=%#v", dom["name"])
		}
		lower := strings.ToLower(rec.Body.String())
		if strings.Contains(lower, "lab.local") || strings.Contains(lower, "noctaxris") {
			t.Fatalf("organization leaks fixture text: %s", rec.Body.String())
		}

		groups := graphReqAs(t, mux, root, http.MethodGet, "/v1.0/groups", "")
		if groups.Code != http.StatusOK || strings.Contains(strings.ToLower(groups.Body.String()), "lab admins") ||
			strings.Contains(strings.ToLower(groups.Body.String()), "nested lab") {
			t.Fatalf("groups leak fixture names: %d %s", groups.Code, groups.Body.String())
		}
		if !strings.Contains(groups.Body.String(), "Identity Administrators") || !strings.Contains(groups.Body.String(), "Operations") {
			t.Fatalf("groups missing neutral names: %s", groups.Body.String())
		}
		appOnly := authn.Principal{ID: "77777777-7777-7777-7777-777777777777", Audiences: []string{authn.AudienceGraph}}
		deniedGroups := graphReqAs(t, mux, appOnly, http.MethodGet, "/v1.0/groups", "")
		if deniedGroups.Code != http.StatusForbidden || strings.Contains(deniedGroups.Body.String(), "Identity Administrators") {
			t.Fatalf("unprivileged groups list status=%d body=%s", deniedGroups.Code, deniedGroups.Body.String())
		}

		apps := graphReqAs(t, mux, root, http.MethodGet, "/v1.0/applications", "")
		if apps.Code != http.StatusOK || strings.Contains(apps.Body.String(), "Lab App") ||
			!strings.Contains(apps.Body.String(), "Directory Portal") {
			t.Fatalf("apps leak fixture names: %d %s", apps.Code, apps.Body.String())
		}
	})

	t.Run("organization override", func(t *testing.T) {
		t.Setenv(config.EnvOrganization, "Northbeam")
		st := openStore(t)
		svc := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
		mux := http.NewServeMux()
		svc.Mount(mux)
		rec := graphReqAs(t, mux, root, http.MethodGet, "/v1.0/organization", "")
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"displayName":"Northbeam"`) ||
			!strings.Contains(rec.Body.String(), `"name":"northbeam.onmicrosoft.com"`) {
			t.Fatalf("organization override: %d %s", rec.Code, rec.Body.String())
		}
	})
}

func TestGraphMeRequiresDelegatedUserContext(t *testing.T) {
	_, mux := testGraphMux(t)

	user := authn.Principal{ID: seededLabAdminID, Audiences: []string{authn.AudienceGraph}}
	okRec := graphReqAs(t, mux, user, http.MethodGet, "/v1.0/me", "")
	if okRec.Code != http.StatusOK {
		t.Fatalf("delegated /me status=%d body=%s", okRec.Code, okRec.Body.String())
	}
	var me map[string]any
	if err := json.Unmarshal(okRec.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me["id"] != seededLabAdminID || me["displayName"] != "Alex Morgan" {
		t.Fatalf("delegated /me body=%#v", me)
	}
	if _, hasValue := me["value"]; hasValue {
		t.Fatalf("/me returned a collection envelope: %#v", me)
	}

	appOnly := authn.Principal{ID: "77777777-7777-7777-7777-777777777777", Audiences: []string{authn.AudienceGraph}}
	denied := graphReqAs(t, mux, appOnly, http.MethodGet, "/v1.0/me", "")
	if denied.Code != http.StatusBadRequest && denied.Code != http.StatusForbidden {
		t.Fatalf("app-only /me status=%d body=%s", denied.Code, denied.Body.String())
	}
	if strings.Contains(denied.Body.String(), `"value"`) || strings.Contains(denied.Body.String(), "Alex Morgan") {
		t.Fatalf("app-only /me returned user data: %s", denied.Body.String())
	}
}

func TestGraphDirectoryObjectsRequiresDirectoryRole(t *testing.T) {
	_, mux := testGraphMux(t)
	user := authn.Principal{ID: seededLabUserID, Audiences: []string{authn.AudienceGraph}}
	admin := authn.Principal{ID: seededLabAdminID, Audiences: []string{authn.AudienceGraph}}

	for _, path := range []string{
		"/v1.0/directoryObjects",
		"/v1.0/directoryObjects/55555555-5555-5555-5555-555555555555",
	} {
		rec := graphReqAs(t, mux, user, http.MethodGet, path, "")
		if rec.Code != http.StatusForbidden || graphCode(t, rec) != "Authorization_RequestDenied" {
			t.Fatalf("unauthorized %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), `"value"`) {
			t.Fatalf("unauthorized %s returned collection: %s", path, rec.Body.String())
		}
	}
	list := graphReqAs(t, mux, admin, http.MethodGet, "/v1.0/directoryObjects", "")
	if list.Code != http.StatusOK || !strings.Contains(list.Body.String(), "#microsoft.graph.application") ||
		!strings.Contains(list.Body.String(), "#microsoft.graph.servicePrincipal") ||
		!strings.Contains(list.Body.String(), "#microsoft.graph.user") {
		t.Fatalf("authorized directoryObjects status=%d body=%s", list.Code, list.Body.String())
	}
	item := graphReqAs(t, mux, admin, http.MethodGet,
		"/v1.0/directoryObjects/55555555-5555-5555-5555-555555555555", "")
	if item.Code != http.StatusOK || !strings.Contains(item.Body.String(), "#microsoft.graph.application") {
		t.Fatalf("directoryObject item status=%d body=%s", item.Code, item.Body.String())
	}
}

func TestGraphOwnedObjectsListsOwnedApplications(t *testing.T) {
	st := openStore(t)
	svc := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	mux := http.NewServeMux()
	svc.Mount(mux)

	retiredID, err := st.UpsertEntraApp(config.DefaultTenantID, "", "Retired Intake App")
	if err != nil {
		t.Fatal(err)
	}
	retired, _, _ := st.GetEntraApp(config.DefaultTenantID, retiredID)
	workerID, err := st.UpsertEntraApp(config.DefaultTenantID, "", "Intake Worker")
	if err != nil {
		t.Fatal(err)
	}
	worker, _, _ := st.GetEntraApp(config.DefaultTenantID, workerID)
	if err := st.AddOwner(worker.ObjectID, retired.ObjectID, "application"); err != nil {
		t.Fatal(err)
	}
	if err := st.AddOwner(retired.ObjectID, seededLabUserID, "user"); err != nil {
		t.Fatal(err)
	}

	owner := authn.Principal{ID: seededLabUserID, Audiences: []string{authn.AudienceGraph}}
	rec := graphReqAs(t, mux, owner, http.MethodGet, "/v1.0/applications/"+retired.ObjectID+"/ownedObjects", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), worker.ObjectID) ||
		!strings.Contains(rec.Body.String(), "Intake Worker") || !strings.Contains(rec.Body.String(), "#microsoft.graph.application") {
		t.Fatalf("ownedObjects status=%d body=%s", rec.Code, rec.Body.String())
	}
	byAppID := graphReqAs(t, mux, owner, http.MethodGet, "/v1.0/applications/"+retired.AppID+"/ownedObjects", "")
	if byAppID.Code != http.StatusOK || !strings.Contains(byAppID.Body.String(), worker.ObjectID) {
		t.Fatalf("ownedObjects by appId status=%d body=%s", byAppID.Code, byAppID.Body.String())
	}

	other := authn.Principal{ID: "abababab-abab-abab-abab-ababababab99", Audiences: []string{authn.AudienceGraph}}
	denied := graphReqAs(t, mux, other, http.MethodGet, "/v1.0/applications/"+retired.ObjectID+"/ownedObjects", "")
	if denied.Code != http.StatusForbidden || strings.Contains(denied.Body.String(), worker.ObjectID) {
		t.Fatalf("unrelated ownedObjects status=%d body=%s", denied.Code, denied.Body.String())
	}
}

func TestGraphCredentialMetadataReflectsAddsWithoutSecrets(t *testing.T) {
	st := openStore(t)
	svc := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	mux := http.NewServeMux()
	svc.Mount(mux)
	root := authn.Principal{ID: "root", IsRoot: true}
	appObj := "55555555-5555-5555-5555-555555555555"
	appID := "66666666-6666-6666-6666-666666666666"
	spID := "77777777-7777-7777-7777-777777777777"

	addPW := graphReqAs(t, mux, root, http.MethodPost, "/v1.0/applications/"+appObj+"/addPassword",
		`{"passwordCredential":{"displayName":"deploy-secret"}}`)
	if addPW.Code != http.StatusOK {
		t.Fatalf("addPassword status=%d body=%s", addPW.Code, addPW.Body.String())
	}
	var addedPW map[string]any
	if err := json.Unmarshal(addPW.Body.Bytes(), &addedPW); err != nil {
		t.Fatal(err)
	}
	secret, _ := addedPW["secretText"].(string)
	if secret == "" {
		t.Fatalf("addPassword missing secretText: %#v", addedPW)
	}

	for _, path := range []string{
		"/v1.0/applications/" + appObj + "/passwordCredentials",
		"/v1.0/applications/" + appID + "/passwordCredentials",
		"/v1.0/servicePrincipals/" + spID + "/passwordCredentials",
		"/v1.0/servicePrincipals/" + appID + "/passwordCredentials",
	} {
		rec := graphReqAs(t, mux, root, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		vals, _ := body["value"].([]any)
		if len(vals) != 1 {
			t.Fatalf("%s value=%#v", path, body)
		}
		item, _ := vals[0].(map[string]any)
		if item["keyId"] != addedPW["keyId"] || item["displayName"] != "deploy-secret" || item["hint"] == nil {
			t.Fatalf("%s credential=%#v", path, item)
		}
		if _, hasSecret := item["secretText"]; hasSecret || strings.Contains(rec.Body.String(), secret) {
			t.Fatalf("%s leaked secret: %s", path, rec.Body.String())
		}
	}

	pem := "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----"
	addKeyBody, _ := json.Marshal(map[string]any{"keyCredential": map[string]any{"key": pem}})
	addKey := graphReqAs(t, mux, root, http.MethodPost, "/v1.0/applications/"+appObj+"/addKey", string(addKeyBody))
	if addKey.Code != http.StatusOK {
		t.Fatalf("addKey status=%d body=%s", addKey.Code, addKey.Body.String())
	}
	var addedKey map[string]any
	if err := json.Unmarshal(addKey.Body.Bytes(), &addedKey); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/v1.0/applications/" + appObj + "/keyCredentials",
		"/v1.0/servicePrincipals/" + spID + "/keyCredentials",
	} {
		rec := graphReqAs(t, mux, root, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		vals, _ := body["value"].([]any)
		if len(vals) != 1 {
			t.Fatalf("%s value=%#v", path, body)
		}
		item, _ := vals[0].(map[string]any)
		if item["keyId"] != addedKey["id"] || item["type"] != "AsymmetricX509Cert" || item["usage"] != "Verify" {
			t.Fatalf("%s key credential=%#v", path, item)
		}
		if strings.Contains(rec.Body.String(), "BEGIN PUBLIC KEY") || strings.Contains(rec.Body.String(), `"key":`) {
			t.Fatalf("%s leaked key material: %s", path, rec.Body.String())
		}
	}

	// Ownership still gates credential metadata reads.
	ownerAppID, err := st.UpsertEntraApp(config.DefaultTenantID, "", "Owned Credential App")
	if err != nil {
		t.Fatal(err)
	}
	ownerApp, _, _ := st.GetEntraApp(config.DefaultTenantID, ownerAppID)
	if err := st.AddOwner(ownerApp.ObjectID, seededLabUserID, "user"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddPassword(ownerApp.ObjectID, "application", "owner-secret", "hash", "own"); err != nil {
		t.Fatal(err)
	}
	rev := graphReqAs(t, mux, root, http.MethodGet, "/v1.0/applications/"+ownerApp.ObjectID+"/passwordCredentials", "")
	if rev.Code != http.StatusOK {
		t.Fatalf("seed owner app credentials status=%d", rev.Code)
	}
	owner := authn.Principal{ID: seededLabUserID, Audiences: []string{authn.AudienceGraph}}
	if rec := graphReqAs(t, mux, owner, http.MethodGet, "/v1.0/applications/"+ownerApp.ObjectID+"/passwordCredentials", ""); rec.Code != http.StatusOK {
		t.Fatalf("owner credentials status=%d body=%s", rec.Code, rec.Body.String())
	}
	other := authn.Principal{ID: "abababab-abab-abab-abab-ababababab77", Audiences: []string{authn.AudienceGraph}}
	if rec := graphReqAs(t, mux, other, http.MethodGet, "/v1.0/applications/"+ownerApp.ObjectID+"/passwordCredentials", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("unrelated credentials status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestLabOIDCMintPreservesSubjectAndDefaultAudience(t *testing.T) {
	st := openStore(t)
	svc := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	mux := http.NewServeMux()
	svc.Mount(mux)
	issuer := "http://127.0.0.1:4599/_noctaxris-az/oidc-lab"
	aud := "api://AzureADTokenExchange"
	appObj := "55555555-5555-5555-5555-555555555555"
	appID := "66666666-6666-6666-6666-666666666666"
	if _, err := st.CreateFIC(appObj, "northbeam", issuer, "northbeam-deploy", []string{aud}, ""); err != nil {
		t.Fatal(err)
	}

	postMint := func(form url.Values) map[string]any {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/_noctaxris-az/oidc-lab/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("mint status=%d body=%s", rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	exchange := func(assertion string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{
			"grant_type":            {"client_credentials"},
			"client_id":             {appID},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {assertion},
			"scope":                 {"https://graph.microsoft.com/.default"},
		}
		return tokenPOST(t, mux, "/"+config.DefaultTenantID+"/oauth2/v2.0/token", form.Encode())
	}

	trailing := postMint(url.Values{"subject": {"northbeam-deploy "}})
	trailingToken, _ := trailing["access_token"].(string)
	_, trailingClaims, err := authn.DecodeJWTUnverified(trailingToken)
	if err != nil {
		t.Fatal(err)
	}
	if trailingClaims["sub"] != "northbeam-deploy " {
		t.Fatalf("mint trimmed subject: %#v", trailingClaims["sub"])
	}
	if trailingClaims["aud"] != aud {
		t.Fatalf("omitted audience default=%#v want %q", trailingClaims["aud"], aud)
	}
	if rec := exchange(trailingToken); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid_client") {
		t.Fatalf("trailing-space subject matched FIC: %d %s", rec.Code, rec.Body.String())
	}

	exact := postMint(url.Values{"subject": {"northbeam-deploy"}, "audience": {aud}})
	exactToken, _ := exact["access_token"].(string)
	if rec := exchange(exactToken); rec.Code != http.StatusOK {
		t.Fatalf("exact subject exchange status=%d body=%s", rec.Code, rec.Body.String())
	}

	custom := postMint(url.Values{"subject": {"custom-aud"}, "audience": {"api://custom-exchange"}})
	customToken, _ := custom["access_token"].(string)
	_, customClaims, err := authn.DecodeJWTUnverified(customToken)
	if err != nil {
		t.Fatal(err)
	}
	if customClaims["aud"] != "api://custom-exchange" {
		t.Fatalf("explicit audience=%#v", customClaims["aud"])
	}
}
