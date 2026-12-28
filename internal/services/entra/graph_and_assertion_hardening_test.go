package entra_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
)

func TestGraphAddPasswordRejectsInvalidBody(t *testing.T) {
	st := openStore(t)
	svc := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	mux := http.NewServeMux()
	svc.Mount(mux)
	root := authn.Principal{ID: "root", IsRoot: true}
	appObj := "55555555-5555-5555-5555-555555555555"
	spID := "77777777-7777-7777-7777-777777777777"

	for _, path := range []string{
		"/v1.0/applications/" + appObj + "/addPassword",
		"/v1.0/servicePrincipals/" + spID + "/addPassword",
	} {
		for _, body := range []string{
			"",
			"{}",
			`{"passwordCredential":null}`,
			`{"passwordCredential":{}}`,
			`{"passwordCredential":{"displayName":""}}`,
			`{"passwordCredential":{"displayName":"   "}}`,
			`{"passwordCredential":[]}`,
			`{"passwordCredential":"x"}`,
			`{"passwordCredential":{"displayName":123}}`,
			`{"passwordCredential":`,
			`{"passwordCredential":{"displayName":"x"}} trailing`,
		} {
			rec := graphReqAs(t, mux, root, http.MethodPost, path, body)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s body=%q status=%d resp=%s", path, body, rec.Code, rec.Body.String())
			}
			if code := graphCode(t, rec); code != "Request_BadRequest" {
				t.Fatalf("%s body=%q code=%q resp=%s", path, body, code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "secretText") {
				t.Fatalf("%s body=%q created credential: %s", path, body, rec.Body.String())
			}
		}
	}

	credsApp, err := st.ListPasswordCredentials(appObj)
	if err != nil {
		t.Fatal(err)
	}
	credsSP, err := st.ListPasswordCredentials(spID)
	if err != nil {
		t.Fatal(err)
	}
	if len(credsApp) != 0 || len(credsSP) != 0 {
		t.Fatalf("invalid addPassword stored credentials: app=%d sp=%d", len(credsApp), len(credsSP))
	}

	for _, path := range []string{
		"/v1.0/applications/" + appObj + "/addPassword",
		"/v1.0/servicePrincipals/" + spID + "/addPassword",
	} {
		rec := graphReqAs(t, mux, root, http.MethodPost, path, `{"passwordCredential":{"displayName":"edge-secret"}}`)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s valid addPassword status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"keyId", "secretText", "hint", "displayName", "startDateTime", "endDateTime"} {
			if body[field] == nil || body[field] == "" {
				t.Fatalf("%s valid addPassword missing %s: %#v", path, field, body)
			}
		}
		if body["displayName"] != "edge-secret" {
			t.Fatalf("%s displayName=%v", path, body["displayName"])
		}
		start, err := time.Parse(time.RFC3339Nano, body["startDateTime"].(string))
		if err != nil {
			t.Fatal(err)
		}
		end, err := time.Parse(time.RFC3339Nano, body["endDateTime"].(string))
		if err != nil {
			t.Fatal(err)
		}
		if delta := end.Sub(start); delta < 364*24*time.Hour || delta > 366*24*time.Hour {
			t.Fatalf("%s credential lifetime=%v", path, delta)
		}
	}
}

func TestGraphMethodNotAllowedOnKnownRoutes(t *testing.T) {
	st := openStore(t)
	svc := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	mux := http.NewServeMux()
	svc.Mount(mux)
	root := authn.Principal{ID: "root", IsRoot: true}
	appObj := "55555555-5555-5555-5555-555555555555"
	spID := "77777777-7777-7777-7777-777777777777"
	groupID := "33333333-3333-3333-3333-333333333333"
	roleID := "88888888-8888-8888-8888-888888888888"

	postOnly := []string{
		"/v1.0/applications/" + appObj + "/addPassword",
		"/v1.0/applications/" + appObj + "/addKey",
		"/v1.0/servicePrincipals/" + spID + "/addPassword",
		"/v1.0/servicePrincipals/" + spID + "/addKey",
		"/v1.0/groups/" + groupID + "/members/$ref",
		"/v1.0/groups/" + groupID + "/owners/$ref",
		"/v1.0/applications/" + appObj + "/owners/$ref",
		"/v1.0/servicePrincipals/" + spID + "/owners/$ref",
		"/v1.0/directoryRoles/" + roleID + "/members/$ref",
		"/beta/applications/" + appObj + "/addPassword",
	}
	for _, path := range postOnly {
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
			rec := graphReqAs(t, mux, root, method, path, "")
			if rec.Code != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s status=%d body=%s", method, path, rec.Code, rec.Body.String())
			}
			if allow := rec.Header().Get("Allow"); allow != "POST" {
				t.Fatalf("%s %s Allow=%q", method, path, allow)
			}
			if code := graphCode(t, rec); code != "MethodNotAllowed" {
				t.Fatalf("%s %s code=%q body=%s", method, path, code, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "secretText") || strings.Contains(rec.Body.String(), `"value"`) {
				t.Fatalf("%s %s unexpected body: %s", method, path, rec.Body.String())
			}
		}
	}

	getOnly := []struct {
		path  string
		allow string
	}{
		{"/v1.0/users", "GET"},
		{"/v1.0/organization", "GET"},
		{"/v1.0/subscribedSkus", "GET"},
		{"/v1.0/devices", "GET"},
		{"/v1.0/groups/" + groupID + "/members", "GET"},
		{"/v1.0/groups/" + groupID + "/owners", "GET"},
		{"/v1.0/applications/" + appObj + "/ownedObjects", "GET"},
		{"/v1.0/applications/" + appObj + "/passwordCredentials", "GET"},
		{"/v1.0/applications/" + appObj + "/keyCredentials", "GET"},
		{"/v1.0/servicePrincipals/" + spID + "/ownedObjects", "GET"},
		{"/v1.0/servicePrincipals/" + spID + "/passwordCredentials", "GET"},
		{"/v1.0/servicePrincipals/" + spID + "/keyCredentials", "GET"},
		{"/v1.0/servicePrincipals/" + spID + "/appRoleAssignedTo", "GET"},
		{"/v1.0/directoryRoles/" + roleID + "/members", "GET"},
		{"/v1.0/roleManagement/directory/roleDefinitions", "GET"},
		{"/v1.0/roleManagement/directory/roleAssignments", "GET"},
		{"/v1.0/policies/roleManagementPolicyAssignments", "GET"},
		{"/v1.0/applications/" + appObj, "GET, PATCH, DELETE"},
	}
	for _, tc := range getOnly {
		rec := graphReqAs(t, mux, root, http.MethodPost, tc.path, `{}`)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("POST %s status=%d body=%s", tc.path, rec.Code, rec.Body.String())
		}
		if allow := rec.Header().Get("Allow"); allow != tc.allow {
			t.Fatalf("POST %s Allow=%q want %q", tc.path, allow, tc.allow)
		}
		if code := graphCode(t, rec); code != "MethodNotAllowed" {
			t.Fatalf("POST %s code=%q body=%s", tc.path, code, rec.Body.String())
		}
	}
}

func TestGraphUnknownSubresourcesEnforceTargetReadGate(t *testing.T) {
	st := openStore(t)
	svc := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	mux := http.NewServeMux()
	svc.Mount(mux)
	root := authn.Principal{ID: "root", IsRoot: true}
	appObj := "55555555-5555-5555-5555-555555555555"
	appID := "66666666-6666-6666-6666-666666666666"
	spID := "77777777-7777-7777-7777-777777777777"
	suite := authn.Principal{ID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Audiences: []string{authn.AudienceGraph}}

	denyPaths := []string{
		"/v1.0/servicePrincipals/" + spID,
		"/v1.0/servicePrincipals/" + spID + "/appRoleAssignments",
		"/beta/servicePrincipals/" + spID + "/appRoleAssignments",
		"/v1.0/servicePrincipals/" + spID + "/ownedObjects",
		"/v1.0/servicePrincipals/" + spID + "/unknownCollection",
		"/v1.0/servicePrincipals/missing-sp/appRoleAssignments",
		"/v1.0/applications/" + appObj + "/appRoleAssignments",
		"/v1.0/applications/" + appID + "/ownedObjects",
		"/v1.0/applications/" + appObj + "/unknownCollection",
		"/v1.0/applications/missing-app/unknownCollection",
	}
	for _, path := range denyPaths {
		rec := graphReqAs(t, mux, suite, http.MethodGet, path, "")
		if rec.Code != http.StatusForbidden {
			t.Fatalf("suite %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		if code := graphCode(t, rec); code != "Authorization_RequestDenied" {
			t.Fatalf("suite %s code=%q body=%s", path, code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), `"value"`) {
			t.Fatalf("suite %s returned collection: %s", path, rec.Body.String())
		}
	}

	for _, path := range []string{
		"/v1.0/servicePrincipals/" + spID + "/appRoleAssignments",
		"/v1.0/servicePrincipals/" + spID + "/unknownCollection",
		"/v1.0/applications/" + appObj + "/appRoleAssignments",
		"/v1.0/applications/" + appObj + "/unknownCollection",
	} {
		rec := graphReqAs(t, mux, root, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("root %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if vals, ok := body["value"].([]any); !ok || len(vals) != 0 {
			t.Fatalf("root %s body=%s", path, rec.Body.String())
		}
	}
	for _, path := range []string{
		"/v1.0/servicePrincipals/missing-sp/appRoleAssignments",
		"/v1.0/applications/missing-app/unknownCollection",
	} {
		rec := graphReqAs(t, mux, root, http.MethodGet, path, "")
		if rec.Code != http.StatusNotFound {
			t.Fatalf("root %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		if code := graphCode(t, rec); code != "Request_ResourceNotFound" {
			t.Fatalf("root %s code=%q body=%s", path, code, rec.Body.String())
		}
	}

	// Application ownership permits reading the app's service principal and its
	// subresources; unrelated principals remain denied.
	if err := st.AddOwner(appObj, seededLabUserID, "user"); err != nil {
		t.Fatal(err)
	}
	owner := authn.Principal{ID: seededLabUserID, Audiences: []string{authn.AudienceGraph}}
	other := authn.Principal{ID: "abababab-abab-abab-abab-ababababab88", Audiences: []string{authn.AudienceGraph}}
	for _, path := range []string{
		"/v1.0/servicePrincipals/" + spID + "/appRoleAssignments",
		"/v1.0/servicePrincipals/" + spID + "/ownedObjects",
	} {
		rec := graphReqAs(t, mux, owner, http.MethodGet, path, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("owner %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		denied := graphReqAs(t, mux, other, http.MethodGet, path, "")
		if denied.Code != http.StatusForbidden {
			t.Fatalf("unrelated %s status=%d body=%s", path, denied.Code, denied.Body.String())
		}
	}

	// Retired Intake App owns Intake Worker; reading the worker SP's ownedObjects
	// follows that ownership, while an unrelated principal is denied.
	retiredAppID, err := st.UpsertEntraApp(config.DefaultTenantID, "", "Retired Intake App")
	if err != nil {
		t.Fatal(err)
	}
	retired, _, _ := st.GetEntraApp(config.DefaultTenantID, retiredAppID)
	workerAppID, err := st.UpsertEntraApp(config.DefaultTenantID, "", "Intake Worker")
	if err != nil {
		t.Fatal(err)
	}
	worker, _, _ := st.GetEntraApp(config.DefaultTenantID, workerAppID)
	workerSP, err := st.CreateServicePrincipal(config.DefaultTenantID, worker.AppID, worker.DisplayName)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.AddOwner(worker.ObjectID, retired.ObjectID, "application"); err != nil {
		t.Fatal(err)
	}
	retiredPrincipal := authn.Principal{ID: retired.ObjectID, Audiences: []string{authn.AudienceGraph}}
	owned := graphReqAs(t, mux, retiredPrincipal, http.MethodGet, "/v1.0/servicePrincipals/"+workerSP.ID+"/ownedObjects", "")
	if owned.Code != http.StatusOK {
		t.Fatalf("retired owner worker SP ownedObjects status=%d body=%s", owned.Code, owned.Body.String())
	}
	deniedOwned := graphReqAs(t, mux, other, http.MethodGet, "/v1.0/servicePrincipals/"+workerSP.ID+"/ownedObjects", "")
	if deniedOwned.Code != http.StatusForbidden {
		t.Fatalf("unrelated worker SP ownedObjects status=%d body=%s", deniedOwned.Code, deniedOwned.Body.String())
	}
}

func TestGraphDevicesAndSubscribedSkusRequireDirectoryRole(t *testing.T) {
	st := openStore(t)
	svc := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	mux := http.NewServeMux()
	svc.Mount(mux)
	root := authn.Principal{ID: "root", IsRoot: true}
	low := authn.Principal{ID: seededLabUserID, Audiences: []string{authn.AudienceGraph}}

	for _, path := range []string{
		"/v1.0/devices",
		"/beta/devices",
		"/v1.0/devices/d2222222-2222-2222-2222-222222222222",
		"/beta/devices/d2222222-2222-2222-2222-222222222222",
		"/v1.0/subscribedSkus",
		"/beta/subscribedSkus",
	} {
		rec := graphReqAs(t, mux, low, http.MethodGet, path, "")
		if rec.Code != http.StatusForbidden || graphCode(t, rec) != "Authorization_RequestDenied" {
			t.Fatalf("low %s status=%d body=%s", path, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), `"value"`) {
			t.Fatalf("low %s returned collection: %s", path, rec.Body.String())
		}
	}
	if rec := graphReqAs(t, mux, root, http.MethodGet, "/v1.0/devices", ""); rec.Code != http.StatusOK {
		t.Fatalf("root devices status=%d body=%s", rec.Code, rec.Body.String())
	}
	if rec := graphReqAs(t, mux, root, http.MethodGet, "/v1.0/devices/missing-device", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("root missing device status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec := graphReqAs(t, mux, root, http.MethodGet, "/v1.0/subscribedSkus", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"value":[]`) {
		t.Fatalf("root subscribedSkus status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPrivateKeyJWTRequiresMatchingX5tAndRejectsReplayAndBadTimes(t *testing.T) {
	st := openStore(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := &entra.Service{
		Store:      st,
		TenantID:   config.DefaultTenantID,
		PublicBase: "http://127.0.0.1:4599",
		Now:        func() time.Time { return now },
	}
	mux := http.NewServeMux()
	svc.Mount(mux)
	const appObj = "55555555-5555-5555-5555-555555555555"
	const appID = "66666666-6666-6666-6666-666666666666"
	const spID = "77777777-7777-7777-7777-777777777777"
	tokenPath := "/" + config.DefaultTenantID + "/oauth2/v2.0/token"
	tokenURL := "http://127.0.0.1:4599/" + config.DefaultTenantID + "/oauth2/v2.0/token"

	key, cert, certPEM := selfSignedCertPEM(t)
	if _, err := st.AddKeyCredential(appObj, "application", certPEM, "Verify", "AsymmetricX509Cert"); err != nil {
		t.Fatal(err)
	}
	key2, cert2, certPEM2 := selfSignedCertPEM(t)
	if _, err := st.AddKeyCredential(spID, "servicePrincipal", certPEM2, "Verify", "AsymmetricX509Cert"); err != nil {
		t.Fatal(err)
	}

	exchange := func(assertion string) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{
			"grant_type":            {"client_credentials"},
			"client_id":             {appID},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {assertion},
			"scope":                 {"https://graph.microsoft.com/.default"},
		}.Encode()
		return tokenPOST(t, mux, tokenPath, form)
	}
	claims := func(jti string) map[string]any {
		c := map[string]any{
			"iss": appID,
			"sub": appID,
			"aud": tokenURL,
			"iat": float64(now.Unix()),
			"nbf": float64(now.Unix()),
			"exp": float64(now.Add(10 * time.Minute).Unix()),
		}
		if jti != "" {
			c["jti"] = jti
		}
		return c
	}
	expectInvalidClient := func(label, assertion string) {
		t.Helper()
		rec := exchange(assertion)
		if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid_client") {
			t.Fatalf("%s status=%d body=%s", label, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "access_token") {
			t.Fatalf("%s minted token: %s", label, rec.Body.String())
		}
	}
	expectOK := func(label, assertion string) {
		t.Helper()
		rec := exchange(assertion)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "access_token") {
			t.Fatalf("%s status=%d body=%s", label, rec.Code, rec.Body.String())
		}
	}

	certX5t := map[string]string{"x5t#S256": x5tS256FromDER(cert.Raw)}
	valid := signTestRS256Assertion(t, key, "cert1", certX5t, claims("jti-cert-1"))
	expectOK("valid certificate assertion", valid)
	expectInvalidClient("replayed assertion", valid)

	sameJtiDifferentSig := signTestRS256Assertion(t, key, "cert1", certX5t, func() map[string]any {
		c := claims("jti-cert-1")
		c["exp"] = float64(now.Add(11 * time.Minute).Unix())
		return c
	}())
	expectInvalidClient("replayed jti", sameJtiDifferentSig)
	expectOK("fresh jti", signTestRS256Assertion(t, key, "cert1", certX5t, claims("jti-cert-2")))

	spCertX5t := map[string]string{"x5t#S256": x5tS256FromDER(cert2.Raw)}
	expectOK("registered service principal certificate", signTestRS256Assertion(t, key2, "cert2", spCertX5t, claims("jti-cert-3")))
	spkiX5t := map[string]string{"x5t#S256": spkiX5tS256(t, &key.PublicKey)}
	expectOK("spki DER thumbprint", signTestRS256Assertion(t, key, "cert1", spkiX5t, claims("jti-cert-4")))

	expectInvalidClient("missing x5t#S256", signTestRS256Assertion(t, key, "cert1", nil, claims("jti-cert-5")))
	expectInvalidClient("wrong x5t#S256", signTestRS256Assertion(t, key, "cert1", map[string]string{"x5t#S256": x5tS256FromDER([]byte("other"))}, claims("jti-cert-6")))
	expectInvalidClient("malformed x5t#S256", signTestRS256Assertion(t, key, "cert1", map[string]string{"x5t#S256": "not-base64!"}, claims("jti-cert-7")))
	expectInvalidClient("x5t of registered cert but signature by another key", signTestRS256Assertion(t, key, "cert1", spCertX5t, claims("jti-cert-8")))

	futureNbf := claims("jti-cert-9")
	futureNbf["nbf"] = float64(now.Add(10 * time.Minute).Unix())
	futureNbf["exp"] = float64(now.Add(30 * time.Minute).Unix())
	expectInvalidClient("future nbf", signTestRS256Assertion(t, key, "cert1", certX5t, futureNbf))

	withinSkew := claims("jti-cert-10")
	withinSkew["nbf"] = float64(now.Add(2 * time.Minute).Unix())
	withinSkew["exp"] = float64(now.Add(30 * time.Minute).Unix())
	expectOK("nbf within clock skew", signTestRS256Assertion(t, key, "cert1", certX5t, withinSkew))

	futureIat := claims("jti-cert-11")
	futureIat["iat"] = float64(now.Add(10 * time.Minute).Unix())
	futureIat["exp"] = float64(now.Add(30 * time.Minute).Unix())
	expectInvalidClient("future iat", signTestRS256Assertion(t, key, "cert1", certX5t, futureIat))

	expired := claims("jti-cert-12")
	expired["exp"] = float64(now.Add(-time.Minute).Unix())
	expectInvalidClient("expired assertion", signTestRS256Assertion(t, key, "cert1", certX5t, expired))

	noJti := signTestRS256Assertion(t, key, "cert1", certX5t, claims(""))
	expectOK("no-jti assertion first use", noJti)
	expectInvalidClient("no-jti assertion replay", noJti)
}

func TestPrivateKeyJWTWithPKCS8CredentialUsesSPKIThumbprint(t *testing.T) {
	st := openStore(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := &entra.Service{
		Store:      st,
		TenantID:   config.DefaultTenantID,
		PublicBase: "http://127.0.0.1:4599",
		Now:        func() time.Time { return now },
	}
	mux := http.NewServeMux()
	svc.Mount(mux)
	clientID, err := st.UpsertEntraApp(config.DefaultTenantID, "", "private-key-client")
	if err != nil {
		t.Fatal(err)
	}
	row, ok, err := st.GetEntraApp(config.DefaultTenantID, clientID)
	if err != nil || !ok {
		t.Fatalf("app row ok=%v err=%v", ok, err)
	}
	key, keyPEM := pkcs8PrivateKeyPEM(t)
	if _, err := st.AddKeyCredential(row.ObjectID, "application", keyPEM, "Verify", "AsymmetricX509Cert"); err != nil {
		t.Fatal(err)
	}
	tokenURL := "http://127.0.0.1:4599/" + config.DefaultTenantID + "/oauth2/v2.0/token"
	claims := func(jti string) map[string]any {
		return map[string]any{
			"iss": clientID,
			"sub": clientID,
			"aud": tokenURL,
			"iat": float64(now.Unix()),
			"nbf": float64(now.Unix()),
			"exp": float64(now.Add(10 * time.Minute).Unix()),
			"jti": jti,
		}
	}
	exchange := func(assertion string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type":            {"client_credentials"},
			"client_id":             {clientID},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {assertion},
			"scope":                 {"https://graph.microsoft.com/.default"},
		}.Encode()
		return tokenPOST(t, mux, "/"+config.DefaultTenantID+"/oauth2/v2.0/token", form)
	}
	valid := signTestRS256Assertion(t, key, "pkcs8", map[string]string{"x5t#S256": spkiX5tS256(t, &key.PublicKey)}, claims("pkcs8-1"))
	if rec := exchange(valid); rec.Code != http.StatusOK {
		t.Fatalf("pkcs8 spki assertion status=%d body=%s", rec.Code, rec.Body.String())
	}
	missing := signTestRS256Assertion(t, key, "pkcs8", nil, claims("pkcs8-2"))
	if rec := exchange(missing); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid_client") {
		t.Fatalf("pkcs8 missing x5t status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestFederatedAssertionRejectsFutureNbfAndIat(t *testing.T) {
	st := openStore(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	svc := &entra.Service{
		Store:      st,
		TenantID:   config.DefaultTenantID,
		PublicBase: "http://127.0.0.1:4599",
		Now:        func() time.Time { return now },
	}
	mux := http.NewServeMux()
	svc.Mount(mux)
	const appObj = "55555555-5555-5555-5555-555555555555"
	const appID = "66666666-6666-6666-6666-666666666666"
	const issuer = "http://127.0.0.1:4599/_noctaxris-az/oidc-lab"
	const aud = "api://AzureADTokenExchange"
	const subject = "repo:org/edge"
	if _, err := st.CreateFIC(appObj, "edge-fic", issuer, subject, []string{aud}, ""); err != nil {
		t.Fatal(err)
	}
	exchange := func(assertion string) *httptest.ResponseRecorder {
		form := url.Values{
			"grant_type":            {"client_credentials"},
			"client_id":             {appID},
			"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
			"client_assertion":      {assertion},
			"scope":                 {"https://graph.microsoft.com/.default"},
		}.Encode()
		return tokenPOST(t, mux, "/"+config.DefaultTenantID+"/oauth2/v2.0/token", form)
	}

	futureNbf, err := svc.MintLabOIDCAssertionClaims(subject, aud, map[string]any{"nbf": float64(now.Add(10 * time.Minute).Unix())})
	if err != nil {
		t.Fatal(err)
	}
	if rec := exchange(futureNbf); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid_client") {
		t.Fatalf("future federated nbf status=%d body=%s", rec.Code, rec.Body.String())
	}
	futureIat, err := svc.MintLabOIDCAssertionClaims(subject, aud, map[string]any{"iat": float64(now.Add(10 * time.Minute).Unix())})
	if err != nil {
		t.Fatal(err)
	}
	if rec := exchange(futureIat); rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "invalid_client") {
		t.Fatalf("future federated iat status=%d body=%s", rec.Code, rec.Body.String())
	}
	valid, err := svc.MintLabOIDCAssertionClaims(subject, aud, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rec := exchange(valid); rec.Code != http.StatusOK {
		t.Fatalf("valid federated assertion status=%d body=%s", rec.Code, rec.Body.String())
	}
}
