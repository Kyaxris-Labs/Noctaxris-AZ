package entra_test

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func TestRefreshTokenBoundToClient(t *testing.T) {
	st := openStore(t)
	_, mux := newEntraMux(t, st)
	path := "/" + config.DefaultTenantID + "/oauth2/v2.0/token"

	issue := func(clientID string) string {
		t.Helper()
		form := url.Values{
			"grant_type": {"password"},
			"username":   {"lab-user@lab.local"},
			"password":   {store.SeededLabUserPassword},
			"scope":      {"https://graph.microsoft.com/.default"},
		}
		if clientID != "" {
			form.Set("client_id", clientID)
		}
		rec := tokenPOST(t, mux, path, form.Encode())
		if rec.Code != http.StatusOK {
			t.Fatalf("issue %q: %d %s", clientID, rec.Code, rec.Body.String())
		}
		rt, _ := oauthBody(t, rec)["refresh_token"].(string)
		if rt == "" {
			t.Fatalf("issue %q missing refresh token", clientID)
		}
		return rt
	}

	rt := issue("public-cli")
	for _, form := range []url.Values{
		{"grant_type": {"refresh_token"}, "refresh_token": {rt}},
		{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {"other-client"}},
	} {
		rec := tokenPOST(t, mux, path, form.Encode())
		if rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "access_token") {
			t.Fatalf("unbound/mismatched refresh minted: %d %s", rec.Code, rec.Body.String())
		}
	}
	// Public client refresh has no client_secret and keeps working with its bound client_id.
	rec := tokenPOST(t, mux, path, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rt},
		"client_id":     {"public-cli"},
	}.Encode())
	if rec.Code != http.StatusOK {
		t.Fatalf("bound public refresh: %d %s", rec.Code, rec.Body.String())
	}
	refreshed := oauthBody(t, rec)
	if aud, oid := tokenAudienceAndOID(t, refreshed); aud != authn.AudienceGraph || oid == "" {
		t.Fatalf("refreshed aud=%q oid=%q", aud, oid)
	}
	nextRT, _ := refreshed["refresh_token"].(string)
	if nextRT == "" || nextRT == rt {
		t.Fatalf("expected rotated refresh token, got %q", nextRT)
	}
	if rec := tokenPOST(t, mux, path, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {nextRT},
		"client_id":     {"other-client"},
	}.Encode()); rec.Code == http.StatusOK {
		t.Fatalf("rotated refresh accepted for another client: %d %s", rec.Code, rec.Body.String())
	}

	// Legacy issuance without client_id produces an unusable refresh token.
	unbound := issue("")
	for _, clientID := range []string{"", "public-cli"} {
		form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {unbound}}
		if clientID != "" {
			form.Set("client_id", clientID)
		}
		if rec := tokenPOST(t, mux, path, form.Encode()); rec.Code == http.StatusOK {
			t.Fatalf("unbound refresh with client_id=%q minted: %d %s", clientID, rec.Code, rec.Body.String())
		}
	}
}

func TestClientCredentialsScopeAndAudienceValidation(t *testing.T) {
	st := openStore(t)
	_, mux := newEntraMux(t, st)
	const appID = "66666666-6666-6666-6666-666666666666"
	secret := addClientSecret(t, st, config.DefaultTenantID, appID)
	path := "/" + config.DefaultTenantID + "/oauth2/v2.0/token"

	for _, scope := range []string{
		"https://management.azure.com/.default offline_access",
		"openid profile offline_access https://management.azure.com/.default",
		authn.AudienceARM,
	} {
		rec := tokenPOST(t, mux, path, url.Values{
			"grant_type":    {"client_credentials"},
			"client_id":     {appID},
			"client_secret": {secret},
			"scope":         {scope},
		}.Encode())
		if rec.Code != http.StatusOK {
			t.Fatalf("scope %q: %d %s", scope, rec.Code, rec.Body.String())
		}
		if aud, _ := tokenAudienceAndOID(t, oauthBody(t, rec)); aud != authn.AudienceARM {
			t.Fatalf("scope %q aud=%q", scope, aud)
		}
	}

	for _, form := range []url.Values{
		{"grant_type": {"client_credentials"}, "client_id": {appID}, "client_secret": {secret}},
		{"grant_type": {"client_credentials"}, "client_id": {appID}, "client_secret": {secret}, "scope": {"https://evil.example/.default"}},
		{"grant_type": {"client_credentials"}, "client_id": {appID}, "client_secret": {secret}, "scope": {"https://management.azure.com/subscriptions"}},
		{"grant_type": {"client_credentials"}, "client_id": {appID}, "client_secret": {secret}, "scope": {"https://ci.northbeam.dev/_lab/oidc-lab"}},
	} {
		rec := tokenPOST(t, mux, path, form.Encode())
		if rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "access_token") {
			t.Fatalf("unsupported scope minted token: %d %s", rec.Code, rec.Body.String())
		}
	}

	// HTTP Basic client authentication (client_secret_basic) works too.
	body := url.Values{"grant_type": {"client_credentials"}, "scope": {"https://management.azure.com/.default"}}.Encode()
	req := newFormRequest(path, body)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(appID)+":"+url.QueryEscape(secret))))
	rec := serveRequest(mux, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("client_secret_basic: %d %s", rec.Code, rec.Body.String())
	}

	// The configured local origin is accepted as the Microsoft Graph resource id
	// alias used by local Azure CLI / Az PowerShell cloud registration.
	graphRec := tokenPOST(t, mux, path, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {appID},
		"client_secret": {secret},
		"scope":         {"http://127.0.0.1:4599/.default"},
	}.Encode())
	if graphRec.Code != http.StatusOK {
		t.Fatalf("lab graph resource alias: %d %s", graphRec.Code, graphRec.Body.String())
	}
	tok, _ := oauthBody(t, graphRec)["access_token"].(string)
	parsed, err := (&authn.Authenticator{Tokens: st}).AuthenticateToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.AllowsGraph() || parsed.AllowsARM() {
		t.Fatalf("lab graph audience principal %+v", parsed)
	}
}

func TestOnBehalfOfRejectsClientCredentialsAssertion(t *testing.T) {
	st := openStore(t)
	_, mux := newEntraMux(t, st)
	const appID = "66666666-6666-6666-6666-666666666666"
	secret := addClientSecret(t, st, config.DefaultTenantID, appID)
	path := "/" + config.DefaultTenantID + "/oauth2/v2.0/token"
	cc := tokenPOST(t, mux, path, url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {appID},
		"client_secret": {secret},
		"scope":         {"https://management.azure.com/.default"},
	}.Encode())
	if cc.Code != http.StatusOK {
		t.Fatalf("client credentials: %d %s", cc.Code, cc.Body.String())
	}
	arm, _ := oauthBody(t, cc)["access_token"].(string)
	rec := tokenPOST(t, mux, path, url.Values{
		"grant_type":          {"urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"requested_token_use": {"on_behalf_of"},
		"assertion":           {arm},
		"client_id":           {"middle-tier"},
		"scope":               {authn.AudienceVault + "/.default"},
	}.Encode())
	if rec.Code != http.StatusBadRequest || oauthError(t, rec) != "invalid_grant" {
		t.Fatalf("app-only assertion exchanged: %d %s", rec.Code, rec.Body.String())
	}
	if _, minted := oauthBody(t, rec)["access_token"]; minted {
		t.Fatalf("app-only assertion minted a cross-service token: %s", rec.Body.String())
	}
}

func newFormRequest(path, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func serveRequest(mux http.Handler, req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}
