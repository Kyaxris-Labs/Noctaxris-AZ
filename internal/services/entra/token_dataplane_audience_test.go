package entra_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func TestDataPlaneOnBehalfOfAudiences(t *testing.T) {
	st := openStore(t)
	_, mux := newEntraMux(t, st)
	armAccess, armRefresh, oid := directoryUserARMToken(t, mux)

	vaultAccess, vaultRefresh := assertOnBehalfMint(t, mux, armAccess, oid, "scope", authn.AudienceVault+"/.default", authn.AudienceVault)
	storageAccess, _ := assertOnBehalfMint(t, mux, armAccess, oid, "scope", authn.AudienceStorage+"/.default", authn.AudienceStorage)
	if vaultAccess == "" || storageAccess == "" || vaultRefresh == "" {
		t.Fatal("expected minted access and refresh tokens")
	}

	assertOnBehalfRejected(t, mux, armAccess, "resource", authn.AudienceARM)
	assertOnBehalfRejected(t, mux, armAccess, "", "")
	assertOnBehalfRejected(t, mux, armAccess, "scope", authn.AudienceGraph+"/.default")
	assertOnBehalfRejected(t, mux, armAccess, "resource", authn.AudienceEventGrid)

	switched := tokenPOST(t, mux, tokenPath(), url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {vaultRefresh},
		"client_id":     {onBehalfClientID},
		"scope":         {authn.AudienceStorage + "/.default"},
	}.Encode())
	if switched.Code != http.StatusBadRequest || oauthError(t, switched) != "invalid_grant" {
		t.Fatalf("vault refresh must not switch audience: %d %s", switched.Code, switched.Body.String())
	}
	if _, ok := oauthBody(t, switched)["access_token"]; ok {
		t.Fatal("rejected refresh minted an access token")
	}

	kept := tokenPOST(t, mux, tokenPath(), url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {vaultRefresh},
		"client_id":     {onBehalfClientID},
	}.Encode())
	if kept.Code != http.StatusOK {
		t.Fatalf("vault refresh without scope: %d %s", kept.Code, kept.Body.String())
	}
	if aud, gotOID := tokenAudienceAndOID(t, oauthBody(t, kept)); aud != authn.AudienceVault || gotOID != oid {
		t.Fatalf("kept vault refresh aud=%q oid=%q want aud=%q oid=%q", aud, gotOID, authn.AudienceVault, oid)
	}

	armSwitch := tokenPOST(t, mux, tokenPath(), url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {armRefresh},
		"client_id":     {"lab-client"},
		"scope":         {authn.AudienceVault + "/.default"},
	}.Encode())
	if armSwitch.Code != http.StatusBadRequest || oauthError(t, armSwitch) != "invalid_grant" {
		t.Fatalf("ARM refresh must not mint vault: %d %s", armSwitch.Code, armSwitch.Body.String())
	}
	if _, ok := oauthBody(t, armSwitch)["access_token"]; ok {
		t.Fatal("rejected ARM refresh minted an access token")
	}

	unknown := tokenPOST(t, mux, tokenPath(), onBehalfForm("not-a-token", "scope", authn.AudienceVault+"/.default"))
	if unknown.Code != http.StatusBadRequest || oauthError(t, unknown) != "invalid_grant" {
		t.Fatalf("unknown assertion: %d %s", unknown.Code, unknown.Body.String())
	}
	if _, ok := oauthBody(t, unknown)["access_token"]; ok {
		t.Fatal("unknown assertion minted an access token")
	}

	asRefresh := tokenPOST(t, mux, tokenPath(), onBehalfForm(armRefresh, "scope", authn.AudienceVault+"/.default"))
	if asRefresh.Code != http.StatusBadRequest || oauthError(t, asRefresh) != "invalid_grant" {
		t.Fatalf("refresh token assertion: %d %s", asRefresh.Code, asRefresh.Body.String())
	}

	assertOnBehalfRejected(t, mux, vaultAccess, "scope", authn.AudienceStorage+"/.default")
	graphAccess, _, _ := directoryUserToken(t, mux, authn.AudienceGraph+"/.default", authn.AudienceGraph)
	assertOnBehalfRejected(t, mux, graphAccess, "scope", authn.AudienceVault+"/.default")

	withoutUse := tokenPOST(t, mux, tokenPath(), url.Values{
		"grant_type": {grantJWTBearer()},
		"assertion":  {armAccess},
		"scope":      {authn.AudienceVault + "/.default"},
	}.Encode())
	if withoutUse.Code != http.StatusBadRequest || oauthError(t, withoutUse) != "unsupported_grant_type" {
		t.Fatalf("jwt-bearer without requested_token_use: %d %s", withoutUse.Code, withoutUse.Body.String())
	}
	if _, ok := oauthBody(t, withoutUse)["access_token"]; ok {
		t.Fatal("jwt-bearer without requested_token_use minted an access token")
	}
}

func TestOnBehalfOfAssertionAudienceBoundaries(t *testing.T) {
	st := openStore(t)
	svc, mux := newEntraMux(t, st)
	armAccess, _, oid := directoryUserARMToken(t, mux)
	vaultScope := authn.AudienceVault + "/.default"

	legacyAccess, _, legacyOID := directoryUserToken(t, mux, authn.AudienceARMLegacy+"/.default", authn.AudienceARMLegacy)
	assertOnBehalfMint(t, mux, legacyAccess, legacyOID, "scope", vaultScope, authn.AudienceVault)

	pureARM := unsignedCompactJWT(t, []any{authn.AudienceARM + "/", authn.AudienceARMLegacy})
	if err := st.PutAccessToken(authn.HashToken(pureARM), oid, time.Now().UTC().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	assertOnBehalfMint(t, mux, pureARM, oid, "resource", authn.AudienceStorage+"/", authn.AudienceStorage)

	mixed := []any{
		[]any{authn.AudienceVault, authn.AudienceARM},
		[]any{authn.AudienceARM, authn.AudienceStorage},
		[]any{authn.AudienceGraph, authn.AudienceARM},
		[]any{authn.AudienceEventGrid, authn.AudienceARMLegacy},
	}
	for _, aud := range mixed {
		tok := unsignedCompactJWT(t, aud)
		if err := st.PutAccessToken(authn.HashToken(tok), oid, time.Now().UTC().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		assertOnBehalfRejected(t, mux, tok, "scope", vaultScope)
	}

	tampered := replaceJWTPayload(t, armAccess, map[string]any{"aud": authn.AudienceARM, "oid": "other-principal"})
	assertOnBehalfRejected(t, mux, tampered, "scope", vaultScope)

	emptyAud, _, err := svc.MintAccessToken(oid, "")
	if err != nil {
		t.Fatal(err)
	}
	assertOnBehalfRejected(t, mux, emptyAud, "scope", vaultScope)

	for _, aud := range []string{
		authn.AudienceARM + " " + authn.AudienceVault,
		authn.AudienceARM + "/subscriptions/example",
		authn.AudienceARM + ".evil.example",
		authn.AudienceVault,
		authn.AudienceStorage,
		authn.AudienceGraph,
		authn.AudienceEventGrid,
	} {
		tok, _, err := svc.MintAccessToken(oid, aud)
		if err != nil {
			t.Fatal(err)
		}
		assertOnBehalfRejected(t, mux, tok, "scope", vaultScope)
	}
}

func TestOnBehalfOfScopeResourceDoesNotSmuggle(t *testing.T) {
	st := openStore(t)
	_, mux := newEntraMux(t, st)
	armAccess, _, oid := directoryUserARMToken(t, mux)

	rejected := []url.Values{
		onBehalfValues(armAccess, "scope", authn.AudienceGraph+" "+authn.AudienceVault),
		onBehalfValues(armAccess, "scope", authn.AudienceGraph+"/.default"),
		onBehalfValues(armAccess, "scope", authn.AudienceVault+".evil.example/.default"),
		onBehalfValues(armAccess, "scope", authn.AudienceVault+"/secrets"),
		onBehalfValues(armAccess, "scope", authn.AudienceVault+"/secrets/.default"),
		onBehalfValues(armAccess, "scope", "https://VAULT.AZURE.NET/.default"),
		onBehalfValues(armAccess, "scope", authn.AudienceVault+"/.default/"),
		onBehalfValues(armAccess, "scope", authn.AudienceVault+"/user_impersonation"),
		onBehalfValues(armAccess, "scope", authn.AudienceARM+"/.default"),
		onBehalfValues(armAccess, "scope", "/.default"),
		onBehalfValues(armAccess, "scope", authn.AudienceVault+"/.default "+authn.AudienceGraph+"/.default"),
		onBehalfValues(armAccess, "resource", authn.AudienceEventGrid),
		{
			"grant_type":          {grantJWTBearer()},
			"requested_token_use": {"on_behalf_of"},
			"assertion":           {armAccess},
			"scope":               {authn.AudienceGraph + "/.default"},
			"resource":            {authn.AudienceVault},
		},
	}
	for _, form := range rejected {
		rec := tokenPOST(t, mux, tokenPath(), form.Encode())
		if rec.Code != http.StatusBadRequest || oauthError(t, rec) != "invalid_grant" {
			t.Fatalf("smuggled audience: %d %s", rec.Code, rec.Body.String())
		}
		if _, ok := oauthBody(t, rec)["access_token"]; ok {
			t.Fatalf("smuggled audience minted a token: %s", rec.Body.String())
		}
	}

	kept := tokenPOST(t, mux, tokenPath(), url.Values{
		"grant_type":          {grantJWTBearer()},
		"requested_token_use": {"on_behalf_of"},
		"assertion":           {armAccess},
		"client_id":           {onBehalfClientID},
		"scope":               {authn.AudienceVault + " " + authn.AudienceGraph + "/.default"},
		"resource":            {authn.AudienceGraph},
	}.Encode())
	if kept.Code != http.StatusOK {
		t.Fatalf("first vault scope: %d %s", kept.Code, kept.Body.String())
	}
	if aud, gotOID := tokenAudienceAndOID(t, oauthBody(t, kept)); aud != authn.AudienceVault || gotOID != oid {
		t.Fatalf("first vault scope aud=%q oid=%q", aud, gotOID)
	}
}

func TestOnBehalfOfExpiredAssertionDoesNotMint(t *testing.T) {
	st := openStore(t)
	svc, mux := newEntraMux(t, st)
	armAccess, _, _ := directoryUserARMToken(t, mux)
	svc.Now = func() time.Time { return time.Now().UTC().Add(2 * time.Hour) }
	rec := tokenPOST(t, mux, tokenPath(), onBehalfForm(armAccess, "scope", authn.AudienceVault+"/.default"))
	if rec.Code != http.StatusBadRequest || oauthError(t, rec) != "invalid_grant" {
		t.Fatalf("expired assertion: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok := oauthBody(t, rec)["access_token"]; ok {
		t.Fatal("expired assertion minted an access token")
	}
}

func unsignedCompactJWT(t *testing.T, aud any) string {
	t.Helper()
	payload, err := json.Marshal(map[string]any{"aud": aud})
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc(payload) + ".sig"
}

func replaceJWTPayload(t *testing.T, token string, claims map[string]any) string {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token parts=%d", len(parts))
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	parts[1] = base64.RawURLEncoding.EncodeToString(payload)
	parts[2] = parts[2] + "x"
	return strings.Join(parts, ".")
}

const onBehalfClientID = "lab-obo-client"

func onBehalfValues(assertion, audienceKey, audienceValue string) url.Values {
	form := url.Values{
		"grant_type":          {grantJWTBearer()},
		"requested_token_use": {"on_behalf_of"},
		"assertion":           {assertion},
		"client_id":           {onBehalfClientID},
	}
	if audienceKey != "" {
		form.Set(audienceKey, audienceValue)
	}
	return form
}

func directoryUserARMToken(t *testing.T, mux http.Handler) (access, refresh, oid string) {
	t.Helper()
	access, refresh, oid = directoryUserToken(t, mux, authn.AudienceARM+"/.default", authn.AudienceARM)
	return access, refresh, oid
}

func directoryUserToken(t *testing.T, mux http.Handler, scope, wantAud string) (access, refresh, oid string) {
	t.Helper()
	rec := tokenPOST(t, mux, tokenPath(), url.Values{
		"grant_type": {"password"},
		"username":   {"lab-user@lab.local"},
		"password":   {store.SeededLabUserPassword},
		"client_id":  {"lab-client"},
		"scope":      {scope},
	}.Encode())
	if rec.Code != http.StatusOK {
		t.Fatalf("password grant %d %s", rec.Code, rec.Body.String())
	}
	body := oauthBody(t, rec)
	access, _ = body["access_token"].(string)
	refresh, _ = body["refresh_token"].(string)
	if access == "" || refresh == "" {
		t.Fatalf("password grant missing tokens: %#v", body)
	}
	aud, oid := tokenAudienceAndOID(t, body)
	if aud != wantAud || oid == "" {
		t.Fatalf("password grant aud=%q oid=%q", aud, oid)
	}
	return access, refresh, oid
}

func assertOnBehalfMint(t *testing.T, mux http.Handler, assertion, wantOID, audienceKey, audienceValue, wantAud string) (access, refresh string) {
	t.Helper()
	rec := tokenPOST(t, mux, tokenPath(), onBehalfForm(assertion, audienceKey, audienceValue))
	if rec.Code != http.StatusOK {
		t.Fatalf("on-behalf-of %s=%s: %d %s", audienceKey, audienceValue, rec.Code, rec.Body.String())
	}
	body := oauthBody(t, rec)
	access, _ = body["access_token"].(string)
	refresh, _ = body["refresh_token"].(string)
	if access == "" || refresh == "" {
		t.Fatalf("on-behalf-of missing tokens: %#v", body)
	}
	aud, oid := tokenAudienceAndOID(t, body)
	if aud != wantAud || oid != wantOID {
		t.Fatalf("on-behalf-of aud=%q oid=%q want aud=%q oid=%q", aud, oid, wantAud, wantOID)
	}
	return access, refresh
}

func assertOnBehalfRejected(t *testing.T, mux http.Handler, assertion, audienceKey, audienceValue string) {
	t.Helper()
	rec := tokenPOST(t, mux, tokenPath(), onBehalfForm(assertion, audienceKey, audienceValue))
	if rec.Code != http.StatusBadRequest || oauthError(t, rec) != "invalid_grant" {
		t.Fatalf("on-behalf-of %s=%q: %d %s", audienceKey, audienceValue, rec.Code, rec.Body.String())
	}
	if _, ok := oauthBody(t, rec)["access_token"]; ok {
		t.Fatalf("rejected audience %q minted an access token", audienceValue)
	}
}

func onBehalfForm(assertion, audienceKey, audienceValue string) string {
	return onBehalfValues(assertion, audienceKey, audienceValue).Encode()
}

func grantJWTBearer() string {
	return "urn:ietf:params:oauth:grant-type:jwt-bearer"
}

func tokenPath() string {
	return "/" + config.DefaultTenantID + "/oauth2/v2.0/token"
}

func oauthBody(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("token response: %v body=%s", err, rec.Body.String())
	}
	return body
}

func oauthError(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	err, _ := oauthBody(t, rec)["error"].(string)
	return err
}

func tokenAudienceAndOID(t *testing.T, body map[string]any) (aud, oid string) {
	t.Helper()
	tok, _ := body["access_token"].(string)
	_, claims, err := authn.DecodeJWTUnverified(tok)
	if err != nil {
		t.Fatal(err)
	}
	return authn.ClaimString(claims, "aud"), authn.ClaimString(claims, "oid")
}
