package acr_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
)

func acrPutRegistry(t *testing.T, base, name string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPut, base+"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/"+name,
		strings.NewReader(`{"location":"eastus","sku":{"name":"Basic"}}`))
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Content-Type", "application/json")
	res := mustDo(t, req)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put registry %s status=%d", name, res.StatusCode)
	}
}

func acrGetJSON(t *testing.T, base, path, bearer, host string) (int, map[string]any, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+path, nil)
	if host != "" {
		req.Host = host
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	res := mustDo(t, req)
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	return res.StatusCode, doc, string(raw)
}

func TestACRMetadataTimestampsPermissionsAndSigned(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	h := v2Handler(t, st)
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	acrPutRegistry(t, srv.URL, "meta")

	configBlob := []byte(`{"architecture":"arm64","os":"linux","created":"2026-11-30T08:40:00Z"}`)
	cfgSum := sha256.Sum256(configBlob)
	cfgDigest := "sha256:" + hex.EncodeToString(cfgSum[:])
	if err := st.PutACRBlob(cfgDigest, configBlob, "application/vnd.oci.image.config.v1+json"); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"` + cfgDigest + `","size":80},"layers":[]}`)
	manSum := sha256.Sum256(manifest)
	manDigest := "sha256:" + hex.EncodeToString(manSum[:])
	repoKey := "meta\x00app"
	if err := st.PutACRManifest(repoKey, "latest", manDigest, manifest, "application/vnd.oci.image.manifest.v1+json"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutACRManifest(repoKey, manDigest, manDigest, manifest, "application/vnd.oci.image.manifest.v1+json"); err != nil {
		t.Fatal(err)
	}

	// Root sees write/delete capabilities and real timestamps.
	code, doc, raw := acrGetJSON(t, srv.URL, "/acr/v1/app/_tags/latest", "tok", "meta.azurecr.io")
	if code != http.StatusOK {
		t.Fatalf("root tag metadata=%d %s", code, raw)
	}
	tag := doc["tag"].(map[string]any)
	created := tag["createdTime"].(string)
	if strings.HasPrefix(created, "1970-") {
		t.Fatalf("createdTime is epoch: %v", tag)
	}
	parsed, err := time.Parse(time.RFC3339, created)
	if err != nil || parsed.Year() < 2020 {
		t.Fatalf("createdTime=%q err=%v", created, err)
	}
	attrs := tag["changeableAttributes"].(map[string]any)
	if attrs["writeEnabled"] != true || attrs["deleteEnabled"] != true {
		t.Fatalf("root changeableAttributes=%#v", attrs)
	}
	if tag["signed"] != false {
		t.Fatalf("unsigned tag signed=%v", tag["signed"])
	}

	// Legacy rows with empty timestamps derive from the image config created time.
	if _, err := st.DB().Exec(`UPDATE acr_manifests SET created_at='', updated_at='' WHERE name=?`, repoKey); err != nil {
		t.Fatal(err)
	}
	code, doc, raw = acrGetJSON(t, srv.URL, "/acr/v1/app/_tags/latest", "tok", "meta.azurecr.io")
	if code != http.StatusOK {
		t.Fatalf("fallback tag metadata=%d %s", code, raw)
	}
	tag = doc["tag"].(map[string]any)
	if tag["createdTime"] != "2026-11-30T08:40:00Z" || tag["lastUpdateTime"] != "2026-11-30T08:40:00Z" {
		t.Fatalf("fallback timestamps created=%v updated=%v", tag["createdTime"], tag["lastUpdateTime"])
	}

	// Pull-only identity sees read/list true but write/delete false.
	if err := st.PutAccessToken(authn.HashToken("pull-tok"), "puller", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-pull", Scope: "/subscriptions/sub", RoleDefinitionID: authz.RoleAcrPull, PrincipalID: "puller",
	}); err != nil {
		t.Fatal(err)
	}
	code, doc, raw = acrGetJSON(t, srv.URL, "/acr/v1/app/_tags/latest", "pull-tok", "meta.azurecr.io")
	if code != http.StatusOK {
		t.Fatalf("pull tag metadata=%d %s", code, raw)
	}
	tag = doc["tag"].(map[string]any)
	attrs = tag["changeableAttributes"].(map[string]any)
	if attrs["writeEnabled"] != false || attrs["deleteEnabled"] != false || attrs["readEnabled"] != true || attrs["listEnabled"] != true {
		t.Fatalf("pull changeableAttributes=%#v", attrs)
	}
	code, doc, raw = acrGetJSON(t, srv.URL, "/acr/v1/app/_manifests/latest", "pull-tok", "meta.azurecr.io")
	if code != http.StatusOK {
		t.Fatalf("pull manifest metadata=%d %s", code, raw)
	}
	man := doc["manifest"].(map[string]any)
	attrs = man["changeableAttributes"].(map[string]any)
	if attrs["writeEnabled"] != false || attrs["deleteEnabled"] != false {
		t.Fatalf("pull manifest changeableAttributes=%#v", attrs)
	}

	// A stored signature referrer marks the tag and manifest as signed.
	sigManifest := []byte(`{"schemaVersion":2,"artifactType":"application/vnd.cncf.notary.signature","subject":{"digest":"` + manDigest + `"},"config":{"mediaType":"application/vnd.cncf.notary.signature"}}`)
	sigSum := sha256.Sum256(sigManifest)
	sigDigest := "sha256:" + hex.EncodeToString(sigSum[:])
	if err := st.PutACRManifest(repoKey, sigDigest, sigDigest, sigManifest, "application/vnd.oci.image.manifest.v1+json"); err != nil {
		t.Fatal(err)
	}
	code, doc, raw = acrGetJSON(t, srv.URL, "/acr/v1/app/_tags/latest", "tok", "meta.azurecr.io")
	if code != http.StatusOK || doc["tag"].(map[string]any)["signed"] != true {
		t.Fatalf("signed tag metadata=%d %s", code, raw)
	}
	code, doc, raw = acrGetJSON(t, srv.URL, "/acr/v1/app/_manifests/"+url.PathEscape(manDigest), "tok", "meta.azurecr.io")
	if code != http.StatusOK || doc["manifest"].(map[string]any)["signed"] != true {
		t.Fatalf("signed manifest metadata=%d %s", code, raw)
	}
}

func TestACRRegistryHostNipIOAllFlowsAndIsolation(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	h := v2Handler(t, st)
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for _, name := range []string{"ironvale", "ironvaleinternal"} {
		acrPutRegistry(t, srv.URL, name)
	}
	if err := st.PutAccessToken(authn.HashToken("suite-token"), "suite-user", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-release", Scope: "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/ironvale",
		RoleDefinitionID: authz.RoleAcrPull, PrincipalID: "suite-user",
	}); err != nil {
		t.Fatal(err)
	}
	// Seed one image under the release registry.
	man := []byte(`{"schemaVersion":2,"manifests":[]}`)
	put, _ := http.NewRequest(http.MethodPut, srv.URL+"/v2/repo/app/manifests/latest", strings.NewReader(string(man)))
	put.Host = "ironvale.azurecr.io"
	put.Header.Set("Authorization", "Bearer tok")
	put.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	pr := mustDo(t, put)
	pr.Body.Close()
	if pr.StatusCode != http.StatusCreated {
		t.Fatalf("seed manifest=%d", pr.StatusCode)
	}

	releaseHost := "ironvale.127.0.0.1.nip.io:32804"
	internalHost := "ironvaleinternal.127.0.0.1.nip.io:32804"
	check := func(method, path, bearer, host string, want int) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, nil)
		req.Host = host
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res := mustDo(t, req)
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("%s %s host=%s status=%d want=%d body=%s", method, path, host, res.StatusCode, want, raw)
		}
		return res.StatusCode, raw
	}

	// Ping follows the CLI login-server host.
	check(http.MethodGet, "/v2/", "suite-token", releaseHost, http.StatusOK)
	check(http.MethodGet, "/v2/", "suite-token", "ironvale.azurecr.io", http.StatusOK)
	check(http.MethodGet, "/v2/", "suite-token", internalHost, http.StatusForbidden)
	check(http.MethodGet, "/v2/", "suite-token", "", http.StatusForbidden)

	// Repo endpoints, tags and manifests use the same registry resolution.
	check(http.MethodGet, "/v2/repo/app/tags/list", "suite-token", releaseHost, http.StatusOK)
	check(http.MethodGet, "/v2/repo/app/manifests/latest", "suite-token", releaseHost, http.StatusOK)
	check(http.MethodGet, "/v2/repo/app/tags/list", "suite-token", internalHost, http.StatusForbidden)
	check(http.MethodGet, "/v2/repo/app/manifests/latest", "suite-token", internalHost, http.StatusForbidden)
	check(http.MethodGet, "/v2/_catalog", "suite-token", releaseHost, http.StatusForbidden)

	// OAuth exchange/token work on the nip.io host and remain registry-scoped.
	form := url.Values{"grant_type": {"access_token"}, "service": {releaseHost}, "access_token": {"suite-token"}}.Encode()
	ex, _ := http.NewRequest(http.MethodPost, srv.URL+"/oauth2/exchange", strings.NewReader(form))
	ex.Host = releaseHost
	ex.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	exRes := mustDo(t, ex)
	exRaw, _ := io.ReadAll(exRes.Body)
	exRes.Body.Close()
	if exRes.StatusCode != http.StatusOK {
		t.Fatalf("exchange=%d %s", exRes.StatusCode, exRaw)
	}
	var exBody struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(exRaw, &exBody); err != nil || exBody.RefreshToken == "" {
		t.Fatalf("exchange body=%s", exRaw)
	}
	tokenForm := url.Values{
		"grant_type":    {"refresh_token"},
		"service":       {releaseHost},
		"scope":         {"repository:repo/app:pull"},
		"refresh_token": {exBody.RefreshToken},
	}.Encode()
	tokReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/oauth2/token", strings.NewReader(tokenForm))
	tokReq.Host = releaseHost
	tokReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokRes := mustDo(t, tokReq)
	tokRaw, _ := io.ReadAll(tokRes.Body)
	tokRes.Body.Close()
	if tokRes.StatusCode != http.StatusOK {
		t.Fatalf("token=%d %s", tokRes.StatusCode, tokRaw)
	}
	var tokBody struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(tokRaw, &tokBody); err != nil || tokBody.AccessToken == "" {
		t.Fatalf("token body=%s", tokRaw)
	}
	check(http.MethodGet, "/v2/repo/app/manifests/latest", tokBody.AccessToken, releaseHost, http.StatusOK)
	check(http.MethodGet, "/v2/repo/other/manifests/latest", tokBody.AccessToken, releaseHost, http.StatusForbidden)

	// Dashed embedded IP form also resolves.
	check(http.MethodGet, "/v2/", "suite-token", "ironvale.127-0-0-1.nip.io:32804", http.StatusOK)
}

func acrJWTClaims(t *testing.T, token string) map[string]any {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("jwt payload decode: %v", err)
	}
	var claims map[string]any
	if err := json.Unmarshal(raw, &claims); err != nil {
		t.Fatalf("jwt payload json: %v", err)
	}
	return claims
}

func TestACROAuthServiceClaimsDoNotReflectInternalOrUnknownHosts(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	h := v2Handler(t, st)
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	acrPutRegistry(t, srv.URL, "ironvale")
	if err := st.PutAccessToken(authn.HashToken("suite-token"), "suite-user", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-pull", Scope: "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/ironvale",
		RoleDefinitionID: authz.RoleAcrPull, PrincipalID: "suite-user",
	}); err != nil {
		t.Fatal(err)
	}

	exchange := func(host string) (int, map[string]any) {
		t.Helper()
		form := url.Values{"grant_type": {"access_token"}, "access_token": {"suite-token"}}.Encode()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/oauth2/exchange", strings.NewReader(form))
		req.Host = host
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res := mustDo(t, req)
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		var body struct {
			RefreshToken string `json:"refresh_token"`
		}
		_ = json.Unmarshal(raw, &body)
		if body.RefreshToken == "" {
			return res.StatusCode, map[string]any{"raw": string(raw)}
		}
		return res.StatusCode, acrJWTClaims(t, body.RefreshToken)
	}

	// Unknown Host is normalized to the canonical ACR service in signed claims.
	code, claims := exchange("evil.example")
	if code != http.StatusOK || claims["service"] != authn.AudienceACRService {
		t.Fatalf("unknown host exchange code=%d claims=%#v", code, claims)
	}
	if iss, _ := claims["iss"].(string); strings.Contains(iss, "evil.example") {
		t.Fatalf("issuer reflected unknown host: %v", claims)
	}

	// Internal loopback listener port is never reflected into claims or challenges.
	code, claims = exchange("127.0.0.1:4599")
	if code != http.StatusOK || claims["service"] != authn.AudienceACRService {
		t.Fatalf("internal host exchange code=%d claims=%#v", code, claims)
	}
	if iss, _ := claims["iss"].(string); strings.Contains(iss, "4599") {
		t.Fatalf("issuer leaked internal port: %v", claims)
	}

	// A real registry host stays as the service so CLI flows keep working.
	code, claims = exchange("ironvale.127.0.0.1.nip.io:32804")
	if code != http.StatusOK || claims["service"] != "ironvale.127.0.0.1.nip.io:32804" {
		t.Fatalf("nip host exchange code=%d claims=%#v", code, claims)
	}

	tokenReq := func(host, service string) (int, map[string]any) {
		t.Helper()
		form := url.Values{
			"grant_type":   {"access_token"},
			"access_token": {"suite-token"},
			"scope":        {"repository:repo/app:pull"},
		}
		if service != "" {
			form.Set("service", service)
		}
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/oauth2/token", strings.NewReader(form.Encode()))
		req.Host = host
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res := mustDo(t, req)
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		var body struct {
			Token string `json:"access_token"`
		}
		_ = json.Unmarshal(raw, &body)
		if body.Token == "" {
			return res.StatusCode, map[string]any{"raw": string(raw)}
		}
		return res.StatusCode, acrJWTClaims(t, body.Token)
	}

	// Explicit internal service is normalized instead of being embedded in claims.
	code, claims = tokenReq("127.0.0.1:4599", "127.0.0.1:4599")
	if code != http.StatusOK || claims["service"] != authn.AudienceACRService {
		t.Fatalf("internal token service code=%d claims=%#v", code, claims)
	}
	// Unknown explicit service is normalized to the request's canonical service rather than reflected.
	code, claims = tokenReq("evil.example", "evil.example")
	if code != http.StatusOK || claims["service"] != authn.AudienceACRService {
		t.Fatalf("unknown token service code=%d claims=%#v", code, claims)
	}
	if iss, _ := claims["iss"].(string); strings.Contains(iss, "evil.example") || strings.Contains(iss, "4599") {
		t.Fatalf("token issuer reflected host: %#v", claims)
	}
	// Another registry service is still rejected for a known registry host.
	if code, body := tokenReq("ironvale.azurecr.io", "evil.azurecr.io"); code != http.StatusBadRequest {
		t.Fatalf("mismatched service code=%d body=%#v", code, body)
	}
	// A canonical service on an internal Host is clean.
	code, claims = tokenReq("127.0.0.1:4599", authn.AudienceACRService)
	if code != http.StatusOK || claims["service"] != authn.AudienceACRService {
		t.Fatalf("canonical token service code=%d claims=%#v", code, claims)
	}

	// The auth challenge uses the canonical service and avoids the internal port.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:4599/v2/", nil)
	req.Host = "127.0.0.1:4599"
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth status=%d", rec.Code)
	}
	wa := rec.Header().Get("WWW-Authenticate")
	if strings.Contains(wa, "4599") || !strings.Contains(wa, `service="`+authn.AudienceACRService+`"`) {
		t.Fatalf("unexpected WWW-Authenticate %q", wa)
	}
}
