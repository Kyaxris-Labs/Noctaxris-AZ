package entra

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

const (
	defaultExpiresIn         = 3600
	defaultEntraIssuerOrigin = "https://login.microsoftonline.com"
)

// Service serves Microsoft Entra ID OAuth2 / OIDC theatre.
type Service struct {
	Store             *store.Store
	TenantID          string
	PublicBase        string // e.g. http://127.0.0.1:4599
	FollowRequestHost bool   // advertise request Host in discovery endpoints and lab iss
	StripProduct      bool   // prefer /_lab/oidc-lab issuer when true
	LabOIDCIssuer     string // pinned lab OIDC issuer URL (issuer identity and minted iss)
	Now               func() time.Time
	AuditNow          func() time.Time

	mu   sync.Mutex
	kid  string
	priv *rsa.PrivateKey
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now().UTC()
}

func (s *Service) auditNow() time.Time {
	if s.AuditNow != nil {
		return s.AuditNow().UTC()
	}
	return time.Now().UTC()
}

func (s *Service) base() string {
	b := strings.TrimRight(strings.TrimSpace(s.PublicBase), "/")
	if b == "" {
		b = "http://127.0.0.1:4599"
	}
	return b
}

func (s *Service) ensureKey() (string, *rsa.PrivateKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.priv != nil && s.kid != "" {
		return s.kid, s.priv, nil
	}
	kid, priv, err := s.Store.EnsureEntraSigningKey()
	if err != nil {
		return "", nil, err
	}
	s.kid, s.priv = kid, priv
	return kid, priv, nil
}

// VerifyAccessToken implements authn.JWTVerifier.
func (s *Service) VerifyAccessToken(token string, now time.Time) (principalID string, ok bool, err error) {
	claims, ok, err := s.VerifyAccessTokenClaims(token, now)
	if err != nil || !ok {
		return "", false, err
	}
	id := authn.PrincipalFromJWTClaims(claims)
	if id == "" {
		return "", false, nil
	}
	return id, true, nil
}

// VerifyAccessTokenClaims implements authn.JWTClaimsVerifier.
func (s *Service) VerifyAccessTokenClaims(token string, now time.Time) (claims map[string]any, ok bool, err error) {
	_, priv, err := s.ensureKey()
	if err != nil {
		return nil, false, err
	}
	claims, err = authn.VerifyRS256JWT(&priv.PublicKey, token, now)
	if err != nil {
		return nil, false, nil
	}
	return claims, true, nil
}

// MintAccessToken issues an RS256 lab JWT and records its hash for opaque lookup compatibility.
// Empty audience is preserved (not defaulted to ARM). For app/SP principals, oid is the
// service principal object id when one exists; appid/azp stay the application (client) id.
func (s *Service) MintAccessToken(principalID, audience string) (token string, expiresIn int, err error) {
	return s.mintAccessToken(principalID, audience, s.base())
}

// MintAccessTokenForIdentity issues a token for a managed identity where the
// client (application) id differs from the service principal object id.
func (s *Service) MintAccessTokenForIdentity(principalID, clientID, audience string) (token string, expiresIn int, err error) {
	return s.mintAccessTokenIdentity(principalID, clientID, audience, s.base())
}

// EntraIssuerOrigin is the single origin used in every Entra access-token
// `iss` and in Entra OIDC metadata. A configured non-loopback public base is
// kept; otherwise the public Microsoft identity host is used so tokens minted
// from live requests, IMDS, device flows, and provisioning share one issuer.
func (s *Service) EntraIssuerOrigin() string {
	base := strings.TrimRight(strings.TrimSpace(s.base()), "/")
	if base == "" || isLoopbackHTTPOrigin(base) {
		return defaultEntraIssuerOrigin
	}
	return base
}

// CanonicalEntraIssuer is the only Entra v2 issuer this deployment emits.
func (s *Service) CanonicalEntraIssuer() string {
	return s.EntraIssuerOrigin() + "/" + s.appTenant() + "/v2.0"
}

// normalizeGraphAudience maps a local-origin audience alias accepted for Azure
// CLI/Az PowerShell Graph resource registration to the canonical Graph
// resource. Standard Azure audiences are preserved.
func (s *Service) normalizeGraphAudience(audience, origin string) string {
	if authn.IsSupportedAudience(audience) {
		return audience
	}
	audNorm, ok := config.NormalizeIssuerURL(audience)
	if !ok {
		return audience
	}
	if strings.TrimSpace(origin) == "" {
		origin = s.base()
	}
	for _, candidate := range []string{origin, s.base()} {
		originNorm, ok := config.NormalizeIssuerURL(candidate)
		if ok && audNorm == originNorm {
			return authn.AudienceGraph
		}
	}
	return audience
}

// MintAccessTokenForIdentityFromRequest mints a managed identity token with the
// canonical Entra issuer regardless of the internal listener address.
func (s *Service) MintAccessTokenForIdentityFromRequest(principalID, clientID, audience string, r *http.Request) (token string, expiresIn int, err error) {
	return s.mintAccessTokenIdentity(principalID, clientID, audience, s.origin(r))
}

// MintAccessTokenForProvisioning issues an access token for a seeded principal
// with the canonical Entra issuer so pre-minted and live tokens match.
func (s *Service) MintAccessTokenForProvisioning(principalID, audience string) (token string, expiresIn int, err error) {
	return s.mintAccessToken(principalID, audience, "")
}

func (s *Service) mintAccessToken(principalID, audience, origin string) (token string, expiresIn int, err error) {
	oid, appID := s.resolveTokenIdentity(principalID)
	return s.mintAccessTokenForClaims(oid, appID, audience, origin)
}

func (s *Service) mintAccessTokenIdentity(principalID, clientID, audience, origin string) (token string, expiresIn int, err error) {
	oid := strings.TrimSpace(principalID)
	appID := strings.TrimSpace(clientID)
	if oid == "" {
		oid, appID = s.resolveTokenIdentity(principalID)
	} else if appID == "" {
		appID = oid
	}
	return s.mintAccessTokenForClaims(oid, appID, audience, origin)
}

func isLoopbackHTTPOrigin(origin string) bool {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(origin), "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func (s *Service) mintAccessTokenForClaims(oid, appID, audience, origin string) (token string, expiresIn int, err error) {
	kid, priv, err := s.ensureKey()
	if err != nil {
		return "", 0, err
	}
	audience = s.normalizeGraphAudience(audience, origin)
	now := s.now()
	exp := now.Add(time.Duration(defaultExpiresIn) * time.Second)
	iss := s.CanonicalEntraIssuer()
	claims := map[string]any{
		"iss":   iss,
		"iat":   now.Unix(),
		"nbf":   now.Unix(),
		"exp":   exp.Unix(),
		"sub":   oid,
		"oid":   oid,
		"tid":   s.TenantID,
		"appid": appID,
		"azp":   appID,
		"ver":   "2.0",
	}
	if audience != "" {
		claims["aud"] = audience
	}
	token, err = authn.EncodeRS256JWT(priv, kid, claims)
	if err != nil {
		return "", 0, err
	}
	if err := s.Store.PutAccessToken(authn.HashToken(token), oid, exp); err != nil {
		return "", 0, err
	}
	return token, defaultExpiresIn, nil
}

// resolveTokenIdentity maps a client id / SP id / app object id to (oid, appId).
func (s *Service) resolveTokenIdentity(principalID string) (oid, appID string) {
	principalID = strings.TrimSpace(principalID)
	if principalID == "" {
		return "", ""
	}
	oid, appID = principalID, principalID
	if s == nil || s.Store == nil {
		return oid, appID
	}
	if sp, ok, err := s.Store.GetServicePrincipal(principalID); err == nil && ok {
		return sp.ID, sp.AppID
	}
	if obj, app, _, found, err := s.Store.ResolveEntraApp(s.appTenant(), principalID); err == nil && found {
		appID = app
		if sp, ok, err := s.Store.GetServicePrincipal(app); err == nil && ok {
			return sp.ID, sp.AppID
		}
		if obj != "" {
			return obj, app
		}
		return app, app
	}
	return oid, appID
}

// loginTenants are literal path prefixes. Wildcards conflict with Graph /v1.0/{path...}.
func (s *Service) loginTenants() []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(t string) {
		t = strings.TrimSpace(t)
		if t == "" {
			return
		}
		if _, ok := seen[t]; ok {
			return
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	add(s.TenantID)
	add(s.appTenant())
	add("common")
	add("organizations")
	return out
}

// Mount registers Entra OIDC, token, Graph, AAD Graph, and lab OIDC issuer routes.
func (s *Service) Mount(mux *http.ServeMux) {
	for _, tenant := range s.loginTenants() {
		t := tenant
		mux.HandleFunc("GET /"+t+"/v2.0/.well-known/openid-configuration", s.handleOIDCDiscovery)
		mux.HandleFunc("GET /"+t+"/.well-known/openid-configuration", s.handleOIDCDiscovery)
		mux.HandleFunc("GET /"+t+"/discovery/v2.0/keys", s.handleJWKS)
		mux.HandleFunc("GET /"+t+"/discovery/keys", s.handleJWKS)
		mux.HandleFunc("GET /"+t+"/discovery/instance", s.handleInstanceDiscovery)
		mux.HandleFunc("POST /"+t+"/oauth2/v2.0/token", s.handleToken)
		mux.HandleFunc("POST /"+t+"/oauth2/token", s.handleToken)
		mux.HandleFunc("POST /"+t+"/oauth2/v2.0/devicecode", s.handleDeviceCode)
		mux.HandleFunc("POST /"+t+"/oauth2/devicecode", s.handleDeviceCode)
		mux.HandleFunc("GET /"+t+"/tenantDetails", s.handleAADTenantDetails)
		mux.HandleFunc("GET /"+t+"/users", s.handleAADUsers)
		mux.HandleFunc("GET /"+t+"/directoryRoles", s.handleAADDirectoryRoles)
	}
	for _, pref := range []string{"/_noctaxris-az/oidc-lab", "/_lab/oidc-lab"} {
		mux.HandleFunc("GET "+pref+"/.well-known/openid-configuration", s.handleLabOIDCDiscovery)
		mux.HandleFunc("GET "+pref+"/keys", s.handleLabJWKS)
		mux.HandleFunc("POST "+pref+"/token", s.handleLabOIDCToken)
	}
	mux.HandleFunc("POST /device", s.handleDeviceApprove)

	s.mountGraph(mux)
	s.mountIAMPortal(mux)
	s.mountProvisioningSOAP(mux)
}

func (s *Service) pathTenant(r *http.Request) string {
	t := strings.TrimSpace(r.PathValue("tenant"))
	if t == "" {
		p := strings.Trim(r.URL.Path, "/")
		if i := strings.IndexByte(p, '/'); i > 0 {
			t = p[:i]
		}
	}
	if t == "" || strings.EqualFold(t, "common") || strings.EqualFold(t, "organizations") {
		return s.appTenant()
	}
	return t
}

func (s *Service) handleOIDCDiscovery(w http.ResponseWriter, r *http.Request) {
	tenant := s.pathTenant(r)
	base := s.origin(r)
	v2 := strings.Contains(r.URL.Path, "/v2.0/")
	// Endpoints follow the request origin so clients can reach this instance;
	// the issuer stays canonical and matches every access token `iss`.
	issuer := s.CanonicalEntraIssuer()
	tokenPath := base + "/" + tenant + "/oauth2/token"
	jwksPath := base + "/" + tenant + "/discovery/keys"
	if v2 {
		tokenPath = base + "/" + tenant + "/oauth2/v2.0/token"
		jwksPath = base + "/" + tenant + "/discovery/v2.0/keys"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token_endpoint":                        tokenPath,
		"token_endpoint_auth_methods_supported": []string{"client_secret_post", "client_secret_basic", "private_key_jwt"},
		"jwks_uri":                              jwksPath,
		"issuer":                                issuer,
		"authorization_endpoint":                base + "/" + tenant + "/oauth2/v2.0/authorize",
		"device_authorization_endpoint":         base + "/" + tenant + "/oauth2/v2.0/devicecode",
		"end_session_endpoint":                  base + "/" + tenant + "/oauth2/v2.0/logout",
		"response_types_supported":              []string{"code", "id_token", "token", "code id_token"},
		"response_modes_supported":              []string{"query", "fragment", "form_post"},
		"grant_types_supported":                 []string{"authorization_code", "client_credentials", "password", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code", "urn:ietf:params:oauth:grant-type:jwt-bearer"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"subject_types_supported":               []string{"pairwise"},
		"scopes_supported":                      []string{"openid", "profile", "email", "offline_access"},
		"request_uri_parameter_supported":       false,
	})
}

func (s *Service) handleJWKS(w http.ResponseWriter, r *http.Request) {
	kid, priv, err := s.ensureKey()
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	pub := priv.PublicKey
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	eBytes := make([]byte, 8)
	binary.BigEndian.PutUint64(eBytes, uint64(pub.E))
	i := 0
	for i < len(eBytes)-1 && eBytes[i] == 0 {
		i++
	}
	e := base64.RawURLEncoding.EncodeToString(eBytes[i:])
	issuer := s.CanonicalEntraIssuer()
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": []map[string]any{{
			"kty":    "RSA",
			"use":    "sig",
			"kid":    kid,
			"alg":    "RS256",
			"n":      n,
			"e":      e,
			"issuer": issuer,
		}},
	})
}

func (s *Service) handleToken(w http.ResponseWriter, r *http.Request) {
	s.dispatchToken(w, r)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
