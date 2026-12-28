package entra

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

const (
	grantDeviceCode      = "urn:ietf:params:oauth:grant-type:device_code"
	grantOBO             = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	requestedTokenUseOBO = "on_behalf_of"
	assertionType        = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
	refreshTTL           = 24 * time.Hour
	deviceTTL            = 15 * time.Minute
)

func (s *Service) dispatchToken(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); ct != "" &&
		!strings.HasPrefix(strings.ToLower(ct), "application/x-www-form-urlencoded") {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "Content-Type must be application/x-www-form-urlencoded")
		return
	}
	if err := r.ParseForm(); err != nil {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	grant := strings.TrimSpace(r.Form.Get("grant_type"))
	switch grant {
	case "client_credentials":
		s.tokenClientCredentials(w, r)
	case "password":
		s.tokenPassword(w, r)
	case "refresh_token":
		s.tokenRefresh(w, r)
	case grantDeviceCode:
		s.tokenDeviceCode(w, r)
	case grantOBO:
		s.tokenOnBehalfOf(w, r)
	default:
		azerrors.WriteOAuth(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be client_credentials, password, refresh_token, urn:ietf:params:oauth:grant-type:device_code, or urn:ietf:params:oauth:grant-type:jwt-bearer")
	}
}

func (s *Service) tokenAudience(r *http.Request) string {
	audience := strings.TrimSpace(r.Form.Get("scope"))
	if audience == "" {
		audience = strings.TrimSpace(r.Form.Get("resource"))
	}
	return normalizeTokenAudience(audience)
}

func normalizeTokenAudience(audience string) string {
	audience = strings.TrimSpace(audience)
	if audience == "" {
		return ""
	}
	// Drop standard OIDC scopes that clients such as Azure CLI/MSAL add next to
	// the resource scope. Multiple resource scopes keep the first resource token
	// and never inherit a trailing /.default from the last token.
	kept := make([]string, 0, 2)
	for _, field := range strings.Fields(audience) {
		switch strings.ToLower(field) {
		case "openid", "profile", "email", "offline_access":
			continue
		}
		kept = append(kept, field)
	}
	if len(kept) == 0 {
		return ""
	}
	audience = strings.Join(kept, " ")
	audience = strings.TrimSuffix(audience, "/.default")
	if i := strings.IndexByte(audience, ' '); i > 0 {
		audience = audience[:i]
	}
	return strings.TrimRight(strings.TrimSpace(audience), "/")
}

// requestClientID returns the form client_id or HTTP Basic username.
func requestClientID(r *http.Request) string {
	if r == nil {
		return ""
	}
	if id := strings.TrimSpace(r.Form.Get("client_id")); id != "" {
		return id
	}
	id, _, ok := basicClientAuth(r)
	if !ok {
		return ""
	}
	return strings.TrimSpace(id)
}

// basicClientAuth parses HTTP Basic client credentials (RFC 6749 form-urlencoding allowed).
func basicClientAuth(r *http.Request) (clientID, secret string, ok bool) {
	if r == nil {
		return "", "", false
	}
	rawID, rawSecret, ok := r.BasicAuth()
	if !ok {
		return "", "", false
	}
	decode := func(v string) string {
		if decoded, err := url.QueryUnescape(v); err == nil {
			return decoded
		}
		return v
	}
	return strings.TrimSpace(decode(rawID)), strings.TrimSpace(decode(rawSecret)), true
}

func (s *Service) writeToken(w http.ResponseWriter, r *http.Request, principalID, audience string, withRefresh bool) {
	// Conditional Access must use the request client_id; do not substitute principalID
	// (omitted client_id must not evade application-scoped policies).
	clientID := requestClientID(r)
	if s.conditionalAccessBlocked(r, clientID) {
		s.writeConditionalAccessDenied(w)
		return
	}
	if audience != "" && !s.isSupportedTokenAudienceForRequest(r, audience) {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_scope", "The requested scope or resource is not supported.")
		return
	}
	origin := s.origin(r)
	audience = s.normalizeGraphAudience(audience, origin)
	token, expiresIn, err := s.mintAccessToken(principalID, audience, origin)
	if err != nil {
		azerrors.WriteOAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	body := map[string]any{
		"token_type":     "Bearer",
		"expires_in":     expiresIn,
		"ext_expires_in": expiresIn,
		"access_token":   token,
	}
	if !strings.Contains(r.URL.Path, "/v2.0/") && audience != "" {
		body["resource"] = audience
	}
	if withRefresh {
		rt := store.RandomToken(32)
		exp := s.now().Add(refreshTTL)
		if err := s.Store.PutRefreshTokenForClient(authn.HashToken(rt), clientID, principalID, audience, exp); err != nil {
			azerrors.WriteOAuth(w, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
		body["refresh_token"] = rt
	}
	writeJSON(w, http.StatusOK, body)
}

// MintRefreshToken stores an audience-bound refresh token for a standalone user.
// The seeded user object id is also the refresh token's client binding.
func (s *Service) MintRefreshToken(principalID, audience string) (string, error) {
	principalID = strings.TrimSpace(principalID)
	return s.MintRefreshTokenForClient(principalID, audience, principalID)
}

// MintRefreshTokenForClient stores an audience- and client-bound refresh token.
func (s *Service) MintRefreshTokenForClient(principalID, audience, clientID string) (string, error) {
	principalID = strings.TrimSpace(principalID)
	audience = normalizeTokenAudience(audience)
	clientID = strings.TrimSpace(clientID)
	if principalID == "" || audience == "" {
		return "", fmt.Errorf("refresh token: principal and audience are required")
	}
	rt := store.RandomToken(32)
	if err := s.Store.PutRefreshTokenForClient(authn.HashToken(rt), clientID, principalID, audience, s.now().Add(refreshTTL)); err != nil {
		return "", err
	}
	return rt, nil
}

func (s *Service) tokenClientCredentials(w http.ResponseWriter, r *http.Request) {
	clientID := requestClientID(r)
	secret := strings.TrimSpace(r.Form.Get("client_secret"))
	if secret == "" {
		if _, basicSecret, ok := basicClientAuth(r); ok {
			secret = basicSecret
		}
	}
	assertion := strings.TrimSpace(r.Form.Get("client_assertion"))
	assertionTyp := strings.TrimSpace(r.Form.Get("client_assertion_type"))
	if assertion != "" {
		if assertionTyp != "" && assertionTyp != assertionType {
			azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_client", "client_assertion_type must be "+assertionType)
			return
		}
		id, ok := s.verifyClientAssertion(w, r, clientID, assertion)
		if !ok {
			return
		}
		clientID = id
	}
	if clientID == "" {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "client_id is required")
		return
	}
	if assertion == "" {
		if secret == "" {
			azerrors.WriteOAuth(w, http.StatusUnauthorized, "invalid_client", "AADSTS7000218: The request body must contain the following parameter: 'client_assertion' or 'client_secret'.")
			return
		}
		ok, err := s.clientSecretMatches(clientID, secret)
		if err != nil {
			azerrors.WriteOAuth(w, http.StatusInternalServerError, "server_error", err.Error())
			return
		}
		if !ok {
			azerrors.WriteOAuth(w, http.StatusUnauthorized, "invalid_client", "AADSTS7000215: Invalid client secret provided.")
			return
		}
	}
	audience := s.tokenAudience(r)
	if audience == "" {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "scope or resource is required for client_credentials")
		return
	}
	if !s.isSupportedTokenAudienceForRequest(r, audience) {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_scope", "The requested scope or resource is not supported.")
		return
	}
	s.recordServicePrincipalSignIn(r, clientID, audience)
	s.writeToken(w, r, clientID, audience, false)
}

func (s *Service) clientSecretMatches(clientID, secret string) (bool, error) {
	ids := []string{clientID}
	if obj, appID, _, ok, err := s.Store.ResolveEntraApp(s.appTenant(), clientID); err != nil {
		return false, err
	} else if ok {
		ids = append(ids, obj, appID)
	}
	if sp, ok, err := s.Store.GetServicePrincipal(clientID); err != nil {
		return false, err
	} else if ok {
		ids = append(ids, sp.ID, sp.AppID)
		if obj, appID, _, found, err := s.Store.ResolveEntraApp(s.appTenant(), sp.AppID); err != nil {
			return false, err
		} else if found {
			ids = append(ids, obj, appID)
		}
	}
	return s.Store.PasswordSecretMatches(ids, secret)
}

func (s *Service) tokenPassword(w http.ResponseWriter, r *http.Request) {
	username := strings.TrimSpace(r.Form.Get("username"))
	password := strings.TrimSpace(r.Form.Get("password"))
	if username == "" || password == "" {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_grant", "username and password are required")
		return
	}
	u, ok, err := s.Store.GetDirectoryUser(username)
	if err != nil {
		azerrors.WriteOAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	if !ok {
		azerrors.WriteOAuth(w, http.StatusUnauthorized, "invalid_grant", "AADSTS50126: Invalid username or password.")
		return
	}
	match, err := s.Store.UserPasswordMatches(u.ID, password)
	if err != nil {
		azerrors.WriteOAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	if !match {
		azerrors.WriteOAuth(w, http.StatusUnauthorized, "invalid_grant", "AADSTS50126: Invalid username or password.")
		return
	}
	s.writeToken(w, r, u.ID, s.tokenAudience(r), true)
}

func (s *Service) tokenOnBehalfOf(w http.ResponseWriter, r *http.Request) {
	assertion := strings.TrimSpace(r.Form.Get("assertion"))
	if assertion == "" {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_grant", "assertion is invalid or expired")
		return
	}
	id, ok, err := s.Store.LookupAccessToken(authn.HashToken(assertion), s.now())
	if err != nil {
		azerrors.WriteOAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	if !ok || id == "" {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_grant", "assertion is invalid or expired")
		return
	}
	if strings.TrimSpace(r.Form.Get("requested_token_use")) != requestedTokenUseOBO {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "unsupported_grant_type", "requested_token_use must be on_behalf_of")
		return
	}
	if !accessTokenAudienceIsARM(assertion) {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_grant", "assertion audience must be Azure Resource Manager")
		return
	}
	if s.principalIsApplication(id) {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_grant", "assertion must be a delegated user access token")
		return
	}
	audience := s.tokenAudience(r)
	switch audience {
	case authn.AudienceVault, authn.AudienceStorage:
		s.writeToken(w, r, id, audience, true)
	default:
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_grant", "audience is not permitted")
	}
}

// accessTokenAudienceIsARM reports whether every aud value is Azure Resource Manager.
// A mixed array that also lists Key Vault, Storage, Graph, or any other resource is rejected.
// An empty aud is rejected so a missing audience cannot pass as ARM.
func accessTokenAudienceIsARM(token string) bool {
	_, claims, err := authn.DecodeJWTUnverified(token)
	if err != nil {
		return false
	}
	auds := authn.ClaimAudiences(claims)
	if len(auds) == 0 {
		return false
	}
	for _, aud := range auds {
		switch authn.NormalizeAudience(aud) {
		case authn.NormalizeAudience(authn.AudienceARM), authn.NormalizeAudience(authn.AudienceARMLegacy):
		default:
			return false
		}
	}
	return true
}

func (s *Service) tokenRefresh(w http.ResponseWriter, r *http.Request) {
	rt := strings.TrimSpace(r.Form.Get("refresh_token"))
	if rt == "" {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}
	clientID := requestClientID(r)
	if clientID == "" {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "client_id is required for refresh_token grant")
		return
	}
	id, storedAud, storedClientID, ok, err := s.Store.LookupRefreshTokenBinding(authn.HashToken(rt), s.now())
	if err != nil {
		azerrors.WriteOAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	if !ok {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_grant", "refresh_token is invalid or expired")
		return
	}
	if strings.TrimSpace(storedClientID) == "" || !strings.EqualFold(strings.TrimSpace(storedClientID), clientID) {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_grant", "refresh_token was not issued to this client")
		return
	}
	requested := s.tokenAudience(r)
	storedAud = normalizeTokenAudience(storedAud)
	if requested != "" && requested != storedAud {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_grant", "refresh_token cannot change audience via scope or resource")
		return
	}
	s.writeToken(w, r, id, storedAud, true)
}

// isSupportedTokenAudienceForRequest accepts the built-in lab resource audiences
// plus the configured/request local origin as the Microsoft Graph resource id
// alias used by Azure CLI / Az PowerShell cloud registration.
func (s *Service) isSupportedTokenAudienceForRequest(r *http.Request, audience string) bool {
	if authn.IsSupportedAudience(audience) {
		return true
	}
	aud := strings.TrimSpace(audience)
	if aud == "" {
		return false
	}
	audNorm, ok := config.NormalizeIssuerURL(aud)
	if !ok {
		return false
	}
	for _, origin := range []string{s.base(), s.origin(r)} {
		if originNorm, ok := config.NormalizeIssuerURL(origin); ok && audNorm == originNorm {
			return true
		}
	}
	return false
}

// principalIsApplication reports whether id resolves to an app registration or
// service principal, i.e. a client-credentials (app-only) token principal.
func (s *Service) principalIsApplication(id string) bool {
	id = strings.TrimSpace(id)
	if id == "" || s == nil || s.Store == nil {
		return false
	}
	if _, ok, err := s.Store.GetServicePrincipal(id); err == nil && ok {
		return true
	}
	if _, _, _, ok, err := s.Store.ResolveEntraApp(s.appTenant(), id); err == nil && ok {
		return true
	}
	return false
}

func (s *Service) handleDeviceCode(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	code := store.RandomToken(24)
	userCode := strings.ToUpper(store.RandomToken(4) + "-" + store.RandomToken(4))
	if err := s.Store.PutDeviceCode(code, userCode, s.now().Add(deviceTTL)); err != nil {
		azerrors.WriteOAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	origin := s.origin(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code":      code,
		"user_code":        userCode,
		"verification_uri": origin + "/device",
		"expires_in":       int(deviceTTL.Seconds()),
		"interval":         5,
		"message":          "Enter the user_code at " + origin + "/device and approve with a directory user password before exchanging the device_code.",
	})
}

func (s *Service) handleDeviceApprove(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}
	userCode := strings.TrimSpace(r.Form.Get("user_code"))
	username := strings.TrimSpace(r.Form.Get("username"))
	password := strings.TrimSpace(r.Form.Get("password"))
	if userCode == "" || username == "" || password == "" {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "user_code, username, and password are required")
		return
	}
	u, ok, err := s.Store.GetDirectoryUser(username)
	if err != nil {
		azerrors.WriteOAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	if !ok {
		azerrors.WriteOAuth(w, http.StatusUnauthorized, "invalid_grant", "AADSTS50126: Invalid username or password.")
		return
	}
	match, err := s.Store.UserPasswordMatches(u.ID, password)
	if err != nil {
		azerrors.WriteOAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	if !match {
		azerrors.WriteOAuth(w, http.StatusUnauthorized, "invalid_grant", "AADSTS50126: Invalid username or password.")
		return
	}
	approved, err := s.Store.ApproveDeviceCode(userCode, u.ID, s.now())
	if err != nil {
		azerrors.WriteOAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	if !approved {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_grant", "user_code is invalid, expired, or already approved")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "approved",
		"message": "device code approved; complete token exchange with the device_code",
	})
}

func (s *Service) tokenDeviceCode(w http.ResponseWriter, r *http.Request) {
	code := strings.TrimSpace(r.Form.Get("device_code"))
	if code == "" {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_request", "device_code is required")
		return
	}
	id, approved, ok, err := s.Store.LookupDeviceCode(code, s.now())
	if err != nil {
		azerrors.WriteOAuth(w, http.StatusInternalServerError, "server_error", err.Error())
		return
	}
	if !ok {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "invalid_grant", "device_code is invalid or expired")
		return
	}
	if !approved || id == "" {
		azerrors.WriteOAuth(w, http.StatusBadRequest, "authorization_pending", "AADSTS70016: Pending end-user authorization.")
		return
	}
	s.writeToken(w, r, id, s.tokenAudience(r), true)
}

func (s *Service) recordServicePrincipalSignIn(r *http.Request, appID, audience string) {
	if s == nil || s.Store == nil {
		return
	}
	row := map[string]any{
		"TimeGenerated":        s.auditNow().Format(time.RFC3339Nano),
		"AppId":                appID,
		"ServicePrincipalName": appID,
		"IPAddress":            entraClientIP(r),
		"ResultType":           "0",
		"ResourceDisplayName":  audience,
	}
	_ = s.Store.InsertLogAnalyticsRow(store.DefaultLogAnalyticsWorkspace, store.LogTableAADServicePrincipalSignInLogs, row)
}

func entraClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
