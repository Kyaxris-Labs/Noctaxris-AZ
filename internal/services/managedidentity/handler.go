package managedidentity

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/azauth"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
	"github.com/google/uuid"
)

// Handler serves Managed Identity ARM and IMDS token theatre.
type Handler struct {
	Store    *store.Store
	Auth     *authn.Authenticator
	Authz    *authz.Evaluator
	Entra    *entra.Service
	TenantID string
	AuditNow func() time.Time
	// TrustedCIDRs are optional extra peer networks from NOCTAXRIS_AZ_IMDS_TRUSTED_CIDR.
	// Nil or empty adds no peers beyond loopback and link-local.
	TrustedCIDRs []*net.IPNet
}

// Register mounts Managed Identity routes.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}", h.putIdentity)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}", h.getIdentity)
	mux.HandleFunc("DELETE /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{name}", h.deleteIdentity)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ManagedIdentity/userAssignedIdentities", h.listIdentities)
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ManagedIdentity/systemAssignedIdentities/{name}", h.putSystem)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ManagedIdentity/systemAssignedIdentities/{name}", h.getSystem)
	mux.HandleFunc("DELETE /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ManagedIdentity/systemAssignedIdentities/{name}", h.deleteSystem)
	mux.HandleFunc("GET /metadata/identity/oauth2/token", h.imdsToken)
}

func (h *Handler) putIdentity(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.ManagedIdentity/userAssignedIdentities/write") {
		return
	}
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	name := r.PathValue("name")
	location := "eastus"
	var body struct {
		Location   string `json:"location"`
		Properties struct {
			PrincipalID string `json:"principalId"`
			ClientID    string `json:"clientId"`
		} `json:"properties"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if body.Location != "" {
		location = body.Location
	}
	principalID := uuid.NewString()
	clientID := uuid.NewString()
	pinnedPrincipal, pinnedClient, pinErr := pinnedIdentityIDs(body.Properties.PrincipalID, body.Properties.ClientID)
	if pinErr != nil {
		azerrors.BadRequest(w, pinErr.Error())
		return
	}
	if pinnedPrincipal != "" {
		principalID, clientID = pinnedPrincipal, pinnedClient
	}
	if existingLoc, p, c, ok, err := h.Store.GetManagedIdentity(sub, rg, name); err == nil && ok {
		location = existingLoc
		principalID, clientID = p, c
	} else if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if err := h.Store.UpsertManagedIdentity(sub, rg, name, location, principalID, clientID); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, identityJSON(sub, rg, name, location, principalID, clientID, h.TenantID))
}

func (h *Handler) getIdentity(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.ManagedIdentity/userAssignedIdentities/read") {
		return
	}
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	name := r.PathValue("name")
	location, principalID, clientID, ok, err := h.Store.GetManagedIdentity(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "identity not found")
		return
	}
	writeJSON(w, http.StatusOK, identityJSON(sub, rg, name, location, principalID, clientID, h.TenantID))
}

func (h *Handler) deleteIdentity(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.ManagedIdentity/userAssignedIdentities/delete") {
		return
	}
	ok, err := h.Store.DeleteManagedIdentity(r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name"))
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "identity not found")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) listIdentities(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.ManagedIdentity/userAssignedIdentities/read") {
		return
	}
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	list, err := h.Store.ListManagedIdentities(sub, rg)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	value := make([]map[string]any, 0, len(list))
	for _, row := range list {
		value = append(value, identityJSON(sub, rg, row.Name, row.Location, row.PrincipalID, row.ClientID, h.TenantID))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (h *Handler) imdsToken(w http.ResponseWriter, r *http.Request) {
	// Microsoft Learn: Metadata header must be the lowercase string "true"
	// (SSRF mitigation). api-version >= 2018-02-01 and resource are required.
	// https://learn.microsoft.com/entra/identity/managed-identities-azure-resources/how-to-use-vm-token
	if r.Header.Get("Metadata") != "true" {
		writeIMDSError(w, http.StatusBadRequest, "bad_request_102", "Required metadata header not specified")
		return
	}
	if !imdsTokenMintAllowed(r, h.TrustedCIDRs) {
		writeIMDSError(w, http.StatusForbidden, "forbidden", "IMDS token mint requires a loopback or link-local peer")
		return
	}
	apiVersion := strings.TrimSpace(r.URL.Query().Get("api-version"))
	if apiVersion == "" {
		writeIMDSError(w, http.StatusBadRequest, "bad_request", "api-version is required (use 2018-02-01 or later)")
		return
	}
	if !imdsAPIVersionSupported(apiVersion) {
		writeIMDSError(w, http.StatusBadRequest, "bad_request", "api-version must be 2018-02-01 or later")
		return
	}
	resource := strings.TrimSpace(r.URL.Query().Get("resource"))
	if resource == "" {
		writeIMDSError(w, http.StatusBadRequest, "bad_request", "resource is required")
		return
	}
	clientID := strings.TrimSpace(r.URL.Query().Get("client_id"))
	objectID := strings.TrimSpace(r.URL.Query().Get("object_id"))
	principalID := ""
	resolvedClientID := clientID

	switch {
	case clientID != "":
		p, _, ok, err := h.Store.FindManagedIdentityByClientID(clientID)
		if err != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if ok {
			principalID, resolvedClientID = p, clientID
			break
		}
		sp, sc, sok, serr := h.Store.FindSystemAssignedByClientID(clientID)
		if serr != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", serr.Error())
			return
		}
		if !sok {
			writeIMDSError(w, http.StatusBadRequest, "invalid_request", "Identity not found")
			return
		}
		principalID, resolvedClientID = sp, sc
	case objectID != "":
		c, _, ok, err := h.Store.FindManagedIdentityByPrincipalID(objectID)
		if err != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if ok {
			principalID, resolvedClientID = objectID, c
			break
		}
		sc, sok, serr := h.Store.FindSystemAssignedByPrincipalID(objectID)
		if serr != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", serr.Error())
			return
		}
		if !sok {
			writeIMDSError(w, http.StatusBadRequest, "invalid_request", "Identity not found")
			return
		}
		principalID, resolvedClientID = objectID, sc
	default:
		n, err := h.Store.CountSystemAssignedIdentities()
		if err != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if n != 1 {
			writeIMDSError(w, http.StatusBadRequest, "invalid_request", "client_id or object_id is required when multiple identities exist")
			return
		}
		p, c, ok, _ := h.Store.FirstSystemAssignedIdentity()
		if !ok {
			writeIMDSError(w, http.StatusBadRequest, "invalid_request", "Identity not found")
			return
		}
		principalID, resolvedClientID = p, c
	}

	if h.Entra == nil {
		azerrors.WriteARM(w, http.StatusServiceUnavailable, "ServiceUnavailable", "entra signing unavailable")
		return
	}
	aud := strings.TrimRight(resource, "/")
	token, expiresIn, err := h.Entra.MintAccessTokenForIdentityFromRequest(principalID, resolvedClientID, aud, r)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	ts := time.Now().UTC()
	if h.AuditNow != nil {
		ts = h.AuditNow().UTC()
	}
	_ = h.Store.InsertLogAnalyticsRow(store.DefaultLogAnalyticsWorkspace, store.LogTableAADManagedIdentitySignInLogs, map[string]any{
		"TimeGenerated":       ts.Format(time.RFC3339Nano),
		"AppId":               resolvedClientID,
		"ServicePrincipalId":  principalID,
		"IPAddress":           r.RemoteAddr,
		"ResultType":          "0",
		"ResourceDisplayName": resource,
	})
	now := time.Now().UTC()
	expOn := now.Add(time.Duration(expiresIn) * time.Second).Unix()
	// IMDS returns several lifetime fields as JSON strings.
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":   token,
		"client_id":      resolvedClientID,
		"expires_in":     strconv.Itoa(expiresIn),
		"expires_on":     strconv.FormatInt(expOn, 10),
		"ext_expires_in": strconv.Itoa(expiresIn),
		"not_before":     strconv.FormatInt(now.Unix(), 10),
		"resource":       resource,
		"token_type":     "Bearer",
	})
}

func (h *Handler) putSystem(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.ManagedIdentity/systemAssignedIdentities/write") {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	location := "eastus"
	var body struct {
		Location string `json:"location"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if body.Location != "" {
		location = body.Location
	}
	principalID, clientID := uuid.NewString(), uuid.NewString()
	if loc, p, c, ok, err := h.Store.GetSystemAssignedIdentity(sub, rg, name); err == nil && ok {
		location, principalID, clientID = loc, p, c
	}
	if err := h.Store.UpsertSystemAssignedIdentity(sub, rg, name, location, principalID, clientID); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.ManagedIdentity/systemAssignedIdentities/" + name
	writeJSON(w, http.StatusOK, map[string]any{
		"id": id, "name": name, "type": "Microsoft.ManagedIdentity/systemAssignedIdentities", "location": location,
		"properties": map[string]any{"principalId": principalID, "clientId": clientID, "tenantId": h.TenantID, "provisioningState": "Succeeded"},
	})
}

func (h *Handler) getSystem(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.ManagedIdentity/systemAssignedIdentities/read") {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	location, principalID, clientID, ok, err := h.Store.GetSystemAssignedIdentity(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "identity not found")
		return
	}
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.ManagedIdentity/systemAssignedIdentities/" + name
	writeJSON(w, http.StatusOK, map[string]any{
		"id": id, "name": name, "type": "Microsoft.ManagedIdentity/systemAssignedIdentities", "location": location,
		"properties": map[string]any{"principalId": principalID, "clientId": clientID, "tenantId": h.TenantID, "provisioningState": "Succeeded"},
	})
}

func (h *Handler) deleteSystem(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.ManagedIdentity/systemAssignedIdentities/delete") {
		return
	}
	ok, err := h.Store.DeleteSystemAssignedIdentity(r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name"))
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "identity not found")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func imdsAPIVersionSupported(raw string) bool {
	const minimum = "2018-02-01"
	if len(raw) != 10 || raw[4] != '-' || raw[7] != '-' {
		return false
	}
	for i, c := range raw {
		if i == 4 || i == 7 {
			continue
		}
		if c < '0' || c > '9' {
			return false
		}
	}
	return raw >= minimum
}

func writeIMDSError(w http.ResponseWriter, code int, errCode, desc string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"error":             errCode,
		"error_description": desc,
	})
}

// imdsTokenMintAllowed gates mint on the API listener.
// Loopback and link-local unicast peers are allowed. trusted lists extra CIDRs
// matched against RemoteAddr. The Host header is ignored. Empty RemoteAddr fails closed.
// A nil or empty trusted list adds no peers.
func imdsTokenMintAllowed(r *http.Request, trusted []*net.IPNet) bool {
	if r == nil {
		return false
	}
	ip := imdsPeerIP(r.RemoteAddr)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	return peerInTrustedCIDRs(ip, trusted)
}

// peerInTrustedCIDRs reports whether ip is inside any trusted network.
// ParseIP yields a 16-byte IPv4-mapped address; IPv4 CIDRs from ParseCIDR are 4 bytes.
func peerInTrustedCIDRs(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil || len(nets) == 0 {
		return false
	}
	candidates := []net.IP{ip}
	if v4 := ip.To4(); v4 != nil && len(v4) != len(ip) {
		candidates = append(candidates, v4)
	}
	for _, network := range nets {
		if network == nil {
			continue
		}
		for _, cand := range candidates {
			if network.Contains(cand) {
				return true
			}
		}
	}
	return false
}

func imdsMetadataHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host == "169.254.169.254" || host == "metadata" || host == "metadata.azure.com"
}

func imdsPeerIP(remoteAddr string) net.IP {
	host := strings.TrimSpace(remoteAddr)
	if host == "" {
		return nil
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return net.ParseIP(host)
}

func (h *Handler) requireARM(w http.ResponseWriter, r *http.Request, action string) bool {
	if h.Auth == nil {
		azerrors.Unauthenticated(w, "")
		return false
	}
	p, err := h.Auth.AuthenticateRequest(r)
	if err != nil {
		azerrors.Unauthenticated(w, "")
		return false
	}
	if !p.AllowsARM() {
		azerrors.InvalidAuthenticationTokenAudience(w, "")
		return false
	}
	scope := "/subscriptions/" + r.PathValue("sub") + "/resourceGroups/" + r.PathValue("rg")
	if !azauth.RequireAuthzEvaluator(w, p.IsRoot, h.Authz) {
		return false
	}
	if h.Authz == nil {
		return true
	}
	ok, err := h.Authz.Evaluate(p.ID, p.IsRoot, action, scope)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !ok {
		azerrors.Forbidden(w, "")
		return false
	}
	return true
}

// pinnedIdentityIDs accepts a create-time pair. Both empty means generate.
// One side set, or a value that is not a UUID, is rejected.
func pinnedIdentityIDs(principal, client string) (string, string, error) {
	principal = strings.TrimSpace(principal)
	client = strings.TrimSpace(client)
	if principal == "" && client == "" {
		return "", "", nil
	}
	if principal == "" || client == "" {
		return "", "", errors.New("principalId and clientId must both be set")
	}
	parsedPrincipal, err := uuid.Parse(principal)
	if err != nil {
		return "", "", errors.New("principalId must be a UUID")
	}
	parsedClient, err := uuid.Parse(client)
	if err != nil {
		return "", "", errors.New("clientId must be a UUID")
	}
	return parsedPrincipal.String(), parsedClient.String(), nil
}

func identityJSON(sub, rg, name, location, principalID, clientID, tenantID string) map[string]any {
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/" + name
	return map[string]any{
		"id":       id,
		"name":     name,
		"type":     "Microsoft.ManagedIdentity/userAssignedIdentities",
		"location": location,
		"properties": map[string]any{
			"principalId":       principalID,
			"clientId":          clientID,
			"tenantId":          tenantID,
			"provisioningState": "Succeeded",
		},
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
