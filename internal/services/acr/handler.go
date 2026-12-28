package acr

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/armprops"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/azauth"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

const providerKey = "Microsoft.ContainerRegistry/registries"
const armType = "Microsoft.ContainerRegistry/registries"

// Handler serves Microsoft.ContainerRegistry/registries ARM lite and Registry V2.
type Handler struct {
	Store          *store.Store
	Auth           *authn.Authenticator
	Authz          *authz.Evaluator
	SubscriptionID string
}

// Register mounts ARM CRUD and Registry V2 data-plane routes.
func (h *Handler) Register(mux *http.ServeMux) {
	base := "/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ContainerRegistry/registries"
	mux.HandleFunc("PUT "+base+"/{name}", h.put)
	mux.HandleFunc("GET "+base+"/{name}", h.get)
	mux.HandleFunc("DELETE "+base+"/{name}", h.del)
	mux.HandleFunc("GET "+base, h.list)
	mux.HandleFunc("POST "+base+"/{name}/listCredentials", h.listCredentials)
	mux.HandleFunc("/v2/", h.serveV2)
	mux.HandleFunc("GET /v2", h.serveV2)
	mux.HandleFunc("HEAD /v2", h.serveV2)
	mux.HandleFunc("GET /oauth2/token", h.oauth2Token)
	mux.HandleFunc("POST /oauth2/token", h.oauth2Token)
	mux.HandleFunc("POST /oauth2/exchange", h.oauth2Exchange)
	mux.HandleFunc("GET /oauth2/exchange", h.oauth2Exchange)
	mux.HandleFunc("/acr/v1/{path...}", h.serveACRV1)
}

func (h *Handler) defaultSubscription() string {
	if h != nil && strings.TrimSpace(h.SubscriptionID) != "" {
		return strings.TrimSpace(h.SubscriptionID)
	}
	return config.DefaultSubscriptionID
}

func (h *Handler) requireSubscription(w http.ResponseWriter, r *http.Request) (string, bool) {
	sub := r.PathValue("sub")
	if sub == "" {
		sub = h.defaultSubscription()
	}
	return sub, true
}

func (h *Handler) put(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, "Microsoft.ContainerRegistry/registries/write") {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	location := "eastus"
	var body struct {
		Location   string         `json:"location"`
		Sku        map[string]any `json:"sku"`
		Tags       map[string]any `json:"tags"`
		Identity   map[string]any `json:"identity"`
		Properties map[string]any `json:"properties"`
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		azerrors.BadRequest(w, "unable to read body")
		return
	}
	if len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &body); err != nil {
			azerrors.BadRequest(w, "invalid JSON body")
			return
		}
	}
	if strings.TrimSpace(body.Location) != "" {
		location = strings.TrimSpace(body.Location)
	}
	existing, found, err := h.Store.GetProviderResource(providerKey, sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	props := map[string]any{}
	if found {
		_ = json.Unmarshal([]byte(existing.PropertiesJSON), &props)
	}
	if body.Properties != nil {
		for k, v := range body.Properties {
			if k == "provisioningState" || k == "loginServer" || k == "creationDate" || k == "sku" {
				continue
			}
			props[k] = v
		}
	}
	sku := body.Sku
	if sku == nil && body.Properties != nil {
		if nested, ok := body.Properties["sku"].(map[string]any); ok {
			sku = nested
		}
	}
	if sku != nil {
		props["_sku"] = sku
	}
	if body.Tags != nil {
		props["_tags"] = body.Tags
	}
	if body.Identity != nil {
		props["_identity"] = body.Identity
	}
	props["provisioningState"] = "Succeeded"
	props["loginServer"] = name + ".azurecr.io"
	if _, ok := props["creationDate"]; !ok {
		props["creationDate"] = time.Now().UTC().Format(time.RFC3339)
	}
	if _, ok := props["adminUserEnabled"]; !ok {
		props["adminUserEnabled"] = false
	}
	if _, ok := props["publicNetworkAccess"]; !ok {
		props["publicNetworkAccess"] = "Enabled"
	}
	if _, ok := props["zoneRedundancy"]; !ok {
		props["zoneRedundancy"] = "Disabled"
	}
	if _, ok := props["dataEndpointEnabled"]; !ok {
		props["dataEndpointEnabled"] = false
	}
	if _, ok := props["anonymousPullEnabled"]; !ok {
		props["anonymousPullEnabled"] = false
	}
	b, _ := json.Marshal(props)
	if err := h.Store.UpsertProviderResource(providerKey, sub, rg, name, location, string(b)); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resourceJSON(sub, rg, name, location, props))
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, "Microsoft.ContainerRegistry/registries/read") {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	row, ok, err := h.Store.GetProviderResource(providerKey, sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "resource not found")
		return
	}
	var props map[string]any
	_ = json.Unmarshal([]byte(row.PropertiesJSON), &props)
	if props == nil {
		props = map[string]any{"provisioningState": "Succeeded"}
	}
	normalizeRegistryProps(props, name)
	writeJSON(w, http.StatusOK, resourceJSON(sub, rg, name, row.Location, props))
}

func (h *Handler) del(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, "Microsoft.ContainerRegistry/registries/delete") {
		return
	}
	err := h.Store.DeleteProviderResource(providerKey, r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name"))
	if err == sql.ErrNoRows {
		azerrors.NotFound(w, "resource not found")
		return
	}
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, "Microsoft.ContainerRegistry/registries/read") {
		return
	}
	rows, err := h.Store.ListProviderResources(providerKey, r.PathValue("sub"), r.PathValue("rg"))
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	h.writeRegistryList(w, rows)
}

func (h *Handler) listBySubscription(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	p, err := h.authenticateARMRequest(r)
	if err != nil {
		azerrors.Unauthenticated(w, "")
		return
	}
	if !p.AllowsARM() {
		azerrors.InvalidAuthenticationTokenAudience(w, "")
		return
	}
	if !azauth.RequireAuthzEvaluator(w, p.IsRoot, h.Authz) {
		return
	}
	if h.Authz != nil {
		ok, err := h.Authz.Evaluate(p.ID, p.IsRoot, "Microsoft.ContainerRegistry/registries/read", "/subscriptions/"+sub)
		if err != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if !ok {
			azerrors.Forbidden(w, "")
			return
		}
	}
	rows, err := h.Store.ListProviderResourcesInSubscription(providerKey, sub)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	h.writeRegistryList(w, rows)
}

func (h *Handler) listCredentials(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, "Microsoft.ContainerRegistry/registries/listCredentials/action") {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	row, ok, err := h.Store.GetProviderResource(providerKey, sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "resource not found")
		return
	}
	var props map[string]any
	_ = json.Unmarshal([]byte(row.PropertiesJSON), &props)
	if enabled, _ := props["adminUserEnabled"].(bool); !enabled {
		azerrors.WriteARM(w, http.StatusBadRequest, "AdminUserDisabled", "Admin user is disabled for the registry.")
		return
	}
	username, p1, p2 := h.Store.ACRAdminPasswords(name)
	writeJSON(w, http.StatusOK, map[string]any{
		"username": username,
		"passwords": []map[string]string{
			{"name": "password", "value": p1},
			{"name": "password2", "value": p2},
		},
	})
}

func (h *Handler) writeRegistryList(w http.ResponseWriter, rows []store.ProviderResource) {
	value := make([]any, 0, len(rows))
	for _, row := range rows {
		var props map[string]any
		_ = json.Unmarshal([]byte(row.PropertiesJSON), &props)
		if props == nil {
			props = map[string]any{"provisioningState": "Succeeded"}
		}
		normalizeRegistryProps(props, row.Name)
		value = append(value, resourceJSON(row.SubscriptionID, row.ResourceGroup, row.Name, row.Location, props))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func normalizeRegistryProps(props map[string]any, name string) {
	if props == nil {
		return
	}
	if _, ok := props["provisioningState"]; !ok {
		props["provisioningState"] = "Succeeded"
	}
	if _, ok := props["loginServer"]; !ok || strings.TrimSpace(asStringValue(props["loginServer"])) == "" {
		props["loginServer"] = name + ".azurecr.io"
	}
	if _, ok := props["adminUserEnabled"]; !ok {
		props["adminUserEnabled"] = false
	}
	if _, ok := props["publicNetworkAccess"]; !ok {
		props["publicNetworkAccess"] = "Enabled"
	}
	if _, ok := props["zoneRedundancy"]; !ok {
		props["zoneRedundancy"] = "Disabled"
	}
	if _, ok := props["dataEndpointEnabled"]; !ok {
		props["dataEndpointEnabled"] = false
	}
	if _, ok := props["anonymousPullEnabled"]; !ok {
		props["anonymousPullEnabled"] = false
	}
	if _, ok := props["creationDate"]; !ok {
		props["creationDate"] = time.Unix(0, 0).UTC().Format(time.RFC3339)
	}
}

func resourceJSON(sub, rg, name, location string, props map[string]any) map[string]any {
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.ContainerRegistry/registries/" + name
	outProps := make(map[string]any, len(props))
	for k, v := range props {
		if strings.HasPrefix(k, "_") {
			continue
		}
		outProps[k] = v
	}
	if _, ok := outProps["loginServer"]; !ok {
		outProps["loginServer"] = name + ".azurecr.io"
	}
	sku := map[string]any{"name": "Basic", "tier": "Basic"}
	if raw, ok := props["_sku"].(map[string]any); ok && len(raw) > 0 {
		sku = raw
		if _, ok := sku["tier"]; !ok {
			if n, ok := sku["name"].(string); ok {
				sku["tier"] = n
			}
		}
	}
	tags := map[string]any{}
	if raw, ok := props["_tags"].(map[string]any); ok {
		tags = raw
	}
	identity := map[string]any{"type": "None"}
	if raw, ok := props["_identity"].(map[string]any); ok && len(raw) > 0 {
		identity = raw
	}
	return map[string]any{
		"id":         id,
		"name":       name,
		"type":       armType,
		"location":   location,
		"sku":        sku,
		"tags":       tags,
		"identity":   identity,
		"properties": armprops.Public(outProps),
	}
}

func asStringValue(v any) string {
	s, _ := v.(string)
	return s
}

func (h *Handler) authenticateARMRequest(r *http.Request) (authn.Principal, error) {
	if h.Auth == nil {
		return authn.Principal{}, authn.ErrUnauthenticated
	}
	p, err := h.Auth.AuthenticateRequest(r)
	if err != nil {
		return authn.Principal{}, err
	}
	return p, nil
}

func (h *Handler) require(w http.ResponseWriter, r *http.Request, action string) bool {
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

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
