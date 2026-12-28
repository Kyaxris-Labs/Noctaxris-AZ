package subscriptions

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/azauth"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

// Service serves ARM subscription and resource group APIs.
type Service struct {
	Store          *store.Store
	Auth           *authn.Authenticator
	Authz          *authz.Evaluator
	PrincipalFrom  func(context.Context) (authn.Principal, bool)
	SubscriptionID string
	TenantID       string
	Now            func() time.Time
}

// Mount registers ARM subscription and resource group routes.
func (s *Service) Mount(mux *http.ServeMux) {
	mux.HandleFunc("GET /subscriptions", s.listSubscriptions)
	mux.HandleFunc("GET /tenants", s.listTenants)
	mux.HandleFunc("GET /providers/Microsoft.Management/managementGroups", s.listManagementGroups)
	mux.HandleFunc("GET /providers/Microsoft.Management/managementGroups/{id}/descendants", s.listManagementGroupDescendants)
	mux.HandleFunc("POST /providers/Microsoft.ResourceGraph/resources", s.queryResourceGraph)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}", s.getSubscription)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/resources", s.listResources)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers", s.listProviders)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/{namespace}", s.getProvider)
	mux.HandleFunc("POST /subscriptions/{subscriptionId}/providers/{namespace}/register", s.registerProvider)
	mux.HandleFunc("POST /subscriptions/{subscriptionId}/providers/{namespace}/unregister", s.registerProvider)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.Compute/virtualMachines", s.listSubProvider("Microsoft.Compute/virtualMachines"))
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.KeyVault/vaults", s.listSubProvider("Microsoft.KeyVault/vaults"))
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.Storage/storageAccounts", s.listStorageAccounts)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.Web/sites", s.listWebSites)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.ContainerRegistry/registries", s.listSubProvider("Microsoft.ContainerRegistry/registries"))
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.ContainerService/managedClusters", s.listSubProvider("Microsoft.ContainerService/managedClusters"))
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.Logic/workflows", s.listSubProvider("Microsoft.Logic/workflows"))
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.Automation/automationAccounts", s.listEmptyARM)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.Compute/virtualMachineScaleSets", s.listEmptyARM)
	// Resource Groups REST uses `resourcegroups`; resource IDs and nested
	// provider routes use `resourceGroups`. Register both; HTTP middleware
	// also canonicalizes the segment before ServeMux match.
	for _, seg := range []string{"resourcegroups", "resourceGroups"} {
		mux.HandleFunc("GET /subscriptions/{subscriptionId}/"+seg+"/{resourceGroupName}", s.getResourceGroup)
		mux.HandleFunc("PUT /subscriptions/{subscriptionId}/"+seg+"/{resourceGroupName}", s.putResourceGroup)
		mux.HandleFunc("DELETE /subscriptions/{subscriptionId}/"+seg+"/{resourceGroupName}", s.deleteResourceGroup)
		mux.HandleFunc("GET /subscriptions/{subscriptionId}/"+seg, s.listResourceGroups)
	}
}

func (s *Service) principal(ctx context.Context) (authn.Principal, bool) {
	if s.PrincipalFrom != nil {
		return s.PrincipalFrom(ctx)
	}
	return authn.PrincipalFromContext(ctx)
}

func (s *Service) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

func requestClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func requireAPIVersion(w http.ResponseWriter, r *http.Request) bool {
	if strings.TrimSpace(r.URL.Query().Get("api-version")) == "" {
		azerrors.BadRequest(w, "api-version query parameter is required")
		return false
	}
	return true
}

func (s *Service) require(w http.ResponseWriter, r *http.Request, action, scope string) (authn.Principal, bool) {
	p, ok := s.principal(r.Context())
	if !ok {
		azerrors.Unauthenticated(w, "")
		return authn.Principal{}, false
	}
	if !p.AllowsARM() {
		azerrors.InvalidAuthenticationTokenAudience(w, "")
		return authn.Principal{}, false
	}
	if !azauth.RequireAuthzEvaluator(w, p.IsRoot, s.Authz) {
		return authn.Principal{}, false
	}
	if p.IsRoot {
		return p, true
	}
	allowed, err := s.Authz.Evaluate(p.ID, p.IsRoot, action, scope)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return authn.Principal{}, false
	}
	if !allowed {
		azerrors.Forbidden(w, "")
		return authn.Principal{}, false
	}
	return p, true
}

// subscriptionListCaller authenticates a subscription list.
// A nil evaluator is rejected with RequireARMBearer (or RequireAuthzEvaluator
// when the handler has no authenticator) before any Evaluate call, so a
// non-root caller gets 403. A configured evaluator is not applied to the
// parent /subscriptions scope here: that scope does not cover an Owner grant
// on one child subscription, and a deny would hide the rows the caller can read.
func (s *Service) subscriptionListCaller(w http.ResponseWriter, r *http.Request) (authn.Principal, bool) {
	const action = "Microsoft.Resources/subscriptions/read"
	if s.Auth != nil && s.Authz == nil {
		return azauth.RequireARMBearer(w, r, s.Auth, nil, action, "/subscriptions")
	}
	if s.Auth != nil {
		p, err := s.Auth.AuthenticateRequest(r)
		if err != nil {
			azerrors.Unauthenticated(w, "")
			return authn.Principal{}, false
		}
		if !p.AllowsARM() {
			azerrors.InvalidAuthenticationTokenAudience(w, "")
			return authn.Principal{}, false
		}
		return p, true
	}
	p, ok := s.principal(r.Context())
	if !ok {
		azerrors.Unauthenticated(w, "")
		return authn.Principal{}, false
	}
	if !p.AllowsARM() {
		azerrors.InvalidAuthenticationTokenAudience(w, "")
		return authn.Principal{}, false
	}
	if !azauth.RequireAuthzEvaluator(w, p.IsRoot, s.Authz) {
		return authn.Principal{}, false
	}
	return p, true
}

func (s *Service) subscriptionVisible(w http.ResponseWriter, p authn.Principal, scope string) (bool, error) {
	if p.IsRoot {
		return true, nil
	}
	if s.Authz == nil {
		azerrors.Forbidden(w, "")
		return false, errNilAuthorizer
	}
	allowed, err := s.Authz.Evaluate(p.ID, false, "Microsoft.Resources/subscriptions/read", scope)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return false, err
	}
	return allowed, nil
}

var errNilAuthorizer = errors.New("nil authorizer")

// requireSubscriptionAccess authenticates and authorizes an action at a
// subscription scope, using the configured authenticator when present.
func (s *Service) requireSubscriptionAccess(w http.ResponseWriter, r *http.Request, action, subID string) (authn.Principal, bool) {
	scope := "/subscriptions/" + subID
	if s.Auth != nil {
		return azauth.RequireARMBearer(w, r, s.Auth, s.Authz, action, scope)
	}
	return s.require(w, r, action, scope)
}

func (s *Service) requireSubscriptionExists(w http.ResponseWriter, subID string) bool {
	if _, _, _, found, err := s.Store.GetSubscription(subID); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return false
	} else if !found {
		azerrors.NotFound(w, "Subscription not found")
		return false
	}
	return true
}

// authorizeAt authenticates and authorizes an action at an arbitrary ARM scope.
func (s *Service) authorizeAt(w http.ResponseWriter, r *http.Request, action, scope string) (authn.Principal, bool) {
	if s.Auth != nil {
		return azauth.RequireARMBearer(w, r, s.Auth, s.Authz, action, scope)
	}
	return s.require(w, r, action, scope)
}

// requireExistingSubscription authorizes the caller at subscription scope and
// then returns 404 when the subscription row does not exist.
func (s *Service) requireExistingSubscription(w http.ResponseWriter, r *http.Request, action, subID string) (authn.Principal, bool) {
	p, ok := s.requireSubscriptionAccess(w, r, action, subID)
	if !ok {
		return authn.Principal{}, false
	}
	if !s.requireSubscriptionExists(w, subID) {
		return authn.Principal{}, false
	}
	return p, true
}

func (s *Service) getSubscription(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	subID := r.PathValue("subscriptionId")
	scope := "/subscriptions/" + subID
	const action = "Microsoft.Resources/subscriptions/read"
	if s.Auth != nil {
		if _, ok := azauth.RequireARMBearer(w, r, s.Auth, s.Authz, action, scope); !ok {
			return
		}
	} else if _, ok := s.require(w, r, action, scope); !ok {
		return
	}
	displayName, state, tenantID, ok, err := s.Store.GetSubscription(subID)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "Subscription not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":             "/subscriptions/" + subID,
		"subscriptionId": subID,
		"displayName":    displayName,
		"state":          state,
		"tenantId":       tenantID,
	})
}

func (s *Service) getResourceGroup(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	subID := r.PathValue("subscriptionId")
	name := r.PathValue("resourceGroupName")
	scope := "/subscriptions/" + subID + "/resourceGroups/" + name
	if _, ok := s.authorizeAt(w, r, "Microsoft.Resources/subscriptions/resourceGroups/read", scope); !ok {
		return
	}
	if !s.requireSubscriptionExists(w, subID) {
		return
	}
	location, ok, err := s.Store.GetResourceGroup(subID, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "Resource group '"+name+"' could not be found.")
		return
	}
	writeJSON(w, http.StatusOK, resourceGroupJSON(subID, name, location))
}

func (s *Service) putResourceGroup(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	subID := r.PathValue("subscriptionId")
	name := r.PathValue("resourceGroupName")
	scope := "/subscriptions/" + subID + "/resourceGroups/" + name
	p, ok := s.authorizeAt(w, r, "Microsoft.Resources/subscriptions/resourceGroups/write", scope)
	if !ok {
		return
	}
	if !s.requireSubscriptionExists(w, subID) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		azerrors.BadRequest(w, "unable to read body")
		return
	}
	var req struct {
		Location string `json:"location"`
	}
	if len(body) > 0 {
		if err := json.Unmarshal(body, &req); err != nil {
			azerrors.BadRequest(w, "invalid JSON body")
			return
		}
	}
	location := strings.TrimSpace(req.Location)
	if location == "" {
		azerrors.BadRequest(w, "location is required")
		return
	}
	if err := s.Store.UpsertResourceGroup(subID, name, location); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	_ = s.Store.AppendActivityLogRow(store.ActivityLogRow{
		Timestamp:  s.now(),
		Caller:     p.ID,
		Operation:  "Microsoft.Resources/subscriptions/resourceGroups/write",
		ResourceID: scope,
		Status:     "Succeeded",
		ClientIP:   requestClientIP(r),
	})
	writeJSON(w, http.StatusOK, resourceGroupJSON(subID, name, location))
}

func (s *Service) deleteResourceGroup(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	subID := r.PathValue("subscriptionId")
	name := r.PathValue("resourceGroupName")
	scope := "/subscriptions/" + subID + "/resourceGroups/" + name
	if _, ok := s.authorizeAt(w, r, "Microsoft.Resources/subscriptions/resourceGroups/delete", scope); !ok {
		return
	}
	if !s.requireSubscriptionExists(w, subID) {
		return
	}
	found, err := s.Store.DeleteResourceGroup(subID, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !found {
		azerrors.WriteARM(w, http.StatusNotFound, "ResourceGroupNotFound", "Resource group '"+name+"' could not be found.")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (s *Service) listResourceGroups(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	subID := r.PathValue("subscriptionId")
	const rgReadAction = "Microsoft.Resources/subscriptions/resourceGroups/read"
	if _, ok := s.requireExistingSubscription(w, r, rgReadAction, subID); !ok {
		return
	}
	list, err := s.Store.ListResourceGroups(subID)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	value := make([]map[string]any, 0, len(list))
	for _, rg := range list {
		value = append(value, resourceGroupJSON(subID, rg.Name, rg.Location))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (s *Service) listResources(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	subID := r.PathValue("subscriptionId")
	if _, ok := s.requireExistingSubscription(w, r, "Microsoft.Resources/resources/read", subID); !ok {
		return
	}
	resources, err := s.Store.ListSubscriptionResources(subID)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	filter := r.URL.Query().Get("$filter")
	rgFilter := parseEqualityFilter(filter, "resourceGroup")
	typeFilter := parseEqualityFilter(filter, "resourceType")
	locationFilter := parseEqualityFilter(filter, "location")
	value := make([]map[string]any, 0, len(resources))
	for _, res := range resources {
		rgName := resourceGroupFromID(res.ID)
		if rgFilter != "" && !strings.EqualFold(rgName, rgFilter) {
			continue
		}
		if typeFilter != "" && !strings.EqualFold(res.Type, typeFilter) {
			continue
		}
		if locationFilter != "" && !strings.EqualFold(res.Location, locationFilter) {
			continue
		}
		item := map[string]any{
			"id":       res.ID,
			"name":     res.Name,
			"type":     res.Type,
			"location": res.Location,
		}
		if rgName != "" {
			item["resourceGroup"] = rgName
		}
		value = append(value, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (s *Service) listProviders(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	subID := r.PathValue("subscriptionId")
	if _, ok := s.requireExistingSubscription(w, r, "Microsoft.Resources/providers/read", subID); !ok {
		return
	}
	providers := make([]map[string]any, 0, len(builtinProviderNamespaces))
	for _, ns := range providerNamespaces() {
		providers = append(providers, providerJSON(subID, ns, "Registered"))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": providers})
}

func resourceGroupJSON(subID, name, location string) map[string]any {
	return map[string]any{
		"id":       "/subscriptions/" + subID + "/resourceGroups/" + name,
		"name":     name,
		"type":     "Microsoft.Resources/resourceGroups",
		"location": location,
		"properties": map[string]any{
			"provisioningState": "Succeeded",
		},
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
