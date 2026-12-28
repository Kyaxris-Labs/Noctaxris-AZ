package authorization

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
	"github.com/google/uuid"
)

// Service serves Microsoft.Authorization role assignment ARM APIs.
type Service struct {
	Store          *store.Store
	Authz          *authz.Evaluator
	PrincipalFrom  func(context.Context) (authn.Principal, bool)
	SubscriptionID string
}

// Mount registers role assignment and role definition routes.
func (s *Service) Mount(mux *http.ServeMux) {
	s.mountRoleDefinitions(mux)
	mux.HandleFunc("PUT /subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.putAtSubscription)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.getAtSubscription)
	mux.HandleFunc("DELETE /subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.deleteAtSubscription)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleAssignments", s.listAtSubscription)
	mux.HandleFunc("PUT /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.putAtResourceGroup)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.getAtResourceGroup)
	mux.HandleFunc("DELETE /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.deleteAtResourceGroup)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.Authorization/roleAssignments", s.listAtResourceGroup)
	// Resource scope (e.g. Key Vault vault, App Configuration store, Event Hubs namespace).
	mux.HandleFunc("PUT /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/{resourceProvider}/{resourceType}/{resourceName}/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.putAtResource)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/{resourceProvider}/{resourceType}/{resourceName}/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.getAtResource)
	mux.HandleFunc("DELETE /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/{resourceProvider}/{resourceType}/{resourceName}/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.deleteAtResource)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/{resourceProvider}/{resourceType}/{resourceName}/providers/Microsoft.Authorization/roleAssignments", s.listAtResource)
	s.mountBlobContainerRoleAssignments(mux)
	s.mountEventHubsHubRoleAssignments(mux)
}

func (s *Service) principal(ctx context.Context) (authn.Principal, bool) {
	if s.PrincipalFrom != nil {
		return s.PrincipalFrom(ctx)
	}
	return authn.PrincipalFromContext(ctx)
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

func (s *Service) putAtSubscription(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("subscriptionId")
	name := r.PathValue("roleAssignmentName")
	scope := "/subscriptions/" + subID
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.putRoleAssignment(w, r, scope, id, name)
}

func (s *Service) getAtSubscription(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("subscriptionId")
	name := r.PathValue("roleAssignmentName")
	scope := "/subscriptions/" + subID
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.getRoleAssignment(w, r, scope, id, name)
}

func (s *Service) putAtResourceGroup(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("subscriptionId")
	rg := r.PathValue("resourceGroupName")
	name := r.PathValue("roleAssignmentName")
	scope := "/subscriptions/" + subID + "/resourceGroups/" + rg
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.putRoleAssignment(w, r, scope, id, name)
}

func (s *Service) getAtResourceGroup(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("subscriptionId")
	rg := r.PathValue("resourceGroupName")
	name := r.PathValue("roleAssignmentName")
	scope := "/subscriptions/" + subID + "/resourceGroups/" + rg
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.getRoleAssignment(w, r, scope, id, name)
}

func (s *Service) deleteAtSubscription(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("subscriptionId")
	name := r.PathValue("roleAssignmentName")
	scope := "/subscriptions/" + subID
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.deleteRoleAssignment(w, r, scope, id, name)
}

func (s *Service) deleteAtResourceGroup(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("subscriptionId")
	rg := r.PathValue("resourceGroupName")
	name := r.PathValue("roleAssignmentName")
	scope := "/subscriptions/" + subID + "/resourceGroups/" + rg
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.deleteRoleAssignment(w, r, scope, id, name)
}

func (s *Service) listAtSubscription(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("subscriptionId")
	scope := "/subscriptions/" + subID
	s.listRoleAssignments(w, r, scope)
}

func (s *Service) listAtResourceGroup(w http.ResponseWriter, r *http.Request) {
	subID := r.PathValue("subscriptionId")
	rg := r.PathValue("resourceGroupName")
	scope := "/subscriptions/" + subID + "/resourceGroups/" + rg
	s.listRoleAssignments(w, r, scope)
}

func resourceScope(r *http.Request) string {
	return "/subscriptions/" + r.PathValue("subscriptionId") +
		"/resourceGroups/" + r.PathValue("resourceGroupName") +
		"/providers/" + r.PathValue("resourceProvider") +
		"/" + r.PathValue("resourceType") +
		"/" + r.PathValue("resourceName")
}

func (s *Service) putAtResource(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("roleAssignmentName")
	scope := resourceScope(r)
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.putRoleAssignment(w, r, scope, id, name)
}

func (s *Service) getAtResource(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("roleAssignmentName")
	scope := resourceScope(r)
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.getRoleAssignment(w, r, scope, id, name)
}

func (s *Service) deleteAtResource(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("roleAssignmentName")
	scope := resourceScope(r)
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.deleteRoleAssignment(w, r, scope, id, name)
}

func (s *Service) listAtResource(w http.ResponseWriter, r *http.Request) {
	s.listRoleAssignments(w, r, resourceScope(r))
}

func (s *Service) listRoleAssignments(w http.ResponseWriter, r *http.Request, scope string) {
	if !requireAPIVersion(w, r) {
		return
	}
	if _, ok := s.require(w, r, "Microsoft.Authorization/roleAssignments/read", scope); !ok {
		return
	}
	if !s.requireScopeExists(w, scope) {
		return
	}
	list, err := s.Store.ListRoleAssignmentsByScopePrefix(scope)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	list, err = s.includeInheritedRoleAssignments(scope, list)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	filter := r.URL.Query().Get("$filter")
	principalFilter := parseRoleAssignmentFilter(filter, "principalId")
	roleFilter := parseRoleAssignmentFilter(filter, "roleDefinitionId")
	if principalFilter != "" || roleFilter != "" {
		filtered := make([]authz.Assignment, 0, len(list))
		for _, a := range list {
			if principalFilter != "" && !strings.EqualFold(a.PrincipalID, principalFilter) {
				continue
			}
			if roleFilter != "" && !strings.EqualFold(authz.RoleDefinitionIDName(a.RoleDefinitionID), authz.RoleDefinitionIDName(roleFilter)) {
				continue
			}
			filtered = append(filtered, a)
		}
		list = filtered
	}
	value := make([]map[string]any, 0, len(list))
	for _, a := range list {
		name := a.ID
		if i := strings.LastIndex(a.ID, "/"); i >= 0 {
			name = a.ID[i+1:]
		}
		value = append(value, roleAssignmentJSON(a, name))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

// requireScopeExists rejects role collection requests under a resource group
// that does not exist instead of returning inherited assignments or roles.
func (s *Service) requireScopeExists(w http.ResponseWriter, scope string) bool {
	parts := strings.Split(strings.Trim(scope, "/"), "/")
	if len(parts) < 4 || !strings.EqualFold(parts[0], "subscriptions") || !strings.EqualFold(parts[2], "resourceGroups") {
		return true
	}
	subID, rgName := parts[1], parts[3]
	if strings.TrimSpace(subID) == "" || strings.TrimSpace(rgName) == "" {
		return true
	}
	_, _, _, subOK, err := s.Store.GetSubscription(subID)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return false
	}
	if !subOK {
		azerrors.WriteARM(w, http.StatusNotFound, "SubscriptionNotFound", "The subscription '"+subID+"' could not be found.")
		return false
	}
	_, rgOK, err := s.Store.GetResourceGroup(subID, rgName)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return false
	}
	if !rgOK {
		azerrors.WriteARM(w, http.StatusNotFound, "ResourceGroupNotFound", "Resource group '"+rgName+"' could not be found.")
		return false
	}
	return true
}

func validRoleAssignmentName(name string) bool {
	name = strings.TrimSpace(name)
	if len(name) != 36 || strings.Count(name, "-") != 4 {
		return false
	}
	_, err := uuid.Parse(name)
	return err == nil
}

func (s *Service) putRoleAssignment(w http.ResponseWriter, r *http.Request, scope, id, name string) {
	if !requireAPIVersion(w, r) {
		return
	}
	p, ok := s.require(w, r, "Microsoft.Authorization/roleAssignments/write", scope)
	if !ok {
		return
	}
	if !validRoleAssignmentName(name) {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRoleAssignmentName", "The role assignment name must be a valid GUID.")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		azerrors.BadRequest(w, "unable to read body")
		return
	}
	var req struct {
		Properties struct {
			RoleDefinitionID string `json:"roleDefinitionId"`
			PrincipalID      string `json:"principalId"`
			PrincipalType    string `json:"principalType"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		azerrors.BadRequest(w, "invalid JSON body")
		return
	}
	roleDef := strings.TrimSpace(req.Properties.RoleDefinitionID)
	principalID := strings.TrimSpace(req.Properties.PrincipalID)
	if roleDef == "" || principalID == "" {
		azerrors.BadRequest(w, "properties.roleDefinitionId and properties.principalId are required")
		return
	}
	principalType := strings.TrimSpace(req.Properties.PrincipalType)
	if principalType == "" {
		principalType = "ServicePrincipal"
	}
	switch {
	case strings.EqualFold(principalType, "User"):
		principalType = "User"
	case strings.EqualFold(principalType, "Group"):
		principalType = "Group"
	case strings.EqualFold(principalType, "ServicePrincipal"):
		principalType = "ServicePrincipal"
	default:
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidPrincipalType",
			"principalType must be User, Group, or ServicePrincipal.")
		return
	}
	if kind, found, err := s.Store.LookupPrincipalKind(principalID); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if found && !strings.EqualFold(principalType, kind) {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidPrincipalType",
			"The principal type '"+principalType+"' does not match the directory object type '"+kind+"' for principal '"+principalID+"'.")
		return
	}
	if !p.IsRoot {
		allowed, allowedRoles, restricted, err := s.Store.RoleAssignmentAllowlistWithRoles(p.ID, store.RoleAssignmentAllowlistKeyVault)
		if err != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if restricted && !roleAssignmentAllowed(allowed, allowedRoles, principalID, roleDef) {
			azerrors.WriteARM(w, http.StatusForbidden, "AuthorizationFailed", "role assignment target or role definition is not permitted")
			return
		}
	}
	existing, err := s.Store.ListRoleAssignmentsByScopePrefix(scope)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	for _, a := range existing {
		if strings.EqualFold(a.ID, id) {
			continue
		}
		if strings.EqualFold(a.Scope, scope) &&
			strings.EqualFold(a.PrincipalID, principalID) &&
			strings.EqualFold(authz.RoleDefinitionIDName(a.RoleDefinitionID), authz.RoleDefinitionIDName(roleDef)) {
			azerrors.WriteARM(w, http.StatusConflict, "RoleAssignmentExists", "The role assignment already exists.")
			return
		}
	}
	a := authz.Assignment{
		ID:               id,
		Scope:            scope,
		RoleDefinitionID: roleDef,
		PrincipalID:      principalID,
		PrincipalType:    principalType,
	}
	if err := s.Store.UpsertRoleAssignment(a); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	_ = s.Store.AppendActivityLog(p.ID, "Microsoft.Authorization/roleAssignments/write", id, "Succeeded", "")
	writeJSON(w, http.StatusOK, roleAssignmentJSON(a, name))
}

func (s *Service) getRoleAssignment(w http.ResponseWriter, r *http.Request, scope, id, name string) {
	if !requireAPIVersion(w, r) {
		return
	}
	if _, ok := s.require(w, r, "Microsoft.Authorization/roleAssignments/read", scope); !ok {
		return
	}
	if !validRoleAssignmentName(name) {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRoleAssignmentName", "The role assignment name must be a valid GUID.")
		return
	}
	a, ok, err := s.Store.GetRoleAssignment(id)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "Role assignment not found")
		return
	}
	writeJSON(w, http.StatusOK, roleAssignmentJSON(a, name))
}

func (s *Service) deleteRoleAssignment(w http.ResponseWriter, r *http.Request, scope, id, name string) {
	if !requireAPIVersion(w, r) {
		return
	}
	p, ok := s.require(w, r, "Microsoft.Authorization/roleAssignments/delete", scope)
	if !ok {
		return
	}
	if !validRoleAssignmentName(name) {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRoleAssignmentName", "The role assignment name must be a valid GUID.")
		return
	}
	if !p.IsRoot {
		allowed, allowedRoles, restricted, err := s.Store.RoleAssignmentAllowlistWithRoles(p.ID, store.RoleAssignmentAllowlistKeyVault)
		if err != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if restricted {
			existing, found, err := s.Store.GetRoleAssignment(id)
			if err != nil {
				azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
				return
			}
			if !found {
				azerrors.NotFound(w, "Role assignment not found")
				return
			}
			if !roleAssignmentAllowed(allowed, allowedRoles, existing.PrincipalID, existing.RoleDefinitionID) {
				azerrors.WriteARM(w, http.StatusForbidden, "AuthorizationFailed", "role assignment target or role definition is not permitted")
				return
			}
		}
	}
	a, found, err := s.Store.DeleteRoleAssignment(id)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !found {
		azerrors.NotFound(w, "Role assignment not found")
		return
	}
	_ = s.Store.AppendActivityLog(p.ID, "Microsoft.Authorization/roleAssignments/delete", id, "Succeeded", "")
	writeJSON(w, http.StatusOK, roleAssignmentJSON(a, name))
}

func roleAssignmentJSON(a authz.Assignment, name string) map[string]any {
	pt := a.PrincipalType
	if pt == "" {
		pt = "ServicePrincipal"
	}
	return map[string]any{
		"id":   a.ID,
		"name": name,
		"type": "Microsoft.Authorization/roleAssignments",
		"properties": map[string]any{
			"roleDefinitionId": scopedRoleDefinitionID(a.Scope, a.RoleDefinitionID),
			"principalId":      a.PrincipalID,
			"principalType":    pt,
			"scope":            a.Scope,
		},
	}
}

// scopedRoleDefinitionID returns the subscription-scoped role definition path
// Azure Resource Manager uses in role assignment responses so clients such as
// Azure CLI can match the roleDefinitions list for the same scope.
func scopedRoleDefinitionID(scope, roleDefinitionID string) string {
	rd := strings.TrimSpace(roleDefinitionID)
	if rd == "" || strings.HasPrefix(rd, "/subscriptions/") {
		return rd
	}
	parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(scope), "/"), "/")
	if len(parts) < 2 || !strings.EqualFold(parts[0], "subscriptions") || strings.TrimSpace(parts[1]) == "" {
		return rd
	}
	prefix := "/subscriptions/" + parts[1]
	if strings.HasPrefix(rd, "/providers/") {
		return prefix + rd
	}
	if !strings.Contains(rd, "/") {
		return prefix + "/providers/Microsoft.Authorization/roleDefinitions/" + rd
	}
	return rd
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func principalAllowed(allowed []string, principalID string) bool {
	principalID = strings.TrimSpace(principalID)
	for _, id := range allowed {
		if strings.TrimSpace(id) == principalID {
			return true
		}
	}
	return false
}

func roleDefinitionAllowed(allowed []string, roleDefinitionID string) bool {
	want := authz.RoleDefinitionIDName(roleDefinitionID)
	if want == "" {
		return false
	}
	for _, id := range allowed {
		if authz.RoleDefinitionIDName(id) == want {
			return true
		}
	}
	return false
}

func roleAssignmentAllowed(allowedPrincipals, allowedRoles []string, principalID, roleDefinitionID string) bool {
	if !principalAllowed(allowedPrincipals, principalID) {
		return false
	}
	if allowedRoles != nil && !roleDefinitionAllowed(allowedRoles, roleDefinitionID) {
		return false
	}
	return true
}

// includeInheritedRoleAssignments merges assignments applying at the scope
// (ancestor scopes) with assignments at the scope or below (prefix query).
// Results are deduplicated by id and sorted deterministically.
func (s *Service) includeInheritedRoleAssignments(scope string, list []authz.Assignment) ([]authz.Assignment, error) {
	seen := make(map[string]struct{}, len(list))
	combined := make([]authz.Assignment, 0, len(list))
	add := func(a authz.Assignment) {
		if _, ok := seen[a.ID]; ok {
			return
		}
		seen[a.ID] = struct{}{}
		combined = append(combined, a)
	}
	for _, a := range list {
		add(a)
	}
	for _, ancestor := range ancestorScopes(scope) {
		rows, err := s.Store.ListRoleAssignmentsForScope(ancestor)
		if err != nil {
			return nil, err
		}
		for _, a := range rows {
			add(a)
		}
	}
	sort.Slice(combined, func(i, j int) bool { return combined[i].ID < combined[j].ID })
	return combined, nil
}

func parseRoleAssignmentFilter(filter, field string) string {
	filter = strings.TrimSpace(filter)
	if filter == "" {
		return ""
	}
	needle := strings.ToLower(field) + " eq "
	for _, part := range strings.Split(filter, " and ") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(strings.ToLower(part), needle) {
			return strings.Trim(strings.TrimSpace(part[len(needle):]), "'\"")
		}
	}
	return ""
}

func ancestorScopes(scope string) []string {
	parts := strings.Split(strings.Trim(scope, "/"), "/")
	if len(parts) < 2 {
		return nil
	}
	out := make([]string, 0, len(parts)-1)
	for i := len(parts) - 1; i >= 1; i-- {
		parent := "/" + strings.Join(parts[:i], "/")
		if parent != scope {
			out = append(out, parent)
		}
	}
	return out
}
