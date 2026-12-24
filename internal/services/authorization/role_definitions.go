package authorization

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
)

func (s *Service) mountRoleDefinitions(mux *http.ServeMux) {
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleDefinitions", s.listRoleDefinitionsAtSubscription)
	mux.HandleFunc("GET /subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}", s.getRoleDefinitionAtSubscription)
	mux.HandleFunc("PUT /subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}", s.putRoleDefinitionAtSubscription)
	mux.HandleFunc("DELETE /subscriptions/{subscriptionId}/providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}", s.deleteRoleDefinitionAtSubscription)
	mux.HandleFunc("GET /providers/Microsoft.Authorization/roleDefinitions", s.listRoleDefinitionsTenant)
	mux.HandleFunc("GET /providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}", s.getRoleDefinitionTenant)
	mux.HandleFunc("PUT /providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}", s.putRoleDefinitionTenant)
	mux.HandleFunc("DELETE /providers/Microsoft.Authorization/roleDefinitions/{roleDefinitionId}", s.deleteRoleDefinitionTenant)
}

func (s *Service) listRoleDefinitionsAtSubscription(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	sub := r.PathValue("subscriptionId")
	if _, ok := s.require(w, r, "Microsoft.Authorization/roleDefinitions/read", "/subscriptions/"+sub); !ok {
		return
	}
	s.writeRoleDefinitionList(w, "/subscriptions/"+sub)
}

func (s *Service) getRoleDefinitionAtSubscription(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	sub := r.PathValue("subscriptionId")
	if _, ok := s.require(w, r, "Microsoft.Authorization/roleDefinitions/read", "/subscriptions/"+sub); !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("roleDefinitionId"))
	s.writeRoleDefinition(w, "/subscriptions/"+sub, id)
}

func (s *Service) putRoleDefinitionAtSubscription(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("subscriptionId")
	s.putRoleDefinition(w, r, "/subscriptions/"+sub, "/subscriptions/"+sub, r.PathValue("roleDefinitionId"))
}

func (s *Service) deleteRoleDefinitionAtSubscription(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("subscriptionId")
	s.deleteRoleDefinition(w, r, "/subscriptions/"+sub, "/subscriptions/"+sub, r.PathValue("roleDefinitionId"))
}

func (s *Service) listRoleDefinitionsTenant(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	if _, ok := s.require(w, r, "Microsoft.Authorization/roleDefinitions/read", "/"); !ok {
		return
	}
	s.writeRoleDefinitionList(w, "")
}

func (s *Service) getRoleDefinitionTenant(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	if _, ok := s.require(w, r, "Microsoft.Authorization/roleDefinitions/read", "/"); !ok {
		return
	}
	id := strings.TrimSpace(r.PathValue("roleDefinitionId"))
	s.writeRoleDefinition(w, "", id)
}

func (s *Service) putRoleDefinitionTenant(w http.ResponseWriter, r *http.Request) {
	s.putRoleDefinition(w, r, "", "/", r.PathValue("roleDefinitionId"))
}

func (s *Service) deleteRoleDefinitionTenant(w http.ResponseWriter, r *http.Request) {
	s.deleteRoleDefinition(w, r, "", "/", r.PathValue("roleDefinitionId"))
}

func (s *Service) writeRoleDefinitionList(w http.ResponseWriter, scopePrefix string) {
	custom, err := s.Store.ListCustomRoleDefinitions()
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": roleDefinitionList(scopePrefix, custom)})
}

func (s *Service) writeRoleDefinition(w http.ResponseWriter, scopePrefix, id string) {
	if doc, ok := roleDefinitionByName(scopePrefix, id); ok {
		writeJSON(w, http.StatusOK, doc)
		return
	}
	role, found, err := s.Store.GetCustomRoleDefinition(id)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !found {
		azerrors.WriteARM(w, http.StatusNotFound, "ResourceNotFound", "role definition not found")
		return
	}
	writeJSON(w, http.StatusOK, customRoleDefinitionARM(scopePrefix, role))
}

func (s *Service) putRoleDefinition(w http.ResponseWriter, r *http.Request, scopePrefix, authScope, rawName string) {
	if !requireAPIVersion(w, r) {
		return
	}
	if _, ok := s.require(w, r, "Microsoft.Authorization/roleDefinitions/write", authScope); !ok {
		return
	}
	name := roleDefinitionDisplayName(rawName)
	if name == "" {
		azerrors.BadRequest(w, "roleDefinitionId is required")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		azerrors.BadRequest(w, "unable to read body")
		return
	}
	var req struct {
		Properties struct {
			RoleName         string             `json:"roleName"`
			Description      string             `json:"description"`
			Type             string             `json:"type"`
			Permissions      []authz.Permission `json:"permissions"`
			AssignableScopes []string           `json:"assignableScopes"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		azerrors.BadRequest(w, "invalid JSON body")
		return
	}
	props := req.Properties
	roleName := strings.TrimSpace(props.RoleName)
	if roleName == "" {
		azerrors.BadRequest(w, "properties.roleName is required")
		return
	}
	roleType := strings.TrimSpace(props.Type)
	if roleType == "" {
		roleType = "CustomRole"
	}
	if !strings.EqualFold(roleType, "CustomRole") {
		azerrors.BadRequest(w, "properties.type must be CustomRole")
		return
	}
	scopes := normalizeStrings(props.AssignableScopes)
	if len(scopes) == 0 {
		if strings.HasPrefix(scopePrefix, "/subscriptions/") {
			scopes = []string{scopePrefix}
		} else {
			scopes = []string{"/"}
		}
	}
	role := authz.CustomRoleDefinition{
		Name:             name,
		RoleName:         roleName,
		Description:      props.Description,
		Type:             "CustomRole",
		Permissions:      normalizePermissions(props.Permissions),
		AssignableScopes: scopes,
	}
	if err := s.Store.PutCustomRoleDefinition(role); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, customRoleDefinitionARM(scopePrefix, role))
}

func (s *Service) deleteRoleDefinition(w http.ResponseWriter, r *http.Request, scopePrefix, authScope, rawName string) {
	if !requireAPIVersion(w, r) {
		return
	}
	if _, ok := s.require(w, r, "Microsoft.Authorization/roleDefinitions/delete", authScope); !ok {
		return
	}
	name := roleDefinitionDisplayName(rawName)
	if name == "" {
		azerrors.BadRequest(w, "roleDefinitionId is required")
		return
	}
	role, found, err := s.Store.DeleteCustomRoleDefinition(name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !found {
		azerrors.WriteARM(w, http.StatusNotFound, "ResourceNotFound", "role definition not found")
		return
	}
	writeJSON(w, http.StatusOK, customRoleDefinitionARM(scopePrefix, role))
}

func roleDefinitionDisplayName(id string) string {
	id = strings.TrimSpace(id)
	if i := strings.LastIndex(id, "/"); i >= 0 {
		id = id[i+1:]
	}
	return strings.TrimSpace(id)
}

func roleDefinitionList(scopePrefix string, custom []authz.CustomRoleDefinition) []map[string]any {
	roles := authz.BuiltInRoles()
	out := make([]map[string]any, 0, len(roles)+len(custom))
	for _, role := range roles {
		out = append(out, authz.RoleDefinitionARM(scopePrefix, role))
	}
	for _, role := range custom {
		out = append(out, customRoleDefinitionARM(scopePrefix, role))
	}
	return out
}

func customRoleDefinitionARM(scopePrefix string, role authz.CustomRoleDefinition) map[string]any {
	roleType := strings.TrimSpace(role.Type)
	if roleType == "" {
		roleType = "CustomRole"
	}
	return map[string]any{
		"id":   scopePrefix + "/providers/Microsoft.Authorization/roleDefinitions/" + role.Name,
		"type": "Microsoft.Authorization/roleDefinitions",
		"name": role.Name,
		"properties": map[string]any{
			"roleName":         role.RoleName,
			"type":             roleType,
			"description":      role.Description,
			"permissions":      normalizePermissions(role.Permissions),
			"assignableScopes": normalizeStrings(role.AssignableScopes),
		},
	}
}

func normalizePermissions(in []authz.Permission) []authz.Permission {
	out := make([]authz.Permission, 0, len(in))
	for _, p := range in {
		out = append(out, authz.Permission{
			Actions:        cleanStrings(p.Actions),
			NotActions:     cleanStrings(p.NotActions),
			DataActions:    cleanStrings(p.DataActions),
			NotDataActions: cleanStrings(p.NotDataActions),
		})
	}
	return out
}

func cleanStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

func normalizeStrings(in []string) []string {
	return cleanStrings(in)
}

func roleDefinitionByName(scopePrefix, name string) (map[string]any, bool) {
	want := authz.RoleDefinitionIDName(name)
	for _, role := range authz.BuiltInRoles() {
		if authz.RoleDefinitionIDName(role.Name) == want || strings.EqualFold(role.RoleName, strings.TrimSpace(name)) {
			return authz.RoleDefinitionARM(scopePrefix, role), true
		}
	}
	return nil, false
}
