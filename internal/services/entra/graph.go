package entra

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func (s *Service) mountGraph(mux *http.ServeMux) {
	for _, p := range []string{"/v1.0", "/beta"} {
		mux.HandleFunc("GET "+p+"/organization", s.handleGraphOrganization)
		mux.HandleFunc("GET "+p+"/me", s.handleGraphMe)
		mux.HandleFunc("GET "+p+"/me/{rest...}", s.handleGraphMeSubpath)
		mux.HandleFunc("GET "+p+"/directoryObjects", s.handleGraphDirectoryObjects)
		mux.HandleFunc("GET "+p+"/directoryObjects/{id}", s.handleGraphDirectoryObject)
		mux.HandleFunc("GET "+p+"/users", s.handleGraphUsers)
		mux.HandleFunc("GET "+p+"/users/{id}", s.handleGraphUser)
		mux.HandleFunc("PATCH "+p+"/users/{id}", s.handlePatchUser)
		mux.HandleFunc("GET "+p+"/groups", s.handleGraphGroups)
		mux.HandleFunc("GET "+p+"/groups/{id}", s.handleGraphGroup)
		mux.HandleFunc("GET "+p+"/groups/{id}/members", s.handleGraphGroupMembers)
		mux.HandleFunc("POST "+p+"/groups/{id}/members/$ref", s.handleAddGroupMember)
		mux.HandleFunc("GET "+p+"/groups/{id}/owners", s.handleGraphOwners)
		mux.HandleFunc("POST "+p+"/groups/{id}/owners/$ref", s.handleAddOwner)
		mux.HandleFunc("PATCH "+p+"/groups/{id}", s.handlePatchGroup)
		mux.HandleFunc("GET "+p+"/applications", s.handleListApps)
		mux.HandleFunc("POST "+p+"/applications", s.handleCreateApp)
		mux.HandleFunc("GET "+p+"/applications/{appId}", s.handleGetApp)
		mux.HandleFunc("PATCH "+p+"/applications/{appId}", s.handlePatchApp)
		mux.HandleFunc("DELETE "+p+"/applications/{appId}", s.handleDeleteApp)
		mux.HandleFunc("GET "+p+"/applications/{appId}/owners", s.handleGraphOwners)
		mux.HandleFunc("POST "+p+"/applications/{appId}/owners/$ref", s.handleAddOwner)
		mux.HandleFunc("GET "+p+"/applications/{appId}/ownedObjects", s.handleGraphOwnedObjects)
		mux.HandleFunc("GET "+p+"/applications/{appId}/passwordCredentials", s.handleGraphPasswordCredentials)
		mux.HandleFunc("GET "+p+"/applications/{appId}/keyCredentials", s.handleGraphKeyCredentials)
		mux.HandleFunc("POST "+p+"/applications/{appId}/addPassword", s.handleAddPassword)
		mux.HandleFunc("POST "+p+"/applications/{appId}/addKey", s.handleAddKey)
		mux.HandleFunc("GET "+p+"/applications/{appId}/federatedIdentityCredentials", s.handleListFIC)
		mux.HandleFunc("POST "+p+"/applications/{appId}/federatedIdentityCredentials", s.handleCreateFIC)
		mux.HandleFunc("GET "+p+"/servicePrincipals", s.handleGraphSPs)
		mux.HandleFunc("POST "+p+"/servicePrincipals", s.handleCreateSP)
		mux.HandleFunc("GET "+p+"/servicePrincipals/{id}", s.handleGraphSP)
		mux.HandleFunc("GET "+p+"/servicePrincipals/{id}/owners", s.handleGraphOwners)
		mux.HandleFunc("POST "+p+"/servicePrincipals/{id}/owners/$ref", s.handleAddOwner)
		mux.HandleFunc("GET "+p+"/servicePrincipals/{id}/ownedObjects", s.handleGraphOwnedObjects)
		mux.HandleFunc("GET "+p+"/servicePrincipals/{id}/passwordCredentials", s.handleGraphPasswordCredentials)
		mux.HandleFunc("GET "+p+"/servicePrincipals/{id}/keyCredentials", s.handleGraphKeyCredentials)
		mux.HandleFunc("GET "+p+"/servicePrincipals/{id}/appRoleAssignedTo", s.handleAppRoleAssignedTo)
		mux.HandleFunc("POST "+p+"/servicePrincipals/{id}/addPassword", s.handleAddPassword)
		mux.HandleFunc("POST "+p+"/servicePrincipals/{id}/addKey", s.handleAddKey)
		mux.HandleFunc("GET "+p+"/devices", s.handleGraphDevices)
		mux.HandleFunc("GET "+p+"/devices/{id}", s.handleGraphDevice)
		mux.HandleFunc("PATCH "+p+"/devices/{id}", s.handlePatchDevice)
		mux.HandleFunc("GET "+p+"/devices/{id}/registeredOwners", s.handleGraphOwners)
		mux.HandleFunc("GET "+p+"/directoryRoles", s.handleGraphDirectoryRoles)
		mux.HandleFunc("GET "+p+"/directoryRoles/{id}/members", s.handleGraphRoleMembers)
		mux.HandleFunc("POST "+p+"/directoryRoles/{id}/members/$ref", s.handleAddRoleMember)
		mux.HandleFunc("GET "+p+"/roleManagement/directory/roleDefinitions", s.handleGraphRoleDefinitions)
		mux.HandleFunc("GET "+p+"/roleManagement/directory/roleAssignments", s.handleGraphRoleAssignments)
		mux.HandleFunc("GET "+p+"/roleManagement/directory/roleEligibilityScheduleInstances", s.handleGraphEmptyList)
		mux.HandleFunc("GET "+p+"/policies/roleManagementPolicyAssignments", s.handleGraphEmptyList)
		mux.HandleFunc("GET "+p+"/subscribedSkus", s.handleGraphEmptyList)
		mux.HandleFunc("GET "+p+"/identity/conditionalAccess/policies", s.handleGraphCAPolicies)
		mux.HandleFunc("POST "+p+"/identity/conditionalAccess/policies", s.handleCreateCAPolicy)
		mux.HandleFunc("POST "+p+"/directoryObjects/getByIds", s.handleDirectoryObjectsGetByIDs)
		mux.HandleFunc("GET "+p+"/{path...}", s.handleGraphUnknown)
		mux.HandleFunc("POST "+p+"/{path...}", s.handleGraphUnknownPost)
		mux.HandleFunc(p+"/{path...}", s.handleGraphUnknownMethod)
	}
}

func (s *Service) requireGraph(w http.ResponseWriter, r *http.Request) bool {
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return false
	}
	if !p.AllowsGraph() {
		azerrors.WriteGraph(w, http.StatusForbidden, "InvalidAuthenticationToken", "Access token validation failure. Invalid audience.")
		return false
	}
	return true
}

const applicationAdministratorTemplateID = "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3"
const seededApplicationAdministratorRoleID = "99999999-9999-9999-9999-999999999999"
const globalAdministratorTemplateID = "62e90394-69f5-4237-9190-012177145e10"
const seededGlobalAdministratorRoleID = "88888888-8888-8888-8888-888888888888"
const userAdministratorTemplateID = "fe930be7-5e62-47db-91af-98c3a49a38b1"
const seededUserAdministratorRoleID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
const privilegedRoleAdministratorTemplateID = "e8611ab8-c189-46e8-94e1-60213ab1f814"
const directoryReadersTemplateID = "88d8e3e3-8f55-4a1e-953a-9b9898b8876b"
const globalReaderTemplateID = "f2ef992c-3afb-46b9-b7cf-a126ee74c451"
const seededDirectoryReadersRoleID = "cccccccc-1111-1111-1111-cccccccccccc"
const seededGlobalReaderRoleID = "dddddddd-1111-1111-1111-dddddddddddd"

// requireGraphDirectoryWrite allows root or membership in one of the named directory roles.
func (s *Service) requireGraphDirectoryWrite(w http.ResponseWriter, r *http.Request, roleNames ...string) bool {
	if !s.requireGraph(w, r) {
		return false
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return false
	}
	if p.IsRoot {
		return true
	}
	if s.principalHasDirectoryRole(p.ID, roleNames...) {
		return true
	}
	azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
	return false
}

// requireGraphDirectoryRead allows the process root token or membership in any
// directory role. Subscription RBAC, including Owner, is not a directory role.
func (s *Service) requireGraphDirectoryRead(w http.ResponseWriter, r *http.Request) bool {
	if !s.requireGraph(w, r) {
		return false
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return false
	}
	if p.IsRoot || s.principalHasAnyDirectoryRole(p.ID) {
		return true
	}
	azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
	return false
}

// graphApplicationReadRoles are directory roles that can read application and
// service principal directory metadata across the tenant. Other directory roles
// (for example User Administrator) do not grant application reads.
var graphApplicationReadRoles = []string{
	"Global Administrator",
	"Application Administrator",
	"Cloud Application Administrator",
	"Global Reader",
	"Directory Readers",
}

func (s *Service) graphPrincipalHasApplicationReadRole(p authn.Principal) bool {
	return p.IsRoot || s.principalHasDirectoryRole(p.ID, graphApplicationReadRoles...)
}

// requireGraphApplicationListRead gates collection reads of applications and
// service principals. Directory ownership is item-scoped and does not list.
func (s *Service) requireGraphApplicationListRead(w http.ResponseWriter, r *http.Request) bool {
	if !s.requireGraph(w, r) {
		return false
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return false
	}
	if s.graphPrincipalHasApplicationReadRole(p) {
		return true
	}
	azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
	return false
}

// graphPrincipalOwnsResource reports whether the caller (or an alias of the
// caller's app/SP) is a stored owner of any of resourceIDs.
func (s *Service) graphPrincipalOwnsResource(principalID string, resourceIDs ...string) bool {
	principalID = strings.TrimSpace(principalID)
	if principalID == "" {
		return false
	}
	candidates := s.directoryPrincipalIDs(principalID)
	for _, rid := range resourceIDs {
		rid = strings.TrimSpace(rid)
		if rid == "" {
			continue
		}
		owners, err := s.Store.ListOwners(rid)
		if err != nil {
			continue
		}
		for _, owner := range owners {
			for _, oid := range s.directoryPrincipalIDs(owner) {
				for _, cid := range candidates {
					if oid != "" && oid == cid {
						return true
					}
				}
			}
		}
	}
	return false
}

// graphPrincipalIsSP reports whether the caller is the service principal or
// application that owns sp.
func (s *Service) graphPrincipalIsSP(principalID string, sp store.DirectoryServicePrincipal) bool {
	for _, cid := range s.directoryPrincipalIDs(principalID) {
		if cid != "" && (cid == sp.ID || cid == sp.AppID) {
			return true
		}
	}
	return false
}

// requireGraphApplicationItemRead gates application reads by directory role or
// application ownership.
func (s *Service) requireGraphApplicationItemRead(w http.ResponseWriter, r *http.Request, resourceIDs ...string) bool {
	if !s.requireGraph(w, r) {
		return false
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return false
	}
	if s.graphPrincipalHasApplicationReadRole(p) || s.graphPrincipalOwnsResource(p.ID, resourceIDs...) {
		return true
	}
	azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
	return false
}

// requireGraphServicePrincipalItemRead gates service principal reads by
// directory role, ownership, or the service principal's own identity.
func (s *Service) requireGraphServicePrincipalItemRead(w http.ResponseWriter, r *http.Request, sp store.DirectoryServicePrincipal, extraIDs ...string) bool {
	if !s.requireGraph(w, r) {
		return false
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return false
	}
	if s.graphPrincipalHasApplicationReadRole(p) || s.graphPrincipalIsSP(p.ID, sp) {
		return true
	}
	ids := append([]string{sp.ID, sp.AppID}, extraIDs...)
	if obj, appID, _, found, _ := s.Store.ResolveEntraApp(s.appTenant(), sp.AppID); found {
		ids = append(ids, obj, appID)
	}
	if s.graphPrincipalOwnsResource(p.ID, ids...) {
		return true
	}
	azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
	return false
}

func (s *Service) principalHasDirectoryRole(principalID string, roleNames ...string) bool {
	if principalID == "" || len(roleNames) == 0 {
		return false
	}
	want := map[string]struct{}{}
	for _, name := range roleNames {
		want[strings.ToLower(strings.TrimSpace(name))] = struct{}{}
	}
	roles, err := s.Store.ListDirectoryRoles(s.appTenant())
	if err != nil {
		return false
	}
	candidates := s.directoryPrincipalIDs(principalID)
	for _, role := range roles {
		if !directoryRoleNameMatches(role, want) {
			continue
		}
		members, err := s.Store.ListDirectoryRoleMembers(role.ID)
		if err != nil {
			continue
		}
		for _, mid := range members {
			for _, cid := range candidates {
				if mid == cid {
					return true
				}
			}
		}
	}
	return false
}

func (s *Service) principalHasAnyDirectoryRole(principalID string) bool {
	principalID = strings.TrimSpace(principalID)
	if principalID == "" {
		return false
	}
	roles, err := s.Store.ListDirectoryRoles(s.appTenant())
	if err != nil {
		return false
	}
	candidates := s.directoryPrincipalIDs(principalID)
	for _, role := range roles {
		members, err := s.Store.ListDirectoryRoleMembers(role.ID)
		if err != nil {
			continue
		}
		for _, mid := range members {
			for _, cid := range candidates {
				if mid == cid {
					return true
				}
			}
		}
	}
	return false
}

func directoryRoleNameMatches(role store.DirectoryRole, want map[string]struct{}) bool {
	name := strings.ToLower(strings.TrimSpace(role.DisplayName))
	if _, ok := want[name]; ok {
		return true
	}
	switch role.TemplateID {
	case globalAdministratorTemplateID, seededGlobalAdministratorRoleID:
		_, ok := want["global administrator"]
		return ok
	case applicationAdministratorTemplateID, seededApplicationAdministratorRoleID:
		_, ok := want["application administrator"]
		return ok
	case userAdministratorTemplateID, seededUserAdministratorRoleID:
		_, ok := want["user administrator"]
		return ok
	case privilegedRoleAdministratorTemplateID:
		_, ok := want["privileged role administrator"]
		return ok
	case directoryReadersTemplateID, seededDirectoryReadersRoleID:
		_, ok := want["directory readers"]
		return ok
	case globalReaderTemplateID, seededGlobalReaderRoleID:
		_, ok := want["global reader"]
		return ok
	}
	if role.ID == seededGlobalAdministratorRoleID {
		_, ok := want["global administrator"]
		return ok
	}
	if role.ID == seededApplicationAdministratorRoleID {
		_, ok := want["application administrator"]
		return ok
	}
	if role.ID == seededUserAdministratorRoleID {
		_, ok := want["user administrator"]
		return ok
	}
	return false
}

func (s *Service) directoryPrincipalIDs(principalID string) []string {
	seen := map[string]struct{}{principalID: {}}
	out := []string{principalID}
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	if sp, ok, err := s.Store.GetServicePrincipal(principalID); err == nil && ok {
		add(sp.ID)
		add(sp.AppID)
	}
	if obj, appID, _, ok, err := s.Store.ResolveEntraApp(s.appTenant(), principalID); err == nil && ok {
		add(obj)
		add(appID)
	}
	return out
}

// requireGraphAppWrite allows root, application owners, and Application Administrator.
func (s *Service) requireGraphAppWrite(w http.ResponseWriter, r *http.Request, resourceID string) bool {
	if !s.requireGraph(w, r) {
		return false
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return false
	}
	if p.IsRoot {
		return true
	}
	if s.graphAppWriteAllowed(p.ID, resourceID) {
		return true
	}
	azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
	return false
}

func (s *Service) graphAppWriteAllowed(principalID, resourceID string) bool {
	if principalID == "" || resourceID == "" {
		return false
	}
	owners, err := s.Store.ListOwners(resourceID)
	if err != nil {
		owners = nil
	}
	candidates := s.directoryPrincipalIDs(principalID)
	for _, owner := range owners {
		ownerIDs := s.directoryPrincipalIDs(owner)
		for _, oid := range ownerIDs {
			for _, cid := range candidates {
				if oid == cid {
					return true
				}
			}
		}
	}
	return s.applicationAdministratorAllows(principalID, resourceID)
}

func (s *Service) applicationAdministratorAllows(principalID, resourceID string) bool {
	assignments, err := s.Store.ListUnifiedRoleAssignments()
	if err != nil {
		return s.isApplicationAdministrator(principalID)
	}
	scopeIDs := s.directoryScopeCandidates(resourceID)
	hasScoped := false
	hasTenant := false
	matched := false
	for _, row := range assignments {
		if row["principalId"] != principalID {
			continue
		}
		if !s.isAppAdminRoleID(row["roleDefinitionId"]) {
			continue
		}
		scope := strings.TrimSpace(row["directoryScopeId"])
		if scope == "" || scope == "/" {
			hasTenant = true
			continue
		}
		hasScoped = true
		if directoryScopeMatches(scope, scopeIDs) {
			matched = true
		}
	}
	if matched || hasTenant {
		return true
	}
	if hasScoped {
		return false
	}
	return s.isApplicationAdministrator(principalID)
}

func (s *Service) isAppAdminRoleID(id string) bool {
	if id == applicationAdministratorTemplateID || id == seededApplicationAdministratorRoleID {
		return true
	}
	roles, err := s.Store.ListDirectoryRoles(s.appTenant())
	if err != nil {
		return false
	}
	for _, role := range roles {
		if role.ID != id {
			continue
		}
		if role.TemplateID == applicationAdministratorTemplateID ||
			strings.EqualFold(role.DisplayName, "Application Administrator") {
			return true
		}
	}
	return false
}

func (s *Service) directoryScopeCandidates(resourceID string) []string {
	seen := map[string]struct{}{}
	add := func(id string) {
		id = strings.TrimSpace(id)
		if id == "" {
			return
		}
		seen[id] = struct{}{}
		seen[strings.TrimPrefix(id, "/")] = struct{}{}
	}
	add(resourceID)
	if obj, appID, _, ok, err := s.Store.ResolveEntraApp(s.appTenant(), resourceID); err == nil && ok {
		add(obj)
		add(appID)
	}
	if sp, ok, err := s.Store.GetServicePrincipal(resourceID); err == nil && ok {
		add(sp.ID)
		add(sp.AppID)
		if obj, appID, _, found, err := s.Store.ResolveEntraApp(s.appTenant(), sp.AppID); err == nil && found {
			add(obj)
			add(appID)
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	return out
}

func directoryScopeMatches(scope string, candidates []string) bool {
	scope = strings.TrimPrefix(strings.TrimSpace(scope), "/")
	if scope == "" {
		return false
	}
	for _, c := range candidates {
		if c != "" && scope == strings.TrimPrefix(c, "/") {
			return true
		}
	}
	return false
}

func (s *Service) isApplicationAdministrator(principalID string) bool {
	roles, err := s.Store.ListDirectoryRoles(s.appTenant())
	if err != nil {
		return false
	}
	for _, role := range roles {
		if role.TemplateID != applicationAdministratorTemplateID &&
			role.ID != seededApplicationAdministratorRoleID &&
			!strings.EqualFold(role.DisplayName, "Application Administrator") {
			continue
		}
		members, err := s.Store.ListDirectoryRoleMembers(role.ID)
		if err != nil {
			continue
		}
		for _, id := range members {
			if id == principalID {
				return true
			}
		}
	}
	return false
}

func (s *Service) handleDirectoryObjectsGetByIDs(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	var body struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		azerrors.WriteGraph(w, http.StatusBadRequest, "Request_BadRequest", "invalid JSON body")
		return
	}
	items := make([]map[string]any, 0, len(body.IDs))
	for _, raw := range body.IDs {
		id := strings.TrimSpace(raw)
		if id == "" {
			continue
		}
		if u, ok, err := s.Store.GetDirectoryUser(id); err == nil && ok {
			items = append(items, map[string]any{
				"@odata.type":       "#microsoft.graph.user",
				"id":                u.ID,
				"displayName":       u.DisplayName,
				"userPrincipalName": u.UserPrincipalName,
				"mail":              u.Mail,
			})
			continue
		}
		if sp, ok, err := s.Store.GetServicePrincipal(id); err == nil && ok {
			items = append(items, map[string]any{
				"@odata.type":           "#microsoft.graph.servicePrincipal",
				"id":                    sp.ID,
				"appId":                 sp.AppID,
				"displayName":           sp.DisplayName,
				"servicePrincipalNames": []string{sp.AppID},
			})
			continue
		}
		if row, ok, err := s.Store.GetEntraApp(s.appTenant(), id); err == nil && ok {
			objID := row.ObjectID
			if objID == "" {
				objID = row.AppID
			}
			items = append(items, map[string]any{
				"@odata.type": "#microsoft.graph.application",
				"id":          objID,
				"appId":       row.AppID,
				"displayName": row.DisplayName,
			})
			continue
		}
		if g, ok, err := s.Store.GetDirectoryGroup(id); err == nil && ok {
			items = append(items, map[string]any{
				"@odata.type": "#microsoft.graph.group",
				"id":          g.ID,
				"displayName": g.DisplayName,
				"mail":        g.Mail,
			})
			continue
		}
		if d, ok, err := s.Store.GetDevice(id); err == nil && ok {
			items = append(items, map[string]any{
				"@odata.type": "#microsoft.graph.device",
				"id":          d.ID,
				"displayName": d.DisplayName,
				"deviceId":    d.DeviceID,
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": items})
}

func (s *Service) handleGraphEmptyList(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	s.writeOData(w, r, []map[string]any{})
}

func (s *Service) handleGraphUnknown(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraph(w, r) {
		return
	}
	if s.rejectGraphMethodMismatch(w, r) {
		return
	}
	rest := strings.Trim(r.PathValue("path"), "/")
	if strings.Contains(rest, "applications(appId=") {
		id := store.NormalizeAppIdFilter(rest)
		if id != "" {
			r.SetPathValue("appId", id)
		}
		if !strings.Contains(rest, "/") {
			s.handleGetApp(w, r)
			return
		}
		if strings.HasSuffix(rest, "/owners") {
			s.handleGraphOwners(w, r)
			return
		}
	}
	if s.gateUnknownGraphTargetRead(w, r, rest) {
		return
	}
	if rest == "" || !graphPathLooksLikeItem(rest) {
		s.writeOData(w, r, []map[string]any{})
		return
	}
	azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "Resource not found")
}

func (s *Service) handleGraphUnknownPost(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraph(w, r) {
		return
	}
	if s.rejectGraphMethodMismatch(w, r) {
		return
	}
	azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "Resource not found")
}

func graphPathLooksLikeItem(rest string) bool {
	rest = strings.Trim(rest, "/")
	if rest == "" {
		return false
	}
	if strings.Contains(rest, "(") {
		return true
	}
	last := rest
	if i := strings.LastIndexByte(rest, '/'); i >= 0 {
		last = rest[i+1:]
	}
	return looksLikeGUID(last)
}

func looksLikeGUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	return s[8] == '-' && s[13] == '-' && s[18] == '-' && s[23] == '-'
}

// principalOwnsObjectID is true when pathID is the caller's own object id.
// Both values must be GUID-shaped. A user principal name is not an object id.
func principalOwnsObjectID(principalID, pathID string) bool {
	principalID = strings.TrimSpace(principalID)
	pathID = strings.TrimSpace(pathID)
	if !looksLikeGUID(principalID) || !looksLikeGUID(pathID) {
		return false
	}
	return strings.EqualFold(principalID, pathID)
}

func (s *Service) handleGraphOrganization(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraph(w, r) {
		return
	}
	tid := s.appTenant()
	s.writeOData(w, r, []map[string]any{{
		"id":              tid,
		"displayName":     config.OrganizationName(),
		"verifiedDomains": []map[string]any{{"name": config.OrganizationDomain(), "isDefault": true, "type": "Managed"}},
	}})
}

func (s *Service) handleGraphUsers(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	users, err := s.Store.ListDirectoryUsers(s.appTenant())
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	items := make([]map[string]any, 0, len(users))
	for _, u := range users {
		items = append(items, userJSON(u))
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphUser(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraph(w, r) {
		return
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !(p.IsRoot || s.principalHasAnyDirectoryRole(p.ID) || principalOwnsObjectID(p.ID, id)) {
		if !looksLikeGUID(id) {
			azerrors.WriteGraph(w, http.StatusBadRequest, "Request_BadRequest", "User id must be an object id.")
			return
		}
		azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
		return
	}
	u, ok, err := s.Store.GetDirectoryUser(id)
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !ok {
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "User not found")
		return
	}
	writeJSON(w, http.StatusOK, userJSON(u))
}

func (s *Service) handleGraphGroups(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	groups, err := s.Store.ListDirectoryGroups(s.appTenant())
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	items := make([]map[string]any, 0, len(groups))
	for _, g := range groups {
		items = append(items, groupJSON(g))
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphGroup(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	g, ok, err := s.Store.GetDirectoryGroup(r.PathValue("id"))
	if err != nil || !ok {
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "Group not found")
		return
	}
	writeJSON(w, http.StatusOK, groupJSON(g))
}

func (s *Service) handleGraphGroupMembers(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	ids, types, err := s.Store.ListGroupMembers(r.PathValue("id"))
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	items := make([]map[string]any, 0, len(ids))
	for i, id := range ids {
		typ := "user"
		if i < len(types) {
			typ = types[i]
		}
		items = append(items, map[string]any{"id": id, "@odata.type": "#microsoft.graph." + typ})
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphOwners(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraph(w, r) {
		return
	}
	id, ok := s.ownerTarget(r)
	if !ok {
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "Resource not found")
		return
	}
	path := r.URL.Path
	switch {
	case strings.Contains(path, "/applications/") || strings.Contains(path, "/applications("):
		if !s.requireGraphApplicationItemRead(w, r, id) {
			return
		}
	case strings.Contains(path, "/servicePrincipals/") || strings.Contains(path, "/servicePrincipals("):
		sp, found, err := s.Store.GetServicePrincipal(id)
		if err != nil {
			azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		if !found {
			p, ok := authn.PrincipalFromContext(r.Context())
			if !ok || !s.graphPrincipalHasApplicationReadRole(p) {
				azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
				return
			}
		} else if !s.requireGraphServicePrincipalItemRead(w, r, sp) {
			return
		}
	default:
		if !s.requireGraphDirectoryRead(w, r) {
			return
		}
	}
	owners, err := s.Store.ListOwners(id)
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	items := make([]map[string]any, 0, len(owners))
	for _, oid := range owners {
		items = append(items, map[string]any{"id": oid})
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphSPs(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphApplicationListRead(w, r) {
		return
	}
	list, err := s.Store.ListServicePrincipals(s.appTenant())
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	items := make([]map[string]any, 0, len(list))
	for _, sp := range list {
		items = append(items, spJSON(sp))
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphSP(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraph(w, r) {
		return
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return
	}
	sp, found, err := s.Store.GetServicePrincipal(r.PathValue("id"))
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !found {
		if !s.graphPrincipalHasApplicationReadRole(p) {
			azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
			return
		}
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "servicePrincipal not found")
		return
	}
	if !s.requireGraphServicePrincipalItemRead(w, r, sp) {
		return
	}
	writeJSON(w, http.StatusOK, spJSON(sp))
}

func (s *Service) handleAppRoleAssignedTo(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraph(w, r) {
		return
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return
	}
	id := r.PathValue("id")
	if !s.graphPrincipalHasApplicationReadRole(p) {
		sp, found, err := s.Store.GetServicePrincipal(id)
		if err != nil {
			azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		if !found || !s.requireGraphServicePrincipalItemRead(w, r, sp) {
			if !found {
				azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
			}
			return
		}
	}
	rows, err := s.Store.ListAppRoleAssignedTo(id)
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		m := map[string]any{}
		for k, v := range row {
			m[k] = v
		}
		items = append(items, m)
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphDevices(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	list, err := s.Store.ListDevices(s.appTenant())
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	items := make([]map[string]any, 0, len(list))
	for _, d := range list {
		items = append(items, deviceJSON(d))
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphDevice(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	d, ok, err := s.Store.GetDevice(r.PathValue("id"))
	if err != nil || !ok {
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "Device not found")
		return
	}
	writeJSON(w, http.StatusOK, deviceJSON(d))
}

func (s *Service) handleGraphDirectoryRoles(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	roles, err := s.Store.ListDirectoryRoles(s.appTenant())
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	items := make([]map[string]any, 0, len(roles))
	for _, role := range roles {
		items = append(items, map[string]any{
			"id": role.ID, "displayName": role.DisplayName, "roleTemplateId": role.TemplateID,
		})
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphRoleMembers(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	ids, err := s.Store.ListDirectoryRoleMembers(r.PathValue("id"))
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	items := make([]map[string]any, 0, len(ids))
	for _, id := range ids {
		items = append(items, map[string]any{"id": id})
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphRoleDefinitions(w http.ResponseWriter, r *http.Request) {
	s.handleGraphDirectoryRoles(w, r)
}

func (s *Service) handleGraphRoleAssignments(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	rows, err := s.Store.ListUnifiedRoleAssignments()
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		m := map[string]any{}
		for k, v := range row {
			m[k] = v
		}
		items = append(items, m)
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphCAPolicies(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraph(w, r) {
		return
	}
	rows, err := s.Store.ListCAPolicies()
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if rows == nil {
		rows = []map[string]any{}
	}
	s.writeOData(w, r, rows)
}

func userJSON(u store.DirectoryUser) map[string]any {
	return map[string]any{
		"id": u.ID, "displayName": u.DisplayName, "userPrincipalName": u.UserPrincipalName,
		"mail": u.Mail, "department": u.Department, "jobTitle": u.JobTitle, "accountEnabled": true,
	}
}

func groupJSON(g store.DirectoryGroup) map[string]any {
	return map[string]any{
		"id": g.ID, "displayName": g.DisplayName, "mail": g.Mail, "securityEnabled": g.SecurityEnabled,
		"membershipRule": g.MembershipRule, "membershipRuleProcessingState": g.MembershipRuleProcessingState,
	}
}

func spJSON(sp store.DirectoryServicePrincipal) map[string]any {
	return map[string]any{"id": sp.ID, "appId": sp.AppID, "displayName": sp.DisplayName}
}

func deviceJSON(d store.DirectoryDevice) map[string]any {
	return map[string]any{
		"id": d.ID, "displayName": d.DisplayName, "deviceId": d.DeviceID, "operatingSystem": d.OperatingSystem,
	}
}
