package entra

import (
	"net/http"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
)

func (s *Service) handleGraphMe(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraph(w, r) {
		return
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return
	}
	u, found, err := s.Store.GetDirectoryUser(p.ID)
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !found {
		// Application-only tokens have no delegated user context for /me.
		azerrors.WriteGraph(w, http.StatusBadRequest, "Request_BadRequest", "The request is only valid for delegated authentication.")
		return
	}
	writeJSON(w, http.StatusOK, userJSON(u))
}

func (s *Service) handleGraphMeSubpath(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraph(w, r) {
		return
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return
	}
	if _, found, err := s.Store.GetDirectoryUser(p.ID); err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	} else if !found {
		azerrors.WriteGraph(w, http.StatusBadRequest, "Request_BadRequest", "The request is only valid for delegated authentication.")
		return
	}
	s.writeOData(w, r, []map[string]any{})
}

func (s *Service) directoryObjectByID(id string) (map[string]any, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, false
	}
	if u, ok, err := s.Store.GetDirectoryUser(id); err == nil && ok {
		out := userJSON(u)
		out["@odata.type"] = "#microsoft.graph.user"
		return out, true
	}
	if g, ok, err := s.Store.GetDirectoryGroup(id); err == nil && ok {
		out := groupJSON(g)
		out["@odata.type"] = "#microsoft.graph.group"
		return out, true
	}
	if row, ok, err := s.Store.GetEntraApp(s.appTenant(), id); err == nil && ok {
		obj := row.ObjectID
		if obj == "" {
			obj = row.AppID
		}
		return map[string]any{
			"@odata.type": "#microsoft.graph.application",
			"id":          obj,
			"appId":       row.AppID,
			"displayName": row.DisplayName,
		}, true
	}
	if sp, ok, err := s.Store.GetServicePrincipal(id); err == nil && ok {
		out := spJSON(sp)
		out["@odata.type"] = "#microsoft.graph.servicePrincipal"
		return out, true
	}
	if d, ok, err := s.Store.GetDevice(id); err == nil && ok {
		out := deviceJSON(d)
		out["@odata.type"] = "#microsoft.graph.device"
		return out, true
	}
	return nil, false
}

func (s *Service) directoryObjectList() ([]map[string]any, error) {
	items := make([]map[string]any, 0)
	users, err := s.Store.ListDirectoryUsers(s.appTenant())
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		item := userJSON(u)
		item["@odata.type"] = "#microsoft.graph.user"
		items = append(items, item)
	}
	groups, err := s.Store.ListDirectoryGroups(s.appTenant())
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		item := groupJSON(g)
		item["@odata.type"] = "#microsoft.graph.group"
		items = append(items, item)
	}
	apps, err := s.Store.ListEntraApps(s.appTenant())
	if err != nil {
		return nil, err
	}
	for _, a := range apps {
		obj := a.ObjectID
		if obj == "" {
			obj = a.AppID
		}
		items = append(items, map[string]any{
			"@odata.type": "#microsoft.graph.application",
			"id":          obj,
			"appId":       a.AppID,
			"displayName": a.DisplayName,
		})
	}
	sps, err := s.Store.ListServicePrincipals(s.appTenant())
	if err != nil {
		return nil, err
	}
	for _, sp := range sps {
		item := spJSON(sp)
		item["@odata.type"] = "#microsoft.graph.servicePrincipal"
		items = append(items, item)
	}
	devices, err := s.Store.ListDevices(s.appTenant())
	if err != nil {
		return nil, err
	}
	for _, d := range devices {
		item := deviceJSON(d)
		item["@odata.type"] = "#microsoft.graph.device"
		items = append(items, item)
	}
	return items, nil
}

func (s *Service) handleGraphDirectoryObjects(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	items, err := s.directoryObjectList()
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphDirectoryObject(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryRead(w, r) {
		return
	}
	item, ok := s.directoryObjectByID(r.PathValue("id"))
	if !ok {
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "Resource not found")
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Service) requireGraphApplicationTarget(w http.ResponseWriter, r *http.Request) (obj, appID string, ok bool) {
	if !s.requireGraph(w, r) {
		return "", "", false
	}
	p, pok := authn.PrincipalFromContext(r.Context())
	if !pok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return "", "", false
	}
	raw := strings.TrimSpace(r.PathValue("appId"))
	if raw == "" {
		raw = graphPathObjectID(r)
	}
	obj, appID, _, found, err := s.Store.ResolveEntraApp(s.appTenant(), raw)
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return "", "", false
	}
	if !found {
		if !s.graphPrincipalHasApplicationReadRole(p) && !s.graphPrincipalOwnsResource(p.ID, raw) {
			azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
			return "", "", false
		}
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "application not found")
		return "", "", false
	}
	if !s.requireGraphApplicationItemRead(w, r, obj, appID) {
		return "", "", false
	}
	return obj, appID, true
}

func (s *Service) requireGraphServicePrincipalTarget(w http.ResponseWriter, r *http.Request) (spObjID, appID string, ok bool) {
	if !s.requireGraph(w, r) {
		return "", "", false
	}
	p, pok := authn.PrincipalFromContext(r.Context())
	if !pok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return "", "", false
	}
	raw := strings.TrimSpace(r.PathValue("id"))
	sp, found, err := s.Store.GetServicePrincipal(raw)
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return "", "", false
	}
	if !found {
		if !s.graphPrincipalHasApplicationReadRole(p) {
			azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
			return "", "", false
		}
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "servicePrincipal not found")
		return "", "", false
	}
	if !s.requireGraphServicePrincipalItemRead(w, r, sp) {
		return "", "", false
	}
	return sp.ID, sp.AppID, true
}

func appendUniqueID(seen map[string]struct{}, out *[]string, id string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}
	key := strings.ToLower(id)
	if _, ok := seen[key]; ok {
		return
	}
	seen[key] = struct{}{}
	*out = append(*out, id)
}

func (s *Service) credentialResourceIDs(primary, appID string, spID string) []string {
	seen := map[string]struct{}{}
	var ids []string
	appendUniqueID(seen, &ids, primary)
	appendUniqueID(seen, &ids, appID)
	appendUniqueID(seen, &ids, spID)
	if sp, ok, err := s.Store.GetServicePrincipal(appID); err == nil && ok {
		appendUniqueID(seen, &ids, sp.ID)
		appendUniqueID(seen, &ids, sp.AppID)
	}
	if appID != "" {
		if obj, resolvedApp, _, found, err := s.Store.ResolveEntraApp(s.appTenant(), appID); err == nil && found {
			appendUniqueID(seen, &ids, obj)
			appendUniqueID(seen, &ids, resolvedApp)
			if sp, ok, err := s.Store.GetServicePrincipal(resolvedApp); err == nil && ok {
				appendUniqueID(seen, &ids, sp.ID)
			}
		}
	}
	return ids
}

func (s *Service) handleGraphOwnedObjects(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	var objID, appID, spID string
	if strings.Contains(path, "/servicePrincipals/") || strings.Contains(path, "/servicePrincipals(") {
		id, app, ok := s.requireGraphServicePrincipalTarget(w, r)
		if !ok {
			return
		}
		spID, appID = id, app
		objID = id
		if obj, _, _, found, err := s.Store.ResolveEntraApp(s.appTenant(), app); err == nil && found {
			objID = obj
		}
	} else {
		obj, app, ok := s.requireGraphApplicationTarget(w, r)
		if !ok {
			return
		}
		objID, appID = obj, app
		if sp, ok, err := s.Store.GetServicePrincipal(appID); err == nil && ok {
			spID = sp.ID
		}
	}
	seenOwners := map[string]struct{}{}
	var ownerIDs []string
	for _, id := range s.directoryPrincipalIDs(objID) {
		appendUniqueID(seenOwners, &ownerIDs, id)
	}
	appendUniqueID(seenOwners, &ownerIDs, appID)
	appendUniqueID(seenOwners, &ownerIDs, spID)
	seenOwned := map[string]struct{}{}
	var ownedIDs []string
	for _, ownerID := range ownerIDs {
		rows, err := s.Store.ListOwnedObjects(ownerID)
		if err != nil {
			azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		for _, rid := range rows {
			appendUniqueID(seenOwned, &ownedIDs, rid)
		}
	}
	items := make([]map[string]any, 0, len(ownedIDs))
	for _, rid := range ownedIDs {
		if item, ok := s.directoryObjectByID(rid); ok {
			items = append(items, item)
		}
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphPasswordCredentials(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	var primary, appID, spID string
	if strings.Contains(path, "/servicePrincipals/") || strings.Contains(path, "/servicePrincipals(") {
		id, app, ok := s.requireGraphServicePrincipalTarget(w, r)
		if !ok {
			return
		}
		spID, appID = id, app
	} else {
		obj, app, ok := s.requireGraphApplicationTarget(w, r)
		if !ok {
			return
		}
		primary, appID = obj, app
	}
	if primary == "" {
		primary = spID
	}
	ids := s.credentialResourceIDs(primary, appID, spID)
	seen := map[string]struct{}{}
	items := make([]map[string]any, 0)
	for _, rid := range ids {
		creds, err := s.Store.ListPasswordCredentials(rid)
		if err != nil {
			azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		for _, c := range creds {
			if _, ok := seen[c.ID]; ok {
				continue
			}
			seen[c.ID] = struct{}{}
			start := c.CreatedAt
			end := ""
			if t, err := time.Parse(time.RFC3339, c.CreatedAt); err == nil {
				start = t.UTC().Format(time.RFC3339)
				end = t.UTC().Add(365 * 24 * time.Hour).Format(time.RFC3339)
			}
			item := map[string]any{
				"keyId":         c.ID,
				"displayName":   c.Display,
				"hint":          c.Hint,
				"startDateTime": start,
				"endDateTime":   end,
			}
			items = append(items, item)
		}
	}
	s.writeOData(w, r, items)
}

func (s *Service) handleGraphKeyCredentials(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	var primary, appID, spID string
	if strings.Contains(path, "/servicePrincipals/") || strings.Contains(path, "/servicePrincipals(") {
		id, app, ok := s.requireGraphServicePrincipalTarget(w, r)
		if !ok {
			return
		}
		spID, appID = id, app
	} else {
		obj, app, ok := s.requireGraphApplicationTarget(w, r)
		if !ok {
			return
		}
		primary, appID = obj, app
	}
	if primary == "" {
		primary = spID
	}
	ids := s.credentialResourceIDs(primary, appID, spID)
	seen := map[string]struct{}{}
	items := make([]map[string]any, 0)
	for _, rid := range ids {
		creds, err := s.Store.ListKeyCredentials(rid)
		if err != nil {
			azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		for _, c := range creds {
			if _, ok := seen[c.ID]; ok {
				continue
			}
			seen[c.ID] = struct{}{}
			items = append(items, map[string]any{
				"keyId":       c.ID,
				"type":        c.KeyType,
				"usage":       c.Usage,
				"displayName": "",
			})
		}
	}
	s.writeOData(w, r, items)
}
