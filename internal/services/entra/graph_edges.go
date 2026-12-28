package entra

import (
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

const graphApplicationsFilterSegment = "$applicationsFilter"

type graphRoute struct {
	segments []string
	tail     bool
	methods  []string
}

func compileGraphRoute(pattern string, methods ...string) graphRoute {
	tail := strings.HasSuffix(pattern, "/{rest...}")
	if tail {
		pattern = strings.TrimSuffix(pattern, "/{rest...}")
	}
	raw := strings.Split(strings.Trim(pattern, "/"), "/")
	segments := make([]string, len(raw))
	for i, seg := range raw {
		switch {
		case seg == "{applicationsFilter}":
			segments[i] = graphApplicationsFilterSegment
		case strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}"):
			segments[i] = "*"
		default:
			segments[i] = seg
		}
	}
	return graphRoute{segments: segments, tail: tail, methods: methods}
}

func (g graphRoute) matches(path []string) bool {
	if g.tail {
		if len(path) < len(g.segments) {
			return false
		}
	} else if len(path) != len(g.segments) {
		return false
	}
	for i, seg := range g.segments {
		if i >= len(path) {
			return false
		}
		switch seg {
		case "*":
			if path[i] == "" {
				return false
			}
		case graphApplicationsFilterSegment:
			if !strings.HasPrefix(path[i], "applications(appId=") || !strings.HasSuffix(path[i], ")") {
				return false
			}
		default:
			if path[i] != seg {
				return false
			}
		}
	}
	return true
}

var graphMethodRoutes = []graphRoute{
	compileGraphRoute("organization", "GET"),
	compileGraphRoute("me", "GET"),
	compileGraphRoute("me/{rest...}", "GET"),
	compileGraphRoute("directoryObjects", "GET"),
	compileGraphRoute("directoryObjects/{id}", "GET"),
	compileGraphRoute("directoryObjects/getByIds", "POST"),
	compileGraphRoute("users", "GET"),
	compileGraphRoute("users/{id}", "GET", "PATCH"),
	compileGraphRoute("groups", "GET"),
	compileGraphRoute("groups/{id}", "GET", "PATCH"),
	compileGraphRoute("groups/{id}/members", "GET"),
	compileGraphRoute("groups/{id}/members/$ref", "POST"),
	compileGraphRoute("groups/{id}/owners", "GET"),
	compileGraphRoute("groups/{id}/owners/$ref", "POST"),
	compileGraphRoute("applications", "GET", "POST"),
	compileGraphRoute("applications/{appId}", "GET", "PATCH", "DELETE"),
	compileGraphRoute("applications/{appId}/owners", "GET"),
	compileGraphRoute("applications/{appId}/owners/$ref", "POST"),
	compileGraphRoute("applications/{appId}/ownedObjects", "GET"),
	compileGraphRoute("applications/{appId}/passwordCredentials", "GET"),
	compileGraphRoute("applications/{appId}/keyCredentials", "GET"),
	compileGraphRoute("applications/{appId}/addPassword", "POST"),
	compileGraphRoute("applications/{appId}/addKey", "POST"),
	compileGraphRoute("applications/{appId}/federatedIdentityCredentials", "GET", "POST"),
	compileGraphRoute("{applicationsFilter}", "GET"),
	compileGraphRoute("{applicationsFilter}/owners", "GET"),
	compileGraphRoute("servicePrincipals", "GET", "POST"),
	compileGraphRoute("servicePrincipals/{id}", "GET"),
	compileGraphRoute("servicePrincipals/{id}/owners", "GET"),
	compileGraphRoute("servicePrincipals/{id}/owners/$ref", "POST"),
	compileGraphRoute("servicePrincipals/{id}/ownedObjects", "GET"),
	compileGraphRoute("servicePrincipals/{id}/passwordCredentials", "GET"),
	compileGraphRoute("servicePrincipals/{id}/keyCredentials", "GET"),
	compileGraphRoute("servicePrincipals/{id}/appRoleAssignedTo", "GET"),
	compileGraphRoute("servicePrincipals/{id}/addPassword", "POST"),
	compileGraphRoute("servicePrincipals/{id}/addKey", "POST"),
	compileGraphRoute("devices", "GET"),
	compileGraphRoute("devices/{id}", "GET", "PATCH"),
	compileGraphRoute("devices/{id}/registeredOwners", "GET"),
	compileGraphRoute("directoryRoles", "GET"),
	compileGraphRoute("directoryRoles/{id}/members", "GET"),
	compileGraphRoute("directoryRoles/{id}/members/$ref", "POST"),
	compileGraphRoute("roleManagement/directory/roleDefinitions", "GET"),
	compileGraphRoute("roleManagement/directory/roleAssignments", "GET"),
	compileGraphRoute("roleManagement/directory/roleEligibilityScheduleInstances", "GET"),
	compileGraphRoute("policies/roleManagementPolicyAssignments", "GET"),
	compileGraphRoute("subscribedSkus", "GET"),
	compileGraphRoute("identity/conditionalAccess/policies", "GET", "POST"),
}

func graphAllowedMethods(path string) ([]string, bool) {
	trimmed := strings.Trim(path, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) < 2 || (parts[0] != "v1.0" && parts[0] != "beta") {
		return nil, false
	}
	segs := parts[1:]
	seen := map[string]struct{}{}
	for _, route := range graphMethodRoutes {
		if !route.matches(segs) {
			continue
		}
		for _, method := range route.methods {
			seen[method] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil, false
	}
	allowed := make([]string, 0, len(seen))
	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodPatch, http.MethodDelete} {
		if _, ok := seen[method]; ok {
			allowed = append(allowed, method)
		}
	}
	return allowed, true
}

func graphMethodAllowed(method string, allowed []string) bool {
	if method == http.MethodHead {
		method = http.MethodGet
	}
	for _, candidate := range allowed {
		if method == candidate {
			return true
		}
	}
	return false
}

func writeGraphMethodNotAllowed(w http.ResponseWriter, r *http.Request, allowed []string) {
	if len(allowed) > 0 {
		w.Header().Set("Allow", strings.Join(allowed, ", "))
	}
	azerrors.WriteGraph(w, http.StatusMethodNotAllowed, "MethodNotAllowed",
		"The HTTP method '"+r.Method+"' is not allowed on this resource.")
}

// rejectGraphMethodMismatch turns wrong-method requests that fall through to the
// Graph catch-all handlers into realistic 405 responses instead of empty lists or 404s.
func (s *Service) rejectGraphMethodMismatch(w http.ResponseWriter, r *http.Request) bool {
	allowed, known := graphAllowedMethods(r.URL.Path)
	if !known || graphMethodAllowed(r.Method, allowed) {
		return false
	}
	writeGraphMethodNotAllowed(w, r, allowed)
	return true
}

func (s *Service) handleGraphUnknownMethod(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraph(w, r) {
		return
	}
	if allowed, known := graphAllowedMethods(r.URL.Path); known {
		if !graphMethodAllowed(r.Method, allowed) {
			writeGraphMethodNotAllowed(w, r, allowed)
			return
		}
	}
	azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "Resource not found")
}

// gateUnknownGraphTargetRead enforces the same item-read gate as the explicit
// application and service principal handlers before unknown subresource paths
// fall through to an empty collection or 404. It returns true when it has
// already written a response.
func (s *Service) gateUnknownGraphTargetRead(w http.ResponseWriter, r *http.Request, rest string) bool {
	segments := strings.Split(strings.Trim(rest, "/"), "/")
	if len(segments) < 2 {
		return false
	}
	switch {
	case segments[0] == "applications" && len(segments) >= 3:
		return s.gateUnknownApplicationRead(w, r, segments[1])
	case strings.HasPrefix(segments[0], "applications(appId=") && len(segments) >= 2:
		raw := store.NormalizeAppIdFilter(segments[0])
		if raw == "" || raw == segments[0] {
			return false
		}
		return s.gateUnknownApplicationRead(w, r, raw)
	case segments[0] == "servicePrincipals" && len(segments) >= 3:
		return s.gateUnknownServicePrincipalRead(w, r, segments[1])
	default:
		return false
	}
}

func (s *Service) gateUnknownApplicationRead(w http.ResponseWriter, r *http.Request, raw string) bool {
	if !s.requireGraph(w, r) {
		return true
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return true
	}
	raw = strings.TrimSpace(raw)
	obj, appID, _, found, err := s.Store.ResolveEntraApp(s.appTenant(), raw)
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return true
	}
	if !found {
		if !s.graphPrincipalHasApplicationReadRole(p) && !s.graphPrincipalOwnsResource(p.ID, raw) {
			azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
			return true
		}
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "application not found")
		return true
	}
	if !s.requireGraphApplicationItemRead(w, r, obj, appID) {
		return true
	}
	return false
}

func (s *Service) gateUnknownServicePrincipalRead(w http.ResponseWriter, r *http.Request, raw string) bool {
	if !s.requireGraph(w, r) {
		return true
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return true
	}
	raw = strings.TrimSpace(raw)
	sp, found, err := s.Store.GetServicePrincipal(raw)
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return true
	}
	if !found {
		if !s.graphPrincipalHasApplicationReadRole(p) {
			azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
			return true
		}
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "servicePrincipal not found")
		return true
	}
	if !s.requireGraphServicePrincipalItemRead(w, r, sp) {
		return true
	}
	return false
}
