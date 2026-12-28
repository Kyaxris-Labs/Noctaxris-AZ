package authorization

import "net/http"

func (s *Service) mountBlobContainerRoleAssignments(mux *http.ServeMux) {
	const base = "/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/{resourceProvider}/{resourceType}/{resourceName}/blobServices/default/containers/{containerName}"
	mux.HandleFunc("PUT "+base+"/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.putAtBlobContainer)
	mux.HandleFunc("GET "+base+"/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.getAtBlobContainer)
	mux.HandleFunc("DELETE "+base+"/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.deleteAtBlobContainer)
	mux.HandleFunc("GET "+base+"/providers/Microsoft.Authorization/roleAssignments", s.listAtBlobContainer)
}

func blobContainerScope(r *http.Request) string {
	return resourceScope(r) + "/blobServices/default/containers/" + r.PathValue("containerName")
}

func (s *Service) putAtBlobContainer(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("roleAssignmentName")
	scope := blobContainerScope(r)
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.putRoleAssignment(w, r, scope, id, name)
}

func (s *Service) getAtBlobContainer(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("roleAssignmentName")
	scope := blobContainerScope(r)
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.getRoleAssignment(w, r, scope, id, name)
}

func (s *Service) deleteAtBlobContainer(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("roleAssignmentName")
	scope := blobContainerScope(r)
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.deleteRoleAssignment(w, r, scope, id, name)
}

func (s *Service) listAtBlobContainer(w http.ResponseWriter, r *http.Request) {
	s.listRoleAssignments(w, r, blobContainerScope(r))
}

func (s *Service) mountEventHubsHubRoleAssignments(mux *http.ServeMux) {
	const base = "/subscriptions/{subscriptionId}/resourceGroups/{resourceGroupName}/providers/Microsoft.EventHub/namespaces/{namespaceName}/eventhubs/{hubName}"
	mux.HandleFunc("PUT "+base+"/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.putAtEventHubsHub)
	mux.HandleFunc("GET "+base+"/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.getAtEventHubsHub)
	mux.HandleFunc("DELETE "+base+"/providers/Microsoft.Authorization/roleAssignments/{roleAssignmentName}", s.deleteAtEventHubsHub)
	mux.HandleFunc("GET "+base+"/providers/Microsoft.Authorization/roleAssignments", s.listAtEventHubsHub)
}

func eventHubsHubScope(r *http.Request) string {
	return "/subscriptions/" + r.PathValue("subscriptionId") +
		"/resourceGroups/" + r.PathValue("resourceGroupName") +
		"/providers/Microsoft.EventHub/namespaces/" + r.PathValue("namespaceName") +
		"/eventhubs/" + r.PathValue("hubName")
}

func (s *Service) putAtEventHubsHub(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("roleAssignmentName")
	scope := eventHubsHubScope(r)
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.putRoleAssignment(w, r, scope, id, name)
}

func (s *Service) getAtEventHubsHub(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("roleAssignmentName")
	scope := eventHubsHubScope(r)
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.getRoleAssignment(w, r, scope, id, name)
}

func (s *Service) deleteAtEventHubsHub(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("roleAssignmentName")
	scope := eventHubsHubScope(r)
	id := scope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	s.deleteRoleAssignment(w, r, scope, id, name)
}

func (s *Service) listAtEventHubsHub(w http.ResponseWriter, r *http.Request) {
	s.listRoleAssignments(w, r, eventHubsHubScope(r))
}
