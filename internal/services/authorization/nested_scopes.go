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
