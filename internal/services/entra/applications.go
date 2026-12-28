package entra

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func (s *Service) requirePrincipal(w http.ResponseWriter, r *http.Request) bool {
	return s.requireGraph(w, r)
}

func (s *Service) appTenant() string {
	if s.TenantID != "" {
		return s.TenantID
	}
	return "00000000-0000-0000-0000-000000000001"
}

func appGraphJSON(objectID, appID, displayName, created string) map[string]any {
	id := objectID
	if id == "" {
		id = appID
	}
	return map[string]any{
		"id": id, "appId": appID, "displayName": displayName, "createdDateTime": created,
	}
}

func (s *Service) handleListApps(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphApplicationListRead(w, r) {
		return
	}
	apps, err := s.Store.ListEntraApps(s.appTenant())
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	value := make([]map[string]any, 0, len(apps))
	for _, a := range apps {
		value = append(value, appGraphJSON(a.ObjectID, a.AppID, a.DisplayName, a.CreatedAt))
	}
	s.writeOData(w, r, value)
}

func (s *Service) handleCreateApp(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryWrite(w, r, "Global Administrator", "Application Administrator", "Cloud Application Administrator") {
		return
	}
	var body struct {
		DisplayName string `json:"displayName"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	if body.DisplayName == "" {
		body.DisplayName = "lab-app"
	}
	appID, err := s.Store.UpsertEntraApp(s.appTenant(), "", body.DisplayName)
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	row, _, _ := s.Store.GetEntraApp(s.appTenant(), appID)
	writeJSON(w, http.StatusCreated, appGraphJSON(row.ObjectID, row.AppID, row.DisplayName, row.CreatedAt))
}

func (s *Service) handleCreateSP(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraphDirectoryWrite(w, r, "Global Administrator", "Application Administrator", "Cloud Application Administrator") {
		return
	}
	var body struct {
		AppID       string `json:"appId"`
		DisplayName string `json:"displayName"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil && !errors.Is(err, io.EOF) {
		azerrors.WriteGraph(w, http.StatusBadRequest, "BadRequest", "invalid JSON body")
		return
	}
	if strings.TrimSpace(body.AppID) == "" {
		azerrors.WriteGraph(w, http.StatusBadRequest, "BadRequest", "appId is required")
		return
	}
	_, appID, display, ok, err := s.Store.ResolveEntraApp(s.appTenant(), body.AppID)
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !ok {
		azerrors.WriteGraph(w, http.StatusBadRequest, "Request_BadRequest", "The appId does not exist in the tenant.")
		return
	}
	name := strings.TrimSpace(body.DisplayName)
	if name == "" {
		name = display
	}
	sp, err := s.Store.CreateServicePrincipal(s.appTenant(), appID, name)
	if errors.Is(err, store.ErrServicePrincipalExists) {
		azerrors.WriteGraph(w, http.StatusBadRequest, "Request_MultipleObjectsWithSameKeyValue", "A service principal already exists for this application.")
		return
	}
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, spJSON(sp))
}

func (s *Service) handleGetApp(w http.ResponseWriter, r *http.Request) {
	if !s.requireGraph(w, r) {
		return
	}
	p, ok := authn.PrincipalFromContext(r.Context())
	if !ok {
		azerrors.WriteGraph(w, http.StatusUnauthorized, "InvalidAuthenticationToken", "Access token is empty or invalid.")
		return
	}
	row, found, err := s.Store.GetEntraApp(s.appTenant(), r.PathValue("appId"))
	if err != nil {
		azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !found {
		if !s.graphPrincipalHasApplicationReadRole(p) && !s.graphPrincipalOwnsResource(p.ID, r.PathValue("appId")) {
			azerrors.WriteGraph(w, http.StatusForbidden, "Authorization_RequestDenied", "Insufficient privileges to complete the operation.")
			return
		}
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "application not found")
		return
	}
	if !s.requireGraphApplicationItemRead(w, r, row.ObjectID, row.AppID) {
		return
	}
	writeJSON(w, http.StatusOK, appGraphJSON(row.ObjectID, row.AppID, row.DisplayName, row.CreatedAt))
}

func (s *Service) handlePatchApp(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DisplayName    string           `json:"displayName"`
		KeyCredentials []map[string]any `json:"keyCredentials"`
		Proof          string           `json:"proof"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	tenant, appID := s.appTenant(), r.PathValue("appId")
	row, ok, err := s.Store.GetEntraApp(tenant, appID)
	if err != nil || !ok {
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "application not found")
		return
	}
	obj := row.ObjectID
	if obj == "" {
		obj = row.AppID
	}
	if !s.requireGraphAppWrite(w, r, obj) {
		return
	}
	addingKeys := false
	for _, kc := range body.KeyCredentials {
		keyPEM, _ := kc["key"].(string)
		if keyPEM != "" {
			addingKeys = true
			break
		}
	}
	if addingKeys {
		n, err := s.Store.CountKeyCredentials(obj)
		if err != nil {
			azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		if n > 0 && !s.validAddKeyProof(body.Proof, obj) {
			azerrors.WriteGraph(w, http.StatusBadRequest, "BadRequest", "proof JWT is required when a key credential already exists")
			return
		}
	}
	if body.DisplayName != "" {
		if _, err := s.Store.UpsertEntraApp(tenant, row.AppID, body.DisplayName); err != nil {
			azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
	}
	for _, kc := range body.KeyCredentials {
		keyPEM, _ := kc["key"].(string)
		if keyPEM == "" {
			continue
		}
		if _, err := s.Store.AddKeyCredential(obj, "application", keyPEM, "Verify", "AsymmetricX509Cert"); err != nil {
			azerrors.WriteGraph(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
	}
	row, _, _ = s.Store.GetEntraApp(tenant, row.AppID)
	writeJSON(w, http.StatusOK, appGraphJSON(row.ObjectID, row.AppID, row.DisplayName, row.CreatedAt))
}

func (s *Service) handleDeleteApp(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("appId")
	row, ok, err := s.Store.GetEntraApp(s.appTenant(), id)
	if err != nil || !ok || row.ObjectID == "" || row.ObjectID != id {
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "application not found")
		return
	}
	if !s.requireGraphAppWrite(w, r, row.ObjectID) {
		return
	}
	if err := s.Store.DeleteEntraApp(s.appTenant(), row.ObjectID); err != nil {
		azerrors.WriteGraph(w, http.StatusNotFound, "Request_ResourceNotFound", "application not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
