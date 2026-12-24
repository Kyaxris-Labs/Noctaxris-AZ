package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

var (
	errReadBody   = errors.New("unable to read body")
	errJSONObject = errors.New("request body must be a JSON object")
)

const (
	roleAssignmentAllowlistPath = "/_noctaxris-az/lab/roleAssignmentAllowlist"
	heldEventGridPath           = "/_noctaxris-az/lab/eventgrid/heldEvents"
)

func (s *Server) handleRoleAssignmentAllowlist(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !s.cfg.LabStandalone {
		http.NotFound(w, r)
		return
	}
	if !s.requireLabRoot(w, r) {
		return
	}
	var req struct {
		WriterPrincipalID        string    `json:"writerPrincipalId"`
		ResourceType             string    `json:"resourceType"`
		AllowedPrincipalIDs      []string  `json:"allowedPrincipalIds"`
		AllowedRoleDefinitionIDs *[]string `json:"allowedRoleDefinitionIds"`
		Clear                    bool      `json:"clear"`
	}
	if err := decodeLabJSON(r, &req); err != nil {
		azerrors.BadRequest(w, err.Error())
		return
	}
	writer := strings.TrimSpace(req.WriterPrincipalID)
	resourceType := strings.TrimSpace(req.ResourceType)
	if writer == "" {
		azerrors.BadRequest(w, "writerPrincipalId is required")
		return
	}
	if resourceType == "" {
		resourceType = store.RoleAssignmentAllowlistKeyVault
	}
	if resourceType != store.RoleAssignmentAllowlistKeyVault {
		azerrors.BadRequest(w, "resourceType must be Microsoft.KeyVault/vaults")
		return
	}
	var err error
	if req.Clear {
		err = s.store.ClearRoleAssignmentAllowlist(writer, resourceType)
	} else {
		var allowedRoles []string
		if req.AllowedRoleDefinitionIDs != nil {
			allowedRoles = append(make([]string, 0, len(*req.AllowedRoleDefinitionIDs)), (*req.AllowedRoleDefinitionIDs)...)
		}
		err = s.store.ReplaceRoleAssignmentAllowlistWithRoles(writer, resourceType, req.AllowedPrincipalIDs, allowedRoles)
	}
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", "Unable to store the role assignment allowlist.")
		return
	}
	resp := map[string]any{
		"writerPrincipalId": writer,
		"resourceType":      resourceType,
		"cleared":           req.Clear,
	}
	if req.AllowedRoleDefinitionIDs != nil {
		resp["allowedRoleDefinitionIds"] = *req.AllowedRoleDefinitionIDs
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleHeldEventGridEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || !s.cfg.LabStandalone {
		http.NotFound(w, r)
		return
	}
	if !s.requireLabRoot(w, r) {
		return
	}
	var req struct {
		Topic  string            `json:"topic"`
		Events []json.RawMessage `json:"events"`
	}
	if err := decodeLabJSON(r, &req); err != nil {
		azerrors.BadRequest(w, err.Error())
		return
	}
	topic := strings.TrimSpace(req.Topic)
	if topic == "" || len(topic) > 128 || strings.Contains(topic, "/") {
		azerrors.BadRequest(w, "topic must be a single topic name")
		return
	}
	if len(req.Events) == 0 {
		azerrors.BadRequest(w, "events must be a non-empty JSON array")
		return
	}
	for _, ev := range req.Events {
		var obj map[string]any
		if err := json.Unmarshal(ev, &obj); err != nil {
			azerrors.BadRequest(w, "events must be a JSON array of objects")
			return
		}
		eventType, _ := obj["eventType"].(string)
		if strings.TrimSpace(eventType) == "" {
			azerrors.BadRequest(w, "each event requires eventType")
			return
		}
	}
	body, err := json.Marshal(req.Events)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", "Unable to store held events.")
		return
	}
	if err := s.store.ReplaceHeldEventGridEvents(topic, string(body)); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", "Unable to store held events.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"topic": topic, "count": len(req.Events)})
}

func (s *Server) requireLabRoot(w http.ResponseWriter, r *http.Request) bool {
	p, ok := PrincipalFromContext(r.Context())
	if !ok {
		azerrors.Unauthenticated(w, "")
		return false
	}
	if !p.IsRoot {
		azerrors.WriteARM(w, http.StatusForbidden, "AccessDenied", "This route requires Bearer root")
		return false
	}
	return true
}

func decodeLabJSON(r *http.Request, dest any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return errReadBody
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return errJSONObject
	}
	if err := json.Unmarshal(raw, dest); err != nil {
		return errJSONObject
	}
	return nil
}
