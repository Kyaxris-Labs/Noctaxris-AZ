package table

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/azauth"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

// Handler serves Table Storage lab data-plane routes under /table/{account}/...
type Handler struct {
	Store *store.Store
	Auth  *authn.Authenticator
	Authz *authz.Evaluator
}

// Register mounts Table routes on mux.
//
// Azure Tables REST lite (path-style on the shared HTTP port):
//
//	PUT/DELETE  /table/{account}/{table}
//	GET         /table/{account}                         list tables
//	GET         /table/{account}/{table}?$filter&$top    query entities
//	POST        /table/{account}/{table}                 insert entity
//	GET/PUT/MERGE/DELETE /table/{account}/{table}/{pk}/{rk}
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /table/{account}", h.listTables)
	mux.HandleFunc("PUT /table/{account}/{table}", h.putTable)
	mux.HandleFunc("PATCH /table/{account}/{table}", h.patchTablePathEntity)
	mux.HandleFunc("MERGE /table/{account}/{table}", h.mergeTablePathEntity)
	mux.HandleFunc("GET /table/{account}/{table}", h.getTableOrQuery)
	mux.HandleFunc("DELETE /table/{account}/{table}", h.deleteTable)
	mux.HandleFunc("POST /table/{account}/{table}", h.insertEntity)
	mux.HandleFunc("PUT /table/{account}/{table}/{pk}/{rk}", h.putEntity)
	mux.HandleFunc("MERGE /table/{account}/{table}/{pk}/{rk}", h.mergeEntity)
	mux.HandleFunc("GET /table/{account}/{table}/{pk}/{rk}", h.getEntity)
	mux.HandleFunc("DELETE /table/{account}/{table}/{pk}/{rk}", h.deleteEntity)
}

func (h *Handler) patchTablePathEntity(w http.ResponseWriter, r *http.Request) {
	h.writeTablePathEntity(w, r, true)
}

func (h *Handler) mergeTablePathEntity(w http.ResponseWriter, r *http.Request) {
	h.writeTablePathEntity(w, r, true)
}

func (h *Handler) writeTablePathEntity(w http.ResponseWriter, r *http.Request, merge bool) {
	account := r.PathValue("account")
	rawTable := r.PathValue("table")
	if !h.authorize(w, r, account) {
		return
	}
	target, ok := parseODataSegment(rawTable)
	if !ok || target.Kind != odataKindEntity {
		if isStandardTableRequest(r) || strings.Contains(rawTable, "(") {
			writeODataError(w, r, http.StatusBadRequest, "InvalidInput", "PartitionKey and RowKey are required.")
			return
		}
		tableStorageError(w, r, http.StatusMethodNotAllowed, "UnsupportedHttpVerb", "The resource doesn't support the specified HTTP verb.")
		return
	}
	h.serveODataWriteEntity(w, r, account, target.Table, target.PK, target.RK, merge)
}

func (h *Handler) listTables(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	if !h.authorize(w, r, account) {
		return
	}
	names, err := h.Store.ListTables(account)
	if err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	value := make([]map[string]string, 0, len(names))
	for _, n := range names {
		value = append(value, map[string]string{"TableName": n})
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (h *Handler) putTable(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	tableName := r.PathValue("table")
	if !h.authorize(w, r, account) {
		return
	}
	if target, ok := parseODataSegment(tableName); ok && target.Kind == odataKindEntity {
		h.serveODataWriteEntity(w, r, account, target.Table, target.PK, target.RK, false)
		return
	}
	if strings.Contains(tableName, "(") || isStandardTableRequest(r) {
		writeODataError(w, r, http.StatusBadRequest, "InvalidInput", "The request URI is not valid.")
		return
	}
	if err := h.Store.CreateTable(account, tableName); err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"TableName": tableName})
}

func (h *Handler) deleteTable(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	tableName := r.PathValue("table")
	if !h.authorize(w, r, account) {
		return
	}
	if target, ok := parseODataSegment(tableName); ok {
		switch target.Kind {
		case odataKindTable:
			h.serveODataDeleteTable(w, r, account, target.Table)
			return
		case odataKindEntity:
			h.serveODataDeleteEntity(w, r, account, target.Table, target.PK, target.RK)
			return
		}
	}
	if err := h.Store.DeleteTable(account, tableName); err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) getTableOrQuery(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	tableName := r.PathValue("table")
	if !h.authorize(w, r, account) {
		return
	}
	if strings.EqualFold(strings.TrimSpace(tableName), "Tables") {
		h.serveODataListTables(w, r, account)
		return
	}
	if target, ok := parseODataSegment(tableName); ok {
		switch target.Kind {
		case odataKindTable:
			h.serveODataGetTable(w, r, account, target.Table)
			return
		case odataKindEntities:
			h.serveODataQueryEntities(w, r, account, target.Table)
			return
		case odataKindEntity:
			h.serveODataGetEntity(w, r, account, target.Table, target.PK, target.RK)
			return
		}
	}
	if isStandardTableRequest(r) {
		h.serveODataQueryEntities(w, r, account, tableName)
		return
	}
	filter := r.URL.Query().Get("$filter")
	top := 0
	if t := strings.TrimSpace(r.URL.Query().Get("$top")); t != "" {
		n, err := strconv.Atoi(t)
		if err != nil || n < 0 {
			azerrors.StorageError(w, http.StatusBadRequest, "InvalidInput", "$top must be a non-negative integer")
			return
		}
		top = n
	}
	pk, rk, propEq := parseFilterLite(filter)
	ents, err := h.Store.QueryEntities(account, tableName, pk, rk, propEq, top)
	if err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	out := make([]map[string]any, 0, len(ents))
	for _, e := range ents {
		row := map[string]any{
			"PartitionKey": e.PartitionKey,
			"RowKey":       e.RowKey,
			"odata.etag":   e.ETag,
		}
		for k, v := range e.Properties {
			row[k] = v
		}
		out = append(out, row)
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": out})
}

func (h *Handler) insertEntity(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	tableName := r.PathValue("table")
	if !h.authorize(w, r, account) {
		return
	}
	if strings.EqualFold(strings.TrimSpace(tableName), "Tables") {
		h.serveODataCreateTable(w, r, account)
		return
	}
	if isStandardTableRequest(r) {
		if strings.Contains(tableName, "(") {
			writeODataError(w, r, http.StatusBadRequest, "InvalidInput", "The request URI is not valid.")
			return
		}
		h.serveODataInsertEntity(w, r, account, tableName)
		return
	}
	props, pk, rk, err := readEntityBody(r)
	if err != nil {
		azerrors.StorageError(w, http.StatusBadRequest, "InvalidInput", err.Error())
		return
	}
	etag, created, err := h.Store.InsertEntity(account, tableName, pk, rk, props)
	if err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !created {
		azerrors.StorageError(w, http.StatusConflict, "EntityAlreadyExists", "entity already exists")
		return
	}
	w.Header().Set("ETag", etag)
	row := map[string]any{"PartitionKey": pk, "RowKey": rk, "odata.etag": etag}
	for k, v := range props {
		row[k] = v
	}
	writeJSON(w, http.StatusCreated, row)
}

func (h *Handler) putEntity(w http.ResponseWriter, r *http.Request) {
	h.writeEntity(w, r, false)
}

func (h *Handler) mergeEntity(w http.ResponseWriter, r *http.Request) {
	h.writeEntity(w, r, true)
}

func (h *Handler) writeEntity(w http.ResponseWriter, r *http.Request, merge bool) {
	account := r.PathValue("account")
	tableName := r.PathValue("table")
	pk := r.PathValue("pk")
	rk := r.PathValue("rk")
	if !h.authorize(w, r, account) {
		return
	}
	props, _, _, err := readEntityBody(r)
	if err != nil {
		azerrors.StorageError(w, http.StatusBadRequest, "InvalidInput", err.Error())
		return
	}
	etag, err := h.Store.UpsertEntity(account, tableName, pk, rk, props, merge)
	if err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.Header().Set("ETag", etag)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) getEntity(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	tableName := r.PathValue("table")
	pk := r.PathValue("pk")
	rk := r.PathValue("rk")
	if !h.authorize(w, r, account) {
		return
	}
	ent, ok, err := h.Store.GetEntity(account, tableName, pk, rk)
	if err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.StorageError(w, http.StatusNotFound, "ResourceNotFound", "entity not found")
		return
	}
	w.Header().Set("ETag", ent.ETag)
	row := map[string]any{
		"PartitionKey": ent.PartitionKey,
		"RowKey":       ent.RowKey,
		"odata.etag":   ent.ETag,
	}
	for k, v := range ent.Properties {
		row[k] = v
	}
	writeJSON(w, http.StatusOK, row)
}

func (h *Handler) deleteEntity(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	tableName := r.PathValue("table")
	pk := r.PathValue("pk")
	rk := r.PathValue("rk")
	if !h.authorize(w, r, account) {
		return
	}
	ok, err := h.Store.DeleteEntity(account, tableName, pk, rk)
	if err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.StorageError(w, http.StatusNotFound, "ResourceNotFound", "entity not found")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) authorize(w http.ResponseWriter, r *http.Request, account string) bool {
	if authn.HasSAS(r) {
		return h.authorizeSAS(w, r, account)
	}
	if acct, sig, ok := authn.ParseSharedKeyAuthorization(r.Header.Get("Authorization")); ok {
		key, found, err := h.Store.GetStorageAccountKey(account)
		if err != nil {
			tableStorageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
			return false
		}
		if !found {
			tableStorageError(w, r, http.StatusNotFound, "AccountNotFound", "storage account not found")
			return false
		}
		if acct == account {
			if !authn.VerifyStorageSharedKey(key, authn.StorageStringToSign(r), sig) {
				tableStorageError(w, r, http.StatusForbidden, "AuthenticationFailed", "SharedKey signature invalid")
				return false
			}
			return true
		}
		// Some path-style SDK clients derive the signed account from the
		// endpoint path ("service/account"). Keep the route account binding.
		service := ""
		if parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/"); len(parts) >= 2 {
			service = parts[0]
		}
		if service != "" && acct == service+"/"+account &&
			authn.VerifyStorageSharedKey(key, authn.StorageStringToSignWithAccount(r, acct), sig) {
			return true
		}
		tableStorageError(w, r, http.StatusForbidden, "AuthenticationFailed", "account name mismatch")
		return false
	}
	action := tableDataAction(r)
	sub, rg, _, exists, err := h.Store.GetStorageAccountByName(account)
	if err != nil {
		tableStorageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !exists {
		// Missing and ambiguous names are 404. Do not build an RBAC scope on the default subscription.
		h.rejectUnresolvedAccount(w, r)
		return false
	}
	scope := "/subscriptions/" + sub + "/resourceGroups/" + rg +
		"/providers/Microsoft.Storage/storageAccounts/" + account
	if _, ok := azauth.RequireDataPlaneBearer(w, r, h.Auth, h.Authz, authn.Principal.AllowsStorage, action, scope); !ok {
		return false
	}
	return true
}

// rejectUnresolvedAccount authenticates the caller, then returns 404.
// It does not evaluate RBAC, so a data role on some other subscription cannot unlock a name that does not resolve.
func (h *Handler) rejectUnresolvedAccount(w http.ResponseWriter, r *http.Request) {
	if h.Auth == nil {
		azerrors.Unauthenticated(w, "")
		return
	}
	p, err := h.Auth.AuthenticateRequest(r)
	if err != nil {
		azerrors.Unauthenticated(w, "")
		return
	}
	if !p.AllowsStorage() {
		azerrors.InvalidAuthenticationTokenAudience(w, "")
		return
	}
	tableStorageError(w, r, http.StatusNotFound, "AccountNotFound", "storage account not found")
}

func tableDataAction(r *http.Request) string {
	method := http.MethodGet
	if r != nil {
		method = strings.ToUpper(r.Method)
	}
	switch method {
	case http.MethodGet, http.MethodHead:
		return "Microsoft.Storage/storageAccounts/tableServices/tables/entities/read"
	case http.MethodDelete:
		return "Microsoft.Storage/storageAccounts/tableServices/tables/entities/delete"
	default:
		return "Microsoft.Storage/storageAccounts/tableServices/tables/entities/write"
	}
}

func (h *Handler) authorizeSAS(w http.ResponseWriter, r *http.Request, account string) bool {
	if account == "" {
		tableStorageError(w, r, http.StatusForbidden, "AuthenticationFailed", "SAS signature invalid")
		return false
	}
	key, found, err := h.Store.GetStorageAccountKey(account)
	if err != nil {
		tableStorageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !found {
		tableStorageError(w, r, http.StatusForbidden, "AuthenticationFailed", "SAS signature invalid")
		return false
	}
	now := time.Now().UTC()
	if h.Auth != nil && h.Auth.Now != nil {
		now = h.Auth.Now()
	}
	if !authn.VerifyStorageSAS(key, r, now) {
		tableStorageError(w, r, http.StatusForbidden, "AuthenticationFailed", "SAS signature invalid")
		return false
	}
	return true
}

func readEntityBody(r *http.Request) (props map[string]any, pk, rk string, err error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return nil, "", "", err
	}
	props = map[string]any{}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &props); err != nil {
			return nil, "", "", err
		}
	}
	pk, _ = props["PartitionKey"].(string)
	rk, _ = props["RowKey"].(string)
	if pk == "" {
		pk = r.PathValue("pk")
	}
	if rk == "" {
		rk = r.PathValue("rk")
	}
	if pk == "" || rk == "" {
		return nil, "", "", errMissingKeys
	}
	delete(props, "PartitionKey")
	delete(props, "RowKey")
	return props, pk, rk, nil
}

var errMissingKeys = errString("PartitionKey and RowKey are required")

type errString string

func (e errString) Error() string { return string(e) }

var eqFilter = regexp.MustCompile(`(?i)([A-Za-z_][A-Za-z0-9_]*)\s+eq\s+(?:'((?:''|[^'])*)'|([^\s\)]+))`)

func parseFilterLite(filter string) (pk, rk string, propEq map[string]string) {
	propEq = map[string]string{}
	if strings.TrimSpace(filter) == "" {
		return "", "", propEq
	}
	for _, m := range eqFilter.FindAllStringSubmatch(filter, -1) {
		if len(m) != 4 {
			continue
		}
		key := m[1]
		val := strings.ReplaceAll(m[2], "''", "'")
		if m[2] == "" && m[3] != "" {
			val = strings.TrimSpace(m[3])
		}
		switch strings.ToLower(key) {
		case "partitionkey":
			pk = val
		case "rowkey":
			rk = val
		default:
			propEq[key] = val
		}
	}
	return pk, rk, propEq
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
