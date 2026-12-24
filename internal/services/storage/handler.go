package storage

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/azauth"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

// Handler serves Storage ARM and lab data-plane routes.
type Handler struct {
	Store      *store.Store
	Auth       *authn.Authenticator
	Authz      *authz.Evaluator
	ListenAddr string
}

// Register mounts Storage routes on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{name}", h.putAccount)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{name}", h.getAccount)
	mux.HandleFunc("POST /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.Storage/storageAccounts/{name}/listKeys", h.listKeys)

	mux.HandleFunc("GET /blob/{account}", h.listContainers)
	mux.HandleFunc("PUT /blob/{account}/{container}", h.putContainer)
	mux.HandleFunc("GET /blob/{account}/{container}", h.listBlobs)
	mux.HandleFunc("DELETE /blob/{account}/{container}", h.deleteContainer)
	mux.HandleFunc("PUT /blob/{account}/{container}/{blob}", h.putBlob)
	mux.HandleFunc("GET /blob/{account}/{container}/{blob}", h.getBlob)
	mux.HandleFunc("DELETE /blob/{account}/{container}/{blob}", h.deleteBlob)

	mux.HandleFunc("PUT /queue/{account}/{queue}", h.putQueue)
	mux.HandleFunc("POST /queue/{account}/{queue}", h.postQueueMessage)
	mux.HandleFunc("GET /queue/{account}/{queue}", h.getQueueMessage)
}

func (h *Handler) putAccount(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.Storage/storageAccounts/write", armScope(r)) {
		return
	}
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	name := r.PathValue("name")
	location := "eastus"
	var body struct {
		Location   string         `json:"location"`
		Properties map[string]any `json:"properties"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if body.Location != "" {
		location = body.Location
	}
	taken, err := h.Store.StorageAccountNameTaken(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if taken {
		azerrors.Conflict(w, "storage account name already exists")
		return
	}
	key, err := h.Store.UpsertStorageAccount(sub, rg, name, location, h.ListenAddr)
	if err != nil {
		azerrors.BadRequest(w, err.Error())
		return
	}
	_ = key
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.Storage/storageAccounts/" + name
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       id,
		"name":     name,
		"type":     "Microsoft.Storage/storageAccounts",
		"location": location,
		"properties": map[string]any{
			"provisioningState": "Succeeded",
			"primaryEndpoints": map[string]string{
				"blob":  "/blob/" + name,
				"queue": "/queue/" + name,
				"table": "/table/" + name,
			},
		},
	})
}

func (h *Handler) listKeys(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	name := r.PathValue("name")
	// Authorize on the account resource id. A resource-group scope would ignore an assignment on the account.
	if !h.requireBearerARM(w, r, "Microsoft.Storage/storageAccounts/listKeys/action", storageAccountScope(sub, rg, name)) {
		return
	}
	key, ok, err := h.Store.GetStorageAccountKeyIn(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "storage account not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": []map[string]string{
			{"keyName": "key1", "value": key, "permissions": "FULL"},
			{"keyName": "key2", "value": key, "permissions": "FULL"},
		},
	})
}

func (h *Handler) getAccount(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.Storage/storageAccounts/read", armScope(r)) {
		return
	}
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	name := r.PathValue("name")
	location, ok, err := h.Store.GetStorageAccount(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "storage account not found")
		return
	}
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.Storage/storageAccounts/" + name
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       id,
		"name":     name,
		"type":     "Microsoft.Storage/storageAccounts",
		"location": location,
		"properties": map[string]any{
			"provisioningState": "Succeeded",
			"primaryEndpoints": map[string]string{
				"blob":  "/blob/" + name,
				"queue": "/queue/" + name,
				"table": "/table/" + name,
			},
		},
	})
}

func (h *Handler) listContainers(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	names, err := h.Store.ListContainers(account)
	if err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if wantsAzureListXML(r) {
		writeContainerEnumerationXML(w, serviceEndpoint(r), account, names)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"containers": names})
}

func (h *Handler) putContainer(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	container := r.PathValue("container")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	if err := h.Store.CreateContainer(account, container); err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) listBlobs(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	container := r.PathValue("container")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	// Azure-style comp=list is accepted; path GET is the list action.
	_ = r.URL.Query().Get("comp")
	names, err := h.Store.ListBlobs(account, container)
	if err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	// Default JSON is the path list body. XML when Azure CLI or the SDK asks.
	if wantsAzureListXML(r) {
		writeBlobEnumerationXML(w, serviceEndpoint(r), container, names)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"blobs": names})
}

func (h *Handler) deleteContainer(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	container := r.PathValue("container")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	if err := h.Store.DeleteContainer(account, container); err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) putBlob(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	container := r.PathValue("container")
	blob := r.PathValue("blob")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		azerrors.StorageError(w, http.StatusBadRequest, "InvalidInput", err.Error())
		return
	}
	ct := r.Header.Get("Content-Type")
	if err := h.Store.PutBlob(account, container, blob, body, ct); err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.Header().Set("x-ms-request-server-encrypted", "false")
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) getBlob(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	container := r.PathValue("container")
	blob := r.PathValue("blob")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	content, ct, ok, err := h.Store.GetBlob(account, container, blob)
	if err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.StorageError(w, http.StatusNotFound, "BlobNotFound", "The specified blob does not exist.")
		return
	}
	if ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(content)
}

func (h *Handler) deleteBlob(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	container := r.PathValue("container")
	blob := r.PathValue("blob")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	ok, err := h.Store.DeleteBlob(account, container, blob)
	if err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.StorageError(w, http.StatusNotFound, "BlobNotFound", "The specified blob does not exist.")
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) putQueue(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	queue := r.PathValue("queue")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	if err := h.Store.CreateQueue(account, queue); err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) postQueueMessage(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	queue := r.PathValue("queue")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		azerrors.StorageError(w, http.StatusBadRequest, "InvalidInput", err.Error())
		return
	}
	msg := strings.TrimSpace(string(body))
	var envelope struct {
		MessageText string `json:"MessageText"`
	}
	if json.Unmarshal(body, &envelope) == nil && envelope.MessageText != "" {
		msg = envelope.MessageText
	}
	if err := h.Store.Enqueue(account, queue, msg); err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"messageId": "1"})
}

func (h *Handler) getQueueMessage(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	queue := r.PathValue("queue")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	q := r.URL.Query()
	comp := strings.ToLower(strings.TrimSpace(q.Get("comp")))
	if comp == "metadata" {
		count, err := h.Store.CountVisibleQueueMessages(account, queue)
		if err != nil {
			azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		w.Header().Set("x-ms-approximate-messages-count", strconv.Itoa(count))
		w.Header().Set("x-ms-queue-name", queue)
		writeJSON(w, http.StatusOK, map[string]any{
			"approximateMessagesCount": count,
			"queue":                    queue,
		})
		return
	}
	peek := strings.EqualFold(strings.TrimSpace(q.Get("peekonly")), "true") || comp == "peek"
	if peek {
		limit, ok := parseNumOfMessages(q.Get("numofmessages"))
		if !ok {
			azerrors.StorageError(w, http.StatusBadRequest, "InvalidInput", "invalid numofmessages")
			return
		}
		msgs, err := h.Store.PeekN(account, queue, limit)
		if err != nil {
			azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if len(msgs) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeQueueMessages(w, http.StatusOK, msgs)
		return
	}
	limit, ok := parseNumOfMessages(q.Get("numofmessages"))
	if !ok {
		azerrors.StorageError(w, http.StatusBadRequest, "InvalidInput", "invalid numofmessages")
		return
	}
	vis := 0
	if v := q.Get("visibilitytimeout"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			azerrors.StorageError(w, http.StatusBadRequest, "InvalidInput", "invalid visibilitytimeout")
			return
		}
		vis = n
	}
	msgs := make([]string, 0, limit)
	for len(msgs) < limit {
		body, ok, err := h.Store.Dequeue(account, queue, vis)
		if err != nil {
			azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if !ok {
			break
		}
		msgs = append(msgs, body)
	}
	if len(msgs) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeQueueMessages(w, http.StatusOK, msgs)
}

// parseNumOfMessages parses the queue numofmessages query: default 1, clamp 32,
// non-positive or non-numeric values are invalid.
func parseNumOfMessages(raw string) (int, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 1, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, false
	}
	if n > 32 {
		n = 32
	}
	return n, true
}

func writeQueueMessages(w http.ResponseWriter, code int, msgs []string) {
	type message struct {
		MessageText string `json:"MessageText"`
	}
	items := make([]message, 0, len(msgs))
	for _, m := range msgs {
		items = append(items, message{MessageText: m})
	}
	writeJSON(w, code, map[string]any{
		"MessageText": msgs[0],
		"Messages":    items,
	})
}

func (h *Handler) authorizeDataPlane(w http.ResponseWriter, r *http.Request, account string) bool {
	if authn.HasSAS(r) {
		return h.authorizeSAS(w, r, account)
	}
	if acct, sig, ok := authn.ParseSharedKeyAuthorization(r.Header.Get("Authorization")); ok {
		if acct != account {
			azerrors.StorageError(w, http.StatusForbidden, "AuthenticationFailed", "account name mismatch")
			return false
		}
		key, found, err := h.Store.GetStorageAccountKey(account)
		if err != nil {
			azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
			return false
		}
		if !found {
			azerrors.StorageError(w, http.StatusNotFound, "AccountNotFound", "storage account not found")
			return false
		}
		if !authn.VerifyStorageSharedKey(key, authn.StorageStringToSign(r), sig) {
			azerrors.StorageError(w, http.StatusForbidden, "AuthenticationFailed", "SharedKey signature invalid")
			return false
		}
		return true
	}
	sub, rg, _, exists, err := h.Store.GetStorageAccountByName(account)
	if err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !exists {
		// Missing and ambiguous names are 404. Do not build an RBAC scope on the default subscription.
		h.rejectUnresolvedStorageAccount(w, r)
		return false
	}
	action, scope := storageDataAuthorization(r, storageAccountScope(sub, rg, account))
	if _, ok := azauth.RequireDataPlaneBearer(w, r, h.Auth, h.Authz, authn.Principal.AllowsStorage, action, scope); !ok {
		return false
	}
	return true
}

// rejectUnresolvedStorageAccount authenticates the caller, then returns 404.
// It does not evaluate RBAC, so a data role on some other subscription cannot unlock a name that does not resolve.
func (h *Handler) rejectUnresolvedStorageAccount(w http.ResponseWriter, r *http.Request) {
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
	azerrors.StorageError(w, http.StatusNotFound, "AccountNotFound", "storage account not found")
}

func storageAccountScope(sub, rg, name string) string {
	return "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.Storage/storageAccounts/" + name
}

// storageDataAuthorization computes the RBAC action and scope for a Storage
// data-plane request. Blob container and blob paths evaluate at container scope
// so container-scoped role assignments authorize only that container; listing
// containers and queue paths evaluate at account scope.
func storageDataAuthorization(r *http.Request, accountScope string) (action, scope string) {
	path := ""
	method := http.MethodGet
	if r != nil {
		method = strings.ToUpper(r.Method)
		if r.URL != nil {
			path = r.URL.Path
		}
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	if len(parts) >= 2 && strings.EqualFold(parts[0], "blob") {
		if len(parts) == 2 {
			// GET/HEAD /blob/{account}: list containers at account scope.
			return "Microsoft.Storage/storageAccounts/blobServices/containers/read", accountScope
		}
		containerScope := accountScope + "/blobServices/default/containers/" + parts[2]
		if len(parts) >= 4 {
			// Blob path: /blob/{account}/{container}/{blob}
			switch method {
			case http.MethodGet, http.MethodHead:
				return "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", containerScope
			case http.MethodDelete:
				return "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete", containerScope
			default:
				return "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write", containerScope
			}
		}
		// Container path: /blob/{account}/{container}
		switch method {
		case http.MethodGet, http.MethodHead:
			return "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", containerScope
		case http.MethodPut:
			return "Microsoft.Storage/storageAccounts/blobServices/containers/write", containerScope
		case http.MethodDelete:
			return "Microsoft.Storage/storageAccounts/blobServices/containers/delete", containerScope
		default:
			return "Microsoft.Storage/storageAccounts/blobServices/containers/write", containerScope
		}
	}
	return storageDataAction(r), accountScope
}

func storageDataAction(r *http.Request) string {
	path := ""
	method := http.MethodGet
	if r != nil {
		method = strings.ToUpper(r.Method)
		if r.URL != nil {
			path = r.URL.Path
		}
	}
	switch {
	case strings.HasPrefix(path, "/queue/"):
		switch method {
		case http.MethodGet, http.MethodHead:
			return "Microsoft.Storage/storageAccounts/queueServices/queues/messages/read"
		case http.MethodDelete:
			return "Microsoft.Storage/storageAccounts/queueServices/queues/messages/delete"
		default:
			return "Microsoft.Storage/storageAccounts/queueServices/queues/messages/write"
		}
	default:
		switch method {
		case http.MethodGet, http.MethodHead:
			return "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"
		case http.MethodDelete:
			return "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/delete"
		default:
			return "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write"
		}
	}
}

func (h *Handler) authorizeSAS(w http.ResponseWriter, r *http.Request, account string) bool {
	if account == "" {
		azerrors.StorageError(w, http.StatusForbidden, "AuthenticationFailed", "SAS signature invalid")
		return false
	}
	key, found, err := h.Store.GetStorageAccountKey(account)
	if err != nil {
		azerrors.StorageError(w, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !found {
		azerrors.StorageError(w, http.StatusForbidden, "AuthenticationFailed", "SAS signature invalid")
		return false
	}
	now := time.Now().UTC()
	if h.Auth != nil && h.Auth.Now != nil {
		now = h.Auth.Now()
	}
	if !authn.VerifyStorageSAS(key, r, now) {
		azerrors.StorageError(w, http.StatusForbidden, "AuthenticationFailed", "SAS signature invalid")
		return false
	}
	return true
}

func (h *Handler) requireBearerARM(w http.ResponseWriter, r *http.Request, action, scope string) bool {
	if h.Auth == nil {
		azerrors.Unauthenticated(w, "")
		return false
	}
	p, err := h.Auth.AuthenticateRequest(r)
	if err != nil {
		azerrors.Unauthenticated(w, "")
		return false
	}
	if !p.AllowsARM() {
		azerrors.InvalidAuthenticationTokenAudience(w, "")
		return false
	}
	if h.Authz == nil {
		if p.IsRoot {
			return true
		}
		azerrors.Forbidden(w, "")
		return false
	}
	ok, err := h.Authz.Evaluate(p.ID, p.IsRoot, action, scope)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !ok {
		azerrors.Forbidden(w, "")
		return false
	}
	return true
}

func armScope(r *http.Request) string {
	return "/subscriptions/" + r.PathValue("sub") + "/resourceGroups/" + r.PathValue("rg")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
