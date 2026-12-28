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

	wrap := h.withStorageHeaders
	mux.HandleFunc("GET /blob/{account}", wrap(h.listContainers))
	mux.HandleFunc("GET /blob/{account}/{$}", wrap(h.listContainers))
	mux.HandleFunc("PUT /blob/{account}/{container}", wrap(h.putContainer))
	mux.HandleFunc("GET /blob/{account}/{container}", wrap(h.listBlobs))
	mux.HandleFunc("DELETE /blob/{account}/{container}", wrap(h.deleteContainer))
	mux.HandleFunc("PUT /blob/{account}/{container}/{blob...}", wrap(h.putBlob))
	mux.HandleFunc("GET /blob/{account}/{container}/{blob...}", wrap(h.getBlob))
	mux.HandleFunc("HEAD /blob/{account}/{container}/{blob...}", wrap(h.getBlob))
	mux.HandleFunc("DELETE /blob/{account}/{container}/{blob...}", wrap(h.deleteBlob))

	mux.HandleFunc("GET /queue/{account}", wrap(h.listQueues))
	mux.HandleFunc("GET /queue/{account}/{$}", wrap(h.listQueues))
	mux.HandleFunc("PUT /queue/{account}/{queue}", wrap(h.putQueue))
	mux.HandleFunc("DELETE /queue/{account}/{queue}", wrap(h.deleteQueue))
	mux.HandleFunc("POST /queue/{account}/{queue}", wrap(h.postQueueMessage))
	mux.HandleFunc("GET /queue/{account}/{queue}", wrap(h.getQueueMessage))
	mux.HandleFunc("POST /queue/{account}/{queue}/messages", wrap(h.postQueueMessage))
	mux.HandleFunc("GET /queue/{account}/{queue}/messages", wrap(h.getQueueMessage))
	mux.HandleFunc("PUT /queue/{account}/{queue}/messages/{messageId}", wrap(h.updateQueueMessage))
	mux.HandleFunc("DELETE /queue/{account}/{queue}/messages/{messageId}", wrap(h.deleteQueueMessage))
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
	key1, key2, ok, err := h.Store.GetStorageAccountKeysIn(sub, rg, name)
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
			{"keyName": "key1", "value": key1, "permissions": "FULL"},
			{"keyName": "key2", "value": key2, "permissions": "FULL"},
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
	records, err := h.Store.ListContainerRecords(account)
	if err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	names := make([]string, 0, len(records))
	for _, rec := range records {
		names = append(names, rec.Name)
	}
	if wantsAzureListXML(r) {
		prefix := r.URL.Query().Get("prefix")
		writeContainerEnumerationXML(w, serviceEndpoint(r, account, "blob"), account, prefix, records)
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
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	rec, _, _ := h.Store.GetContainerRecord(account, container)
	w.Header().Set("ETag", storageETagForString(account, container))
	w.Header().Set("Last-Modified", storageHTTPTime(rec.UpdatedAt))
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) listBlobs(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	container := r.PathValue("container")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	q := r.URL.Query()
	comp := strings.ToLower(strings.TrimSpace(q.Get("comp")))
	restype := strings.ToLower(strings.TrimSpace(q.Get("restype")))
	xmlList := wantsAzureListXML(r)
	standard := standardStorageClient(r)

	exists, err := h.Store.ContainerExists(account, container)
	if err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !exists && (xmlList || standard) {
		storageError(w, r, http.StatusNotFound, "ContainerNotFound", "The specified container does not exist.")
		return
	}
	containerProps := restype == "container" && comp != "list" &&
		(standard || comp == "" || comp == "properties" || comp == "metadata")
	if containerProps {
		rec, _, _ := h.Store.GetContainerRecord(account, container)
		w.Header().Set("ETag", storageETagForString(account, container))
		w.Header().Set("Last-Modified", storageHTTPTime(rec.UpdatedAt))
		w.Header().Set("x-ms-lease-status", "unlocked")
		w.Header().Set("x-ms-lease-state", "available")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
		return
	}
	records, err := h.Store.ListBlobRecords(account, container)
	if err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if xmlList {
		prefix := q.Get("prefix")
		maxResults, _ := strconv.Atoi(strings.TrimSpace(q.Get("maxresults")))
		writeBlobEnumerationXMLRecords(w, serviceEndpoint(r, account, "blob"), container, prefix, maxResults, records)
		return
	}
	names := make([]string, 0, len(records))
	for _, rec := range records {
		names = append(names, rec.Name)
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
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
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
	comp := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("comp")))
	if comp == "metadata" {
		metadata := metadataFromRequestHeaders(r.Header)
		encoded, _ := json.Marshal(metadata)
		ok, err := h.Store.PutBlobMetadata(account, container, blob, string(encoded))
		if err != nil {
			storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if !ok {
			storageError(w, r, http.StatusNotFound, "BlobNotFound", "The specified blob does not exist.")
			return
		}
		rec, _, _ := h.Store.GetBlobRecord(account, container, blob)
		w.Header().Set("ETag", storageETagFor(rec.Content))
		w.Header().Set("Last-Modified", storageHTTPTime(rec.UpdatedAt))
		w.Header().Set("x-ms-request-server-encrypted", "true")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
		return
	}
	if comp == "tags" {
		body, err := readBoundedBody(r, 1<<20)
		if err != nil {
			storageError(w, r, http.StatusBadRequest, "InvalidInput", err.Error())
			return
		}
		tags, err := decodeBlobTags(body)
		if err != nil {
			storageError(w, r, http.StatusBadRequest, "InvalidXmlDocument", "The specified XML is not syntactically valid.")
			return
		}
		encoded, _ := json.Marshal(tags)
		ok, err := h.Store.PutBlobTags(account, container, blob, string(encoded))
		if err != nil {
			storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if !ok {
			storageError(w, r, http.StatusNotFound, "BlobNotFound", "The specified blob does not exist.")
			return
		}
		rec, _, _ := h.Store.GetBlobRecord(account, container, blob)
		w.Header().Set("ETag", storageETagFor(rec.Content))
		w.Header().Set("Last-Modified", storageHTTPTime(rec.UpdatedAt))
		w.Header().Set("x-ms-request-server-encrypted", "true")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	body, err := readBoundedBody(r, 256<<20)
	if err != nil {
		storageError(w, r, http.StatusBadRequest, "InvalidInput", err.Error())
		return
	}
	ct := strings.TrimSpace(r.Header.Get("x-ms-blob-content-type"))
	if ct == "" {
		ct = r.Header.Get("Content-Type")
	}
	if err := h.Store.PutBlob(account, container, blob, body, ct); err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	rec, _, _ := h.Store.GetBlobRecord(account, container, blob)
	w.Header().Set("ETag", storageETagFor(body))
	w.Header().Set("Last-Modified", storageHTTPTime(rec.UpdatedAt))
	w.Header().Set("x-ms-request-server-encrypted", "true")
	w.Header().Set("x-ms-server-encrypted", "true")
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) getBlob(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	container := r.PathValue("container")
	blob := r.PathValue("blob")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	rec, ok, err := h.Store.GetBlobRecord(account, container, blob)
	if err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		if exists, cerr := h.Store.ContainerExists(account, container); cerr == nil && !exists {
			storageError(w, r, http.StatusNotFound, "ContainerNotFound", "The specified container does not exist.")
			return
		}
		storageError(w, r, http.StatusNotFound, "BlobNotFound", "The specified blob does not exist.")
		return
	}
	etag := storageETagFor(rec.Content)
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", storageHTTPTime(rec.UpdatedAt))
	w.Header().Set("x-ms-creation-time", storageHTTPTime(rec.CreatedAt))
	w.Header().Set("x-ms-server-encrypted", "true")
	w.Header().Set("x-ms-lease-status", "unlocked")
	w.Header().Set("x-ms-lease-state", "available")
	applyBlobMetadataHeaders(w.Header(), rec.MetadataJSON)

	comp := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("comp")))
	if comp == "metadata" {
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
		return
	}
	if comp == "tags" {
		body := encodeBlobTagsXML(blobTagsMap(rec.TagsJSON))
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
		return
	}
	content, ct := rec.Content, rec.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("x-ms-blob-type", "BlockBlob")
	w.Header().Set("Accept-Ranges", "bytes")

	total := int64(len(content))
	rangeHeader := strings.TrimSpace(r.Header.Get("x-ms-range"))
	if rangeHeader == "" {
		rangeHeader = strings.TrimSpace(r.Header.Get("Range"))
	}
	status := http.StatusOK
	payload := content
	if rangeHeader != "" {
		start, end, ranged, invalid := parseByteRange(rangeHeader, total)
		if invalid {
			w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(total, 10))
			storageError(w, r, http.StatusRequestedRangeNotSatisfiable, "InvalidRange", "The range specified is invalid for the current size of the resource.")
			return
		}
		if ranged {
			status = http.StatusPartialContent
			payload = content[start : end+1]
			w.Header().Set("Content-Range", "bytes "+strconv.FormatInt(start, 10)+"-"+strconv.FormatInt(end, 10)+"/"+strconv.FormatInt(total, 10))
		}
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(payload)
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
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		storageError(w, r, http.StatusNotFound, "BlobNotFound", "The specified blob does not exist.")
		return
	}
	w.Header().Set("x-ms-delete-type-permanent", "true")
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusAccepted)
}

func (h *Handler) listQueues(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	records, err := h.Store.ListQueueRecords(account)
	if err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	names := make([]string, 0, len(records))
	for _, rec := range records {
		names = append(names, rec.Name)
	}
	if wantsAzureListXML(r) || standardStorageClient(r) {
		writeQueueEnumerationXML(w, serviceEndpoint(r, account, "queue"), account, r.URL.Query().Get("prefix"), records)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"queues": names})
}

func (h *Handler) putQueue(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	queue := r.PathValue("queue")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	if err := h.Store.CreateQueue(account, queue); err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	rec, _, _ := h.Store.GetQueueRecord(account, queue)
	w.Header().Set("ETag", storageETagForString(account, "queue", queue))
	w.Header().Set("Last-Modified", storageHTTPTime(rec.UpdatedAt))
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) deleteQueue(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	queue := r.PathValue("queue")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	if _, err := h.Store.DeleteQueue(account, queue); err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) postQueueMessage(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	queue := r.PathValue("queue")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	body, err := readBoundedBody(r, 1<<20)
	if err != nil {
		storageError(w, r, http.StatusBadRequest, "InvalidInput", err.Error())
		return
	}
	msgText, err := enqueueMessageText(r, body)
	if err != nil {
		storageError(w, r, http.StatusBadRequest, "InvalidXml", err.Error())
		return
	}
	msg, err := h.Store.EnqueueMessage(account, queue, msgText)
	if err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	standard := standardStorageClient(r) ||
		strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "xml") ||
		strings.HasSuffix(strings.TrimSuffix(r.URL.Path, "/"), "/messages")
	if standard {
		writeQueuePutXML(w, msg)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"messageId": strconv.FormatInt(msg.ID, 10)})
}

func (h *Handler) getQueueMessage(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	queue := r.PathValue("queue")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	isMessagesPath := strings.HasSuffix(strings.TrimRight(r.URL.Path, "/"), "/messages")
	if r.Method == http.MethodHead && isMessagesPath {
		w.Header().Set("Allow", "GET, POST")
		storageError(w, r, http.StatusMethodNotAllowed, "UnsupportedHttpVerb", "The resource doesn't support the specified HTTP verb.")
		return
	}
	q := r.URL.Query()
	comp := strings.ToLower(strings.TrimSpace(q.Get("comp")))
	restype := strings.ToLower(strings.TrimSpace(q.Get("restype")))
	standard := standardStorageClient(r) || isMessagesPath
	peek := strings.EqualFold(strings.TrimSpace(q.Get("peekonly")), "true") || comp == "peek"
	hasMessageQuery := strings.TrimSpace(q.Get("numofmessages")) != "" || strings.TrimSpace(q.Get("visibilitytimeout")) != ""
	metadataRequest := comp == "metadata" || (restype == "queue" && !peek) || (!isMessagesPath && !peek && !hasMessageQuery)
	if metadataRequest {
		count, err := h.Store.CountVisibleQueueMessages(account, queue)
		if err != nil {
			storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		rec, _, _ := h.Store.GetQueueRecord(account, queue)
		w.Header().Set("x-ms-approximate-messages-count", strconv.Itoa(count))
		w.Header().Set("x-ms-queue-name", queue)
		w.Header().Set("ETag", storageETagForString(account, "queue", queue))
		w.Header().Set("Last-Modified", storageHTTPTime(rec.UpdatedAt))
		if standard {
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"approximateMessagesCount": count,
			"queue":                    queue,
		})
		return
	}
	if peek {
		limit, ok := parseNumOfMessages(q.Get("numofmessages"))
		if !ok {
			storageError(w, r, http.StatusBadRequest, "InvalidInput", "invalid numofmessages")
			return
		}
		msgs, err := h.Store.PeekMessages(account, queue, limit)
		if err != nil {
			storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if standard {
			writeQueueMessagesXML(w, http.StatusOK, msgs, false)
			return
		}
		if len(msgs) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeQueueMessagesJSON(w, http.StatusOK, msgs)
		return
	}
	limit, ok := parseNumOfMessages(q.Get("numofmessages"))
	if !ok {
		storageError(w, r, http.StatusBadRequest, "InvalidInput", "invalid numofmessages")
		return
	}
	vis := 30
	if v := q.Get("visibilitytimeout"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			storageError(w, r, http.StatusBadRequest, "InvalidInput", "invalid visibilitytimeout")
			return
		}
		vis = n
	}
	msgs, err := h.Store.DequeueMessages(account, queue, limit, vis)
	if err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if standard {
		writeQueueMessagesXML(w, http.StatusOK, msgs, true)
		return
	}
	if len(msgs) == 0 {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeQueueMessagesJSON(w, http.StatusOK, msgs)
}

func (h *Handler) updateQueueMessage(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	queue := r.PathValue("queue")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("messageId")), 10, 64)
	if err != nil || id <= 0 {
		storageError(w, r, http.StatusBadRequest, "InvalidInput", "invalid message id")
		return
	}
	receipt := strings.TrimSpace(r.URL.Query().Get("popreceipt"))
	if receipt == "" {
		storageError(w, r, http.StatusBadRequest, "InvalidQueryParameterValue", "popreceipt is required")
		return
	}
	visRaw := strings.TrimSpace(r.URL.Query().Get("visibilitytimeout"))
	if visRaw == "" {
		storageError(w, r, http.StatusBadRequest, "InvalidQueryParameterValue", "visibilitytimeout is required")
		return
	}
	vis, err := strconv.Atoi(visRaw)
	if err != nil || vis < 0 || vis > 604800 {
		storageError(w, r, http.StatusBadRequest, "InvalidInput", "invalid visibilitytimeout")
		return
	}
	existing, found, err := h.Store.GetQueueMessage(account, queue, id)
	if err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		storageError(w, r, http.StatusNotFound, "MessageNotFound", "The specified message does not exist.")
		return
	}
	if receipt != queuePopReceipt(existing) {
		storageError(w, r, http.StatusBadRequest, "PopReceiptMismatch", "The specified pop receipt did not match the pop receipt for the message.")
		return
	}
	body, err := readBoundedBody(r, 1<<20)
	if err != nil {
		storageError(w, r, http.StatusBadRequest, "InvalidInput", err.Error())
		return
	}
	text, err := enqueueMessageText(r, body)
	if err != nil {
		storageError(w, r, http.StatusBadRequest, "InvalidXml", err.Error())
		return
	}
	ok, err := h.Store.UpdateQueueMessage(account, queue, id, text, vis)
	if err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		storageError(w, r, http.StatusNotFound, "MessageNotFound", "The specified message does not exist.")
		return
	}
	visible := time.Now().UTC().Add(time.Duration(vis) * time.Second)
	w.Header().Set("x-ms-popreceipt", receipt)
	w.Header().Set("x-ms-time-next-visible", visible.Format(http.TimeFormat))
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) deleteQueueMessage(w http.ResponseWriter, r *http.Request) {
	account := r.PathValue("account")
	queue := r.PathValue("queue")
	if !h.authorizeDataPlane(w, r, account) {
		return
	}
	id, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("messageId")), 10, 64)
	if err != nil || id <= 0 {
		storageError(w, r, http.StatusBadRequest, "InvalidInput", "invalid message id")
		return
	}
	receipt := strings.TrimSpace(r.URL.Query().Get("popreceipt"))
	if receipt == "" {
		storageError(w, r, http.StatusBadRequest, "InvalidQueryParameterValue", "popreceipt is required")
		return
	}
	existing, found, err := h.Store.GetQueueMessage(account, queue, id)
	if err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		storageError(w, r, http.StatusNotFound, "MessageNotFound", "The specified message does not exist.")
		return
	}
	if receipt != queuePopReceipt(existing) {
		storageError(w, r, http.StatusBadRequest, "PopReceiptMismatch", "The specified pop receipt did not match the pop receipt for the message.")
		return
	}
	if _, err := h.Store.DeleteQueueMessage(account, queue, id); err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeQueueMessagesJSON(w http.ResponseWriter, code int, msgs []store.QueueMessage) {
	type message struct {
		MessageText string `json:"MessageText"`
	}
	items := make([]message, 0, len(msgs))
	texts := make([]string, 0, len(msgs))
	for _, m := range msgs {
		items = append(items, message{MessageText: m.Body})
		texts = append(texts, m.Body)
	}
	first := ""
	if len(texts) > 0 {
		first = texts[0]
	}
	writeJSON(w, code, map[string]any{
		"MessageText": first,
		"Messages":    items,
	})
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

func (h *Handler) authorizeDataPlane(w http.ResponseWriter, r *http.Request, account string) bool {
	if authn.HasSAS(r) {
		return h.authorizeSAS(w, r, account)
	}
	if acct, sig, ok := authn.ParseSharedKeyAuthorization(r.Header.Get("Authorization")); ok {
		key1, key2, found, err := h.Store.GetStorageAccountKeys(account)
		if err != nil {
			storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
			return false
		}
		if !found {
			storageError(w, r, http.StatusNotFound, "AccountNotFound", "storage account not found")
			return false
		}
		verifyAny := func(stringToSign string) bool {
			for _, key := range []string{key1, key2} {
				if key != "" && authn.VerifyStorageSharedKey(key, stringToSign, sig) {
					return true
				}
			}
			return false
		}
		if acct == account {
			if !verifyAny(authn.StorageStringToSign(r)) {
				storageError(w, r, http.StatusForbidden, "AuthenticationFailed", "SharedKey signature invalid")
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
			verifyAny(authn.StorageStringToSignWithAccount(r, acct)) {
			return true
		}
		storageError(w, r, http.StatusForbidden, "AuthenticationFailed", "account name mismatch")
		return false
	}
	sub, rg, _, exists, err := h.Store.GetStorageAccountByName(account)
	if err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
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
	storageError(w, r, http.StatusNotFound, "AccountNotFound", "storage account not found")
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
		storageError(w, r, http.StatusForbidden, "AuthenticationFailed", "SAS signature invalid")
		return false
	}
	key1, key2, found, err := h.Store.GetStorageAccountKeys(account)
	if err != nil {
		storageError(w, r, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !found {
		storageError(w, r, http.StatusForbidden, "AuthenticationFailed", "SAS signature invalid")
		return false
	}
	now := time.Now().UTC()
	if h.Auth != nil && h.Auth.Now != nil {
		now = h.Auth.Now()
	}
	outcome := authn.StorageSASAuthenticationFailed
	for _, key := range []string{key1, key2} {
		if key == "" {
			continue
		}
		switch o := authn.VerifyStorageSASOutcome(key, r, now); o {
		case authn.StorageSASValid:
			return true
		case authn.StorageSASPermissionMismatch:
			outcome = authn.StorageSASPermissionMismatch
		}
	}
	if outcome == authn.StorageSASPermissionMismatch {
		storageError(w, r, http.StatusForbidden, "AuthorizationPermissionMismatch",
			"This request is not authorized to perform this operation using this permission.")
		return false
	}
	storageError(w, r, http.StatusForbidden, "AuthenticationFailed", "SAS signature invalid")
	return false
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
