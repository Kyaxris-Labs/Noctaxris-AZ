package servicebus

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/azauth"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

// Handler serves Service Bus ARM and optional HTTP lab message routes.
type Handler struct {
	Store          *store.Store
	Auth           *authn.Authenticator
	Authz          *authz.Evaluator
	AMQPListenAddr string
}

// Register mounts Service Bus routes on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{name}", h.putNamespace)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{name}", h.getNamespace)
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues/{queue}", h.putQueue)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues/{queue}", h.getQueue)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{name}/connectionString", h.connectionString)

	mux.HandleFunc("POST /servicebus/{ns}/queues/{q}/messages", h.postMessage)
	mux.HandleFunc("GET /servicebus/{ns}/queues/{q}/messages", h.getMessage)

	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/topics/{topic}", h.putTopic)
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/topics/{topic}/subscriptions/{subName}", h.putSubscription)
	mux.HandleFunc("POST /servicebus/{ns}/topics/{t}/subscriptions/{s}/messages", h.postTopicMessage)
	mux.HandleFunc("GET /servicebus/{ns}/topics/{t}/subscriptions/{s}/messages", h.getTopicMessage)
}

func (h *Handler) putNamespace(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/write", armScope(r)) {
		return
	}
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	name := r.PathValue("name")
	taken, err := h.Store.ServiceBusNamespaceNameTaken(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if taken {
		azerrors.Conflict(w, "service bus namespace name already exists")
		return
	}
	location := "eastus"
	var body struct {
		Location string `json:"location"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if body.Location != "" {
		location = body.Location
	}
	key, err := h.Store.UpsertServiceBusNamespace(sub, rg, name, location)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	_ = key
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.ServiceBus/namespaces/" + name
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       id,
		"name":     name,
		"type":     "Microsoft.ServiceBus/namespaces",
		"location": location,
		"properties": map[string]any{
			"provisioningState":  "Succeeded",
			"serviceBusEndpoint": amqpEndpoint(h.AMQPListenAddr),
		},
	})
}

func (h *Handler) getNamespace(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/read", armScope(r)) {
		return
	}
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	name := r.PathValue("name")
	location, ok, err := h.Store.GetServiceBusNamespace(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "namespace not found")
		return
	}
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.ServiceBus/namespaces/" + name
	writeJSON(w, http.StatusOK, map[string]any{
		"id":       id,
		"name":     name,
		"type":     "Microsoft.ServiceBus/namespaces",
		"location": location,
		"properties": map[string]any{
			"provisioningState":  "Succeeded",
			"serviceBusEndpoint": amqpEndpoint(h.AMQPListenAddr),
		},
	})
}

func (h *Handler) putQueue(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/queues/write", armScope(r)) {
		return
	}
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	ns := r.PathValue("ns")
	queue := r.PathValue("queue")
	if _, ok, err := h.Store.GetServiceBusNamespace(sub, rg, ns); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !ok {
		azerrors.NotFound(w, "namespace not found")
		return
	}
	if err := h.Store.CreateServiceBusQueue(ns, queue); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.ServiceBus/namespaces/" + ns + "/queues/" + queue
	writeJSON(w, http.StatusOK, map[string]any{
		"id":   id,
		"name": queue,
		"type": "Microsoft.ServiceBus/namespaces/queues",
		"properties": map[string]any{
			"status": "Active",
		},
	})
}

func (h *Handler) getQueue(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/queues/read", armScope(r)) {
		return
	}
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	ns := r.PathValue("ns")
	queue := r.PathValue("queue")
	id := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.ServiceBus/namespaces/" + ns + "/queues/" + queue
	writeJSON(w, http.StatusOK, map[string]any{
		"id":   id,
		"name": queue,
		"type": "Microsoft.ServiceBus/namespaces/queues",
		"properties": map[string]any{
			"status": "Active",
		},
	})
}

func (h *Handler) connectionString(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	name := r.PathValue("name")
	scope := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.ServiceBus/namespaces/" + name
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/authorizationRules/listKeys/action", scope) {
		return
	}
	key, ok, err := h.Store.GetSBNamespaceKeyIn(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "namespace not found")
		return
	}
	endpoint := amqpEndpoint(h.AMQPListenAddr)
	cs := "Endpoint=sb://" + strings.TrimPrefix(strings.TrimPrefix(endpoint, "amqps://"), "amqp://") +
		"/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=" + key +
		";EntityPath="
	writeJSON(w, http.StatusOK, map[string]any{
		"connectionString": cs,
		"endpoint":         endpoint,
		"note":             "AMQP 1.0 lite on " + endpoint + "; full azservicebus SDK interop is best-effort lite",
	})
}

func (h *Handler) postMessage(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlane(w, r, "Microsoft.ServiceBus/namespaces/queues/messages/send/action") {
		return
	}
	ns := r.PathValue("ns")
	q := r.PathValue("q")
	if !h.requireQueue(w, ns, q) {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		azerrors.BadRequest(w, err.Error())
		return
	}
	sessionID := r.URL.Query().Get("sessionId")
	deadLetter := r.URL.Query().Get("deadLetter") == "1"
	if err := h.Store.EnqueueSBWithMeta(ns, q, body, sessionID, deadLetter); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"status": "enqueued"})
}

func (h *Handler) getMessage(w http.ResponseWriter, r *http.Request) {
	if !h.requireDataPlane(w, r, "Microsoft.ServiceBus/namespaces/queues/messages/receive/action") {
		return
	}
	ns := r.PathValue("ns")
	q := r.PathValue("q")
	if !h.requireQueue(w, ns, q) {
		return
	}
	sessionID := r.URL.Query().Get("sessionId")
	deadLetter := r.URL.Query().Get("deadLetter") == "1"
	body, ok, err := h.Store.DequeueSBWithMeta(ns, q, sessionID, deadLetter)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func amqpEndpoint(addr string) string {
	if addr == "" {
		addr = "127.0.0.1:5672"
	}
	return "amqp://" + addr
}

func (h *Handler) requireQueue(w http.ResponseWriter, ns, queue string) bool {
	exists, err := h.Store.ServiceBusQueueExists(ns, queue)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !exists {
		azerrors.WriteARM(w, http.StatusNotFound, "MessagingEntityNotFound",
			"MessagingEntityNotFound: queue '"+queue+"' does not exist in namespace '"+ns+"'.")
		return false
	}
	return true
}

func (h *Handler) requireDataPlane(w http.ResponseWriter, r *http.Request, action string) bool {
	ns := r.PathValue("ns")
	sub, rg, _, exists, err := h.Store.GetServiceBusNamespaceByName(ns)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	scope := "/subscriptions/" + config.DefaultSubscriptionID +
		"/providers/Microsoft.ServiceBus/namespaces/" + ns
	if exists {
		scope = "/subscriptions/" + sub + "/resourceGroups/" + rg +
			"/providers/Microsoft.ServiceBus/namespaces/" + ns
	}
	if _, ok := azauth.RequireDataPlaneBearer(w, r, h.Auth, h.Authz, authn.Principal.AllowsServiceBus, action, scope); !ok {
		return false
	}
	if !exists {
		azerrors.NotFound(w, "namespace not found")
		return false
	}
	return true
}

func (h *Handler) requireBearerARM(w http.ResponseWriter, r *http.Request, action, scope string) bool {
	_, ok := azauth.RequireARMBearer(w, r, h.Auth, h.Authz, action, scope)
	return ok
}

func armScope(r *http.Request) string {
	return "/subscriptions/" + r.PathValue("sub") + "/resourceGroups/" + r.PathValue("rg")
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
