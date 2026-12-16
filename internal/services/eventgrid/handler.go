package eventgrid

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/azauth"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/httpegress"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

// Handler serves Event Grid ARM + publish.
type Handler struct {
	Store *store.Store
	Auth  *authn.Authenticator
	Authz *authz.Evaluator
}

// Register mounts routes.
func (h *Handler) Register(mux *http.ServeMux) {
	base := "/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.EventGrid/topics"
	mux.HandleFunc("PUT "+base+"/{name}", h.putTopic)
	mux.HandleFunc("GET "+base+"/{name}", h.getTopic)
	mux.HandleFunc("PUT "+base+"/{topic}/providers/Microsoft.EventGrid/eventSubscriptions/{name}", h.putSub)
	mux.HandleFunc("POST /eventgrid/{topic}/api/events", h.publish)
}

func (h *Handler) putTopic(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, "Microsoft.EventGrid/topics/write") {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	location := "eastus"
	var body struct {
		Location string `json:"location"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if body.Location != "" {
		location = body.Location
	}
	if err := h.Store.UpsertEventGridTopic(sub, rg, name, location); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":   "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.EventGrid/topics/" + name,
		"name": name, "type": "Microsoft.EventGrid/topics", "location": location,
		"properties": map[string]any{"provisioningState": "Succeeded"},
	})
}

func (h *Handler) getTopic(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, "Microsoft.EventGrid/topics/read") {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	_, _, location, ok, err := h.Store.GetEventGridTopicByName(name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "topic not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":   "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.EventGrid/topics/" + name,
		"name": name, "type": "Microsoft.EventGrid/topics", "location": location,
		"properties": map[string]any{"provisioningState": "Succeeded"},
	})
}

func (h *Handler) putSub(w http.ResponseWriter, r *http.Request) {
	if !h.require(w, r, "Microsoft.EventGrid/eventSubscriptions/write") {
		return
	}
	topic, name := r.PathValue("topic"), r.PathValue("name")
	var body struct {
		Properties struct {
			Destination struct {
				EndpointType string `json:"endpointType"`
				Properties   struct {
					EndpointURL string `json:"endpointUrl"`
				} `json:"properties"`
			} `json:"destination"`
			Filter json.RawMessage `json:"filter"`
		} `json:"properties"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil {
		azerrors.BadRequest(w, "invalid subscription body")
		return
	}
	dest := body.Properties.Destination.Properties.EndpointURL
	if dest != "" {
		if err := handshakeWebhook(dest, ""); err != nil {
			azerrors.BadRequest(w, "subscription validation failed: "+err.Error())
			return
		}
	}
	filterJSON, err := filterJSONFromBody(body.Properties.Filter)
	if err != nil {
		azerrors.BadRequest(w, err.Error())
		return
	}
	if err := h.Store.UpsertEventGridSubscription(topic, name, dest, filterJSON); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	h.deliverHeldEvents(topic, filterJSON, dest)
	writeJSON(w, http.StatusOK, map[string]any{
		"name": name, "type": "Microsoft.EventGrid/eventSubscriptions",
		"properties": map[string]any{"provisioningState": "Succeeded"},
	})
}

func (h *Handler) publish(w http.ResponseWriter, r *http.Request) {
	topic := r.PathValue("topic")
	sub, rg, _, exists, err := h.Store.GetEventGridTopicByName(topic)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	scope := "/subscriptions/" + config.DefaultSubscriptionID +
		"/providers/Microsoft.EventGrid/topics/" + topic
	if exists {
		scope = "/subscriptions/" + sub + "/resourceGroups/" + rg +
			"/providers/Microsoft.EventGrid/topics/" + topic
	}
	if _, ok := azauth.RequireDataPlaneBearer(w, r, h.Auth, h.Authz, authn.Principal.AllowsEventGrid,
		"Microsoft.EventGrid/topics/send/action", scope); !ok {
		return
	}
	if !exists {
		azerrors.NotFound(w, "topic not found")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		azerrors.BadRequest(w, err.Error())
		return
	}
	subs, err := h.Store.ListEventGridSubscriptions(topic)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	delivered := false
	for _, sub := range subs {
		body, ok := subscriptionDelivery(raw, sub.FilterJSON)
		if !ok {
			continue
		}
		if sub.DestinationURL == "" {
			continue
		}
		if err := httpegress.Allowed(sub.DestinationURL); err != nil {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, sub.DestinationURL, bytes.NewReader(body))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		client := httpegress.Client(5 * time.Second)
		res, err := client.Do(req)
		if err == nil {
			res.Body.Close()
			delivered = true
		}
	}
	_ = h.Store.InsertEventGridEvent(topic, string(raw), delivered)
	writeJSON(w, http.StatusOK, map[string]any{"delivered": delivered})
}

// deliverHeldEvents posts the stored batch when the subscription filter matches.
// A miss is silent. Delivery uses the same egress check as an ordinary publish.
func (h *Handler) deliverHeldEvents(topic, filterJSON, dest string) {
	if h == nil || h.Store == nil || strings.TrimSpace(dest) == "" {
		return
	}
	raw, ok, err := h.Store.GetHeldEventGridEvents(topic)
	if err != nil || !ok {
		return
	}
	body, match := subscriptionDelivery([]byte(raw), filterJSON)
	if !match {
		return
	}
	if err := httpegress.Allowed(dest); err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, dest, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := httpegress.Client(5 * time.Second).Do(req)
	if err != nil {
		return
	}
	res.Body.Close()
	_ = h.Store.InsertEventGridEvent(topic, string(body), true)
}

func (h *Handler) require(w http.ResponseWriter, r *http.Request, action string) bool {
	scope := "/subscriptions/" + r.PathValue("sub") + "/resourceGroups/" + r.PathValue("rg")
	_, ok := azauth.RequireARMBearer(w, r, h.Auth, h.Authz, action, scope)
	return ok
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
