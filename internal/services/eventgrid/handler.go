package eventgrid

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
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

var eventGridAPIVersionPattern = regexp.MustCompile(`^20(1[7-9]|2[0-9])-\d{2}-\d{2}(-preview)?$`)

// Register mounts routes.
func (h *Handler) Register(mux *http.ServeMux) {
	base := "/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.EventGrid"
	subBase := "/subscriptions/{sub}/providers/Microsoft.EventGrid"

	mux.HandleFunc("GET "+base+"/topics", h.listTopics)
	mux.HandleFunc("GET "+subBase+"/topics", h.listTopics)
	mux.HandleFunc("PUT "+base+"/topics/{name}", h.putTopic)
	mux.HandleFunc("GET "+base+"/topics/{name}", h.getTopic)
	mux.HandleFunc("PATCH "+base+"/topics/{name}", h.patchTopic)
	mux.HandleFunc("DELETE "+base+"/topics/{name}", h.deleteTopic)
	mux.HandleFunc("POST "+base+"/topics/{name}/listKeys", h.listTopicKeys)

	// Topic-scoped event subscriptions. Azure CLI and the generated SDK use
	// the extension-resource path with a second providers/Microsoft.EventGrid
	// segment; the shorter path is the canonical REST shape used by clients
	// that address eventSubscriptions directly under the topic.
	for _, prefix := range []string{
		base + "/topics/{topic}/providers/Microsoft.EventGrid/eventSubscriptions",
		base + "/topics/{topic}/eventSubscriptions",
	} {
		mux.HandleFunc("GET "+prefix, h.listTopicSubscriptions)
		mux.HandleFunc("PUT "+prefix+"/{name}", h.putSubscription)
		mux.HandleFunc("PATCH "+prefix+"/{name}", h.patchSubscription)
		mux.HandleFunc("GET "+prefix+"/{name}", h.getSubscription)
		mux.HandleFunc("DELETE "+prefix+"/{name}", h.deleteSubscription)
	}

	// Resource-group and subscription-scoped event subscription collections.
	for _, prefix := range []string{
		base + "/eventSubscriptions",
	} {
		mux.HandleFunc("GET "+prefix, h.listResourceGroupSubscriptions)
		mux.HandleFunc("PUT "+prefix+"/{name}", h.putSubscription)
		mux.HandleFunc("PATCH "+prefix+"/{name}", h.patchSubscription)
		mux.HandleFunc("GET "+prefix+"/{name}", h.getSubscription)
		mux.HandleFunc("DELETE "+prefix+"/{name}", h.deleteSubscription)
	}
	mux.HandleFunc("GET "+subBase+"/eventSubscriptions", h.listSubscriptionSubscriptions)
	mux.HandleFunc("PUT "+subBase+"/eventSubscriptions/{name}", h.putSubscription)
	mux.HandleFunc("PATCH "+subBase+"/eventSubscriptions/{name}", h.patchSubscription)
	mux.HandleFunc("GET "+subBase+"/eventSubscriptions/{name}", h.getSubscription)
	mux.HandleFunc("DELETE "+subBase+"/eventSubscriptions/{name}", h.deleteSubscription)

	// The CLI routes resource-group and subscription source resources through
	// Event Grid's topicTypes extension paths, e.g.
	// .../resourceGroups/{rg}/providers/Microsoft.EventGrid/topicTypes/Microsoft.Resources.ResourceGroups/eventSubscriptions.
	rgTypeBase := base + "/topicTypes/{topicType}/eventSubscriptions"
	mux.HandleFunc("GET "+rgTypeBase, h.listResourceGroupSubscriptions)
	mux.HandleFunc("PUT "+rgTypeBase+"/{name}", h.putSubscription)
	mux.HandleFunc("PATCH "+rgTypeBase+"/{name}", h.patchSubscription)
	mux.HandleFunc("GET "+rgTypeBase+"/{name}", h.getSubscription)
	mux.HandleFunc("DELETE "+rgTypeBase+"/{name}", h.deleteSubscription)
	subTypeBase := subBase + "/topicTypes/{topicType}/eventSubscriptions"
	mux.HandleFunc("GET "+subTypeBase, h.listSubscriptionSubscriptions)
	mux.HandleFunc("PUT "+subTypeBase+"/{name}", h.putSubscription)
	mux.HandleFunc("PATCH "+subTypeBase+"/{name}", h.patchSubscription)
	mux.HandleFunc("GET "+subTypeBase+"/{name}", h.getSubscription)
	mux.HandleFunc("DELETE "+subTypeBase+"/{name}", h.deleteSubscription)

	mux.HandleFunc("POST /eventgrid/{topic}/api/events", h.publish)
}

func checkAPIVersion(w http.ResponseWriter, r *http.Request) bool {
	if r.URL == nil {
		return true
	}
	values, present := r.URL.Query()["api-version"]
	if !present {
		return true
	}
	version := ""
	if len(values) > 0 {
		version = strings.TrimSpace(values[0])
	}
	if version == "" || !eventGridAPIVersionPattern.MatchString(version) {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidApiVersionParameter",
			"The api-version '"+version+"' is invalid. The supported versions are 2018-01-01 through current preview releases.")
		return false
	}
	return true
}

func (h *Handler) putTopic(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	if !h.require(w, r, "Microsoft.EventGrid/topics/write", topicScope(sub, rg, name)) {
		return
	}
	body, ok := readJSONObject(w, r, "invalid topic body")
	if !ok {
		return
	}
	location := strings.TrimSpace(asString(body["location"]))
	if location == "" {
		azerrors.WriteARM(w, http.StatusBadRequest, "LocationRequired", "location is required")
		return
	}
	props, ok := optionalObject(w, body["properties"], "properties")
	if !ok {
		return
	}
	if err := validateTopicProperties(props); err != nil {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequest", err.Error())
		return
	}
	tags, ok := optionalStringMap(w, body["tags"], "tags")
	if !ok {
		return
	}
	sku, ok := optionalObject(w, body["sku"], "sku")
	if !ok {
		return
	}
	if len(sku) == 0 {
		sku = map[string]any{"name": "Basic"}
	}
	propsJSON, _ := json.Marshal(props)
	skuJSON, _ := json.Marshal(sku)
	tagsJSON, _ := json.Marshal(tags)
	if err := h.Store.UpsertEventGridTopic(sub, rg, name, location); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if err := h.Store.UpsertEventGridTopicMeta(sub, rg, name, string(propsJSON), string(skuJSON), string(tagsJSON)); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	row, _, err := h.Store.GetEventGridTopicInScope(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	// The Event Grid management SDK polls create_or_update expecting 201.
	writeJSON(w, http.StatusCreated, topicJSON(row))
}

func (h *Handler) getTopic(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	if !h.require(w, r, "Microsoft.EventGrid/topics/read", topicScope(sub, rg, name)) {
		return
	}
	row, ok, err := h.Store.GetEventGridTopicInScope(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		topicNotFound(w, sub, rg, name)
		return
	}
	writeJSON(w, http.StatusOK, topicJSON(row))
}

func (h *Handler) patchTopic(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	if !h.require(w, r, "Microsoft.EventGrid/topics/write", topicScope(sub, rg, name)) {
		return
	}
	row, ok, err := h.Store.GetEventGridTopicInScope(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		topicNotFound(w, sub, rg, name)
		return
	}
	body, ok := readJSONObject(w, r, "invalid topic body")
	if !ok {
		return
	}
	if loc := strings.TrimSpace(asString(body["location"])); loc != "" {
		row.Location = loc
	}
	if rawProps, present := body["properties"]; present {
		patchProps, ok := optionalObject(w, rawProps, "properties")
		if !ok {
			return
		}
		merged := decodeObject(row.PropertiesJSON)
		for k, v := range patchProps {
			merged[k] = v
		}
		if err := validateTopicProperties(merged); err != nil {
			azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequest", err.Error())
			return
		}
		b, _ := json.Marshal(merged)
		row.PropertiesJSON = string(b)
	}
	if rawTags, present := body["tags"]; present {
		tags, ok := optionalStringMap(w, rawTags, "tags")
		if !ok {
			return
		}
		b, _ := json.Marshal(tags)
		row.TagsJSON = string(b)
	}
	if rawSku, present := body["sku"]; present {
		sku, ok := optionalObject(w, rawSku, "sku")
		if !ok {
			return
		}
		b, _ := json.Marshal(sku)
		row.SkuJSON = string(b)
	}
	if err := h.Store.UpsertEventGridTopic(sub, rg, name, row.Location); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if err := h.Store.UpsertEventGridTopicMeta(sub, rg, name, row.PropertiesJSON, row.SkuJSON, row.TagsJSON); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	updated, _, err := h.Store.GetEventGridTopicInScope(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, topicJSON(updated))
}

func (h *Handler) deleteTopic(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	if !h.require(w, r, "Microsoft.EventGrid/topics/delete", topicScope(sub, rg, name)) {
		return
	}
	found, err := h.Store.DeleteEventGridTopic(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		topicNotFound(w, sub, rg, name)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listTopics(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	sub, rg := r.PathValue("sub"), r.PathValue("rg")
	scope := "/subscriptions/" + sub
	if rg != "" {
		scope = "/subscriptions/" + sub + "/resourceGroups/" + rg
	}
	if !h.require(w, r, "Microsoft.EventGrid/topics/read", scope) {
		return
	}
	rows, err := h.Store.ListEventGridTopics(sub, rg)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	value := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		value = append(value, topicJSON(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (h *Handler) putSubscription(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	source, ok := h.subscriptionSource(w, r)
	if !ok {
		return
	}
	if !h.require(w, r, "Microsoft.EventGrid/eventSubscriptions/write", source.scope) {
		return
	}
	if !h.verifyTopicForSource(w, &source) {
		return
	}
	body, ok := readJSONObject(w, r, "invalid subscription body")
	if !ok {
		return
	}
	existing, existed, err := h.Store.GetEventGridSubscriptionMeta(source.scope, source.name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	meta, destChanged, err := buildSubscriptionMeta(body, existing, existed, false)
	if err != nil {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequest", err.Error())
		return
	}
	meta.SourceScope = source.scope
	meta.Name = source.name
	meta.Topic = source.topic
	meta.SubscriptionID = source.sub
	meta.ResourceGroup = source.rg
	if existed {
		meta.SourceScope = existing.SourceScope
		meta.Name = existing.Name
		meta.Topic = existing.Topic
		meta.SubscriptionID = existing.SubscriptionID
		meta.ResourceGroup = existing.ResourceGroup
	}
	if !existed || destChanged {
		if err := handshakeWebhook(meta.DestinationURL, ""); err != nil {
			azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequest", "subscription validation failed: "+err.Error())
			return
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if existed {
		meta.CreatedAt = existing.CreatedAt
	}
	if meta.CreatedAt == "" {
		meta.CreatedAt = now
	}
	meta.UpdatedAt = now
	if err := h.Store.UpsertEventGridSubscriptionMeta(meta); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if source.topic != "" {
		h.deliverHeldEvents(source.topic, meta.FilterJSON, meta.DestinationURL)
	}
	code := http.StatusCreated
	if existed {
		code = http.StatusOK
	}
	writeJSON(w, code, subscriptionJSON(meta))
}

func (h *Handler) patchSubscription(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	source, ok := h.subscriptionSource(w, r)
	if !ok {
		return
	}
	if !h.require(w, r, "Microsoft.EventGrid/eventSubscriptions/write", source.scope) {
		return
	}
	if !h.verifyTopicForSource(w, &source) {
		return
	}
	existing, existed, err := h.Store.GetEventGridSubscriptionMeta(source.scope, source.name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !existed {
		azerrors.WriteARM(w, http.StatusNotFound, "ResourceNotFound", "Event subscription not found.")
		return
	}
	body, ok := readJSONObject(w, r, "invalid subscription body")
	if !ok {
		return
	}
	meta, destChanged, err := buildSubscriptionMeta(body, existing, true, true)
	if err != nil {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequest", err.Error())
		return
	}
	if destChanged {
		if err := handshakeWebhook(meta.DestinationURL, ""); err != nil {
			azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequest", "subscription validation failed: "+err.Error())
			return
		}
	}
	meta.SourceScope = existing.SourceScope
	meta.Name = existing.Name
	meta.Topic = existing.Topic
	meta.SubscriptionID = existing.SubscriptionID
	meta.ResourceGroup = existing.ResourceGroup
	meta.CreatedAt = existing.CreatedAt
	meta.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if meta.CreatedAt == "" {
		meta.CreatedAt = meta.UpdatedAt
	}
	if err := h.Store.UpsertEventGridSubscriptionMeta(meta); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	// Event Grid's update subscription LRO contract responds 201, matching the
	// generated management SDK's initial-status validation.
	writeJSON(w, http.StatusCreated, subscriptionJSON(meta))
}

func (h *Handler) getSubscription(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	source, ok := h.subscriptionSource(w, r)
	if !ok {
		return
	}
	if !h.require(w, r, "Microsoft.EventGrid/eventSubscriptions/read", source.scope) {
		return
	}
	if !h.verifyTopicForSource(w, &source) {
		return
	}
	meta, found, err := h.Store.GetEventGridSubscriptionMeta(source.scope, source.name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		azerrors.WriteARM(w, http.StatusNotFound, "ResourceNotFound", "Event subscription not found.")
		return
	}
	writeJSON(w, http.StatusOK, subscriptionJSON(meta))
}

func (h *Handler) deleteSubscription(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	source, ok := h.subscriptionSource(w, r)
	if !ok {
		return
	}
	if !h.require(w, r, "Microsoft.EventGrid/eventSubscriptions/delete", source.scope) {
		return
	}
	if !h.verifyTopicForSource(w, &source) {
		return
	}
	found, err := h.Store.DeleteEventGridSubscriptionMeta(source.scope, source.name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		azerrors.WriteARM(w, http.StatusNotFound, "ResourceNotFound", "Event subscription not found.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listTopicSubscriptions(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	sub, rg, topic := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("topic")
	scope := topicScope(sub, rg, topic)
	if !h.require(w, r, "Microsoft.EventGrid/eventSubscriptions/read", scope) {
		return
	}
	row, exists, err := h.Store.GetEventGridTopicInScope(sub, rg, topic)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !exists {
		topicNotFound(w, sub, rg, topic)
		return
	}
	scope = topicScope(row.SubscriptionID, row.ResourceGroup, row.Name)
	rows, err := h.Store.ListEventGridSubscriptionsBySource(scope)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	h.writeSubscriptionList(w, rows)
}

func (h *Handler) listResourceGroupSubscriptions(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	sub, rg := r.PathValue("sub"), r.PathValue("rg")
	scope := "/subscriptions/" + sub + "/resourceGroups/" + rg
	if !h.require(w, r, "Microsoft.EventGrid/eventSubscriptions/read", scope) {
		return
	}
	rows, err := h.Store.ListEventGridSubscriptionsInResourceGroup(sub, rg)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	h.writeSubscriptionList(w, rows)
}

func (h *Handler) listSubscriptionSubscriptions(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	sub := r.PathValue("sub")
	scope := "/subscriptions/" + sub
	if !h.require(w, r, "Microsoft.EventGrid/eventSubscriptions/read", scope) {
		return
	}
	rows, err := h.Store.ListEventGridSubscriptionsInSubscription(sub)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	h.writeSubscriptionList(w, rows)
}

func (h *Handler) writeSubscriptionList(w http.ResponseWriter, rows []store.EventGridSubscriptionMeta) {
	value := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		value = append(value, subscriptionJSON(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

type subscriptionSourceInfo struct {
	scope string
	sub   string
	rg    string
	topic string
	name  string
}

func (h *Handler) subscriptionSource(w http.ResponseWriter, r *http.Request) (subscriptionSourceInfo, bool) {
	info := subscriptionSourceInfo{
		sub:   r.PathValue("sub"),
		rg:    r.PathValue("rg"),
		topic: r.PathValue("topic"),
		name:  r.PathValue("name"),
	}
	if info.sub == "" || info.name == "" {
		azerrors.BadRequest(w, "subscription scope and name are required")
		return subscriptionSourceInfo{}, false
	}
	if info.topic != "" {
		if info.rg == "" {
			azerrors.BadRequest(w, "resource group is required for topic subscriptions")
			return subscriptionSourceInfo{}, false
		}
		info.scope = topicScope(info.sub, info.rg, info.topic)
	} else if info.rg != "" {
		info.scope = "/subscriptions/" + info.sub + "/resourceGroups/" + info.rg
	} else {
		info.scope = "/subscriptions/" + info.sub
	}
	return info, true
}

func (h *Handler) verifyTopicForSource(w http.ResponseWriter, source *subscriptionSourceInfo) bool {
	if source.topic == "" {
		return true
	}
	row, exists, err := h.Store.GetEventGridTopicInScope(source.sub, source.rg, source.topic)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	}
	if !exists {
		topicNotFound(w, source.sub, source.rg, source.topic)
		return false
	}
	source.sub = row.SubscriptionID
	source.rg = row.ResourceGroup
	source.topic = row.Name
	source.scope = topicScope(row.SubscriptionID, row.ResourceGroup, row.Name)
	return true
}

func (h *Handler) listTopicKeys(w http.ResponseWriter, r *http.Request) {
	if !checkAPIVersion(w, r) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	if !h.require(w, r, "Microsoft.EventGrid/topics/listKeys/action", topicScope(sub, rg, name)) {
		return
	}
	row, ok, err := h.Store.GetEventGridTopicInScope(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		topicNotFound(w, sub, rg, name)
		return
	}
	key1, key2 := h.Store.EventGridTopicKeys(row.SubscriptionID, row.ResourceGroup, row.Name)
	writeJSON(w, http.StatusOK, map[string]any{"key1": key1, "key2": key2})
}

func buildSubscriptionMeta(body map[string]any, existing store.EventGridSubscriptionMeta, existed, patch bool) (store.EventGridSubscriptionMeta, bool, error) {
	rawProps, hasProps := body["properties"]
	if !hasProps && patch {
		// EventSubscriptionUpdateParameters PATCH bodies are flat: destination,
		// filter, labels, retryPolicy, expirationTimeUtc are top-level fields.
		rawProps = body
		hasProps = true
	}
	if !hasProps {
		return store.EventGridSubscriptionMeta{}, false, errString("properties is required")
	}
	props, ok := rawProps.(map[string]any)
	if !ok || props == nil {
		return store.EventGridSubscriptionMeta{}, false, errString("properties must be an object")
	}
	if !patch && len(props) == 0 {
		return store.EventGridSubscriptionMeta{}, false, errString("properties.destination is required")
	}
	meta := existing
	destChanged := false
	if !existed {
		meta = store.EventGridSubscriptionMeta{
			EndpointType:        "WebHook",
			FilterJSON:          "{}",
			EventDeliverySchema: "EventGridSchema",
			LabelsJSON:          "[]",
			ProvisioningState:   "Succeeded",
		}
	}
	if rawDest, present := props["destination"]; present {
		dest, ok := rawDest.(map[string]any)
		if !ok || dest == nil {
			return meta, false, errString("properties.destination must be an object")
		}
		epType := strings.TrimSpace(asString(dest["endpointType"]))
		if epType == "" {
			return meta, false, errString("properties.destination.endpointType is required")
		}
		if !strings.EqualFold(epType, "WebHook") {
			return meta, false, errString("properties.destination.endpointType '" + epType + "' is not supported; only WebHook is supported")
		}
		epProps, ok := dest["properties"].(map[string]any)
		if !ok || epProps == nil {
			return meta, false, errString("properties.destination.properties is required")
		}
		endpointURL := strings.TrimSpace(asString(epProps["endpointUrl"]))
		if endpointURL == "" {
			return meta, false, errString("properties.destination.properties.endpointUrl is required")
		}
		u, err := url.Parse(endpointURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return meta, false, errString("properties.destination.properties.endpointUrl must be an http or https URL")
		}
		if !existed || meta.EndpointType != "WebHook" || meta.DestinationURL != endpointURL {
			destChanged = true
		}
		meta.EndpointType = "WebHook"
		meta.DestinationURL = endpointURL
	} else if !existed {
		return meta, false, errString("properties.destination is required")
	}
	if rawFilter, present := props["filter"]; present {
		b, _ := json.Marshal(rawFilter)
		filterJSON, err := filterJSONFromBody(b)
		if err != nil {
			return meta, false, err
		}
		meta.FilterJSON = filterJSON
	}
	if rawLabels, present := props["labels"]; present {
		labels, ok := stringSlice(rawLabels)
		if !ok {
			return meta, false, errString("properties.labels must be an array of strings")
		}
		b, _ := json.Marshal(labels)
		meta.LabelsJSON = string(b)
	}
	if rawSchema, present := props["eventDeliverySchema"]; present {
		schema := strings.TrimSpace(asString(rawSchema))
		switch schema {
		case "EventGridSchema", "CustomInputSchema", "CloudEventSchemaV1_0":
			meta.EventDeliverySchema = schema
		default:
			return meta, false, errString("properties.eventDeliverySchema is invalid")
		}
	}
	if rawRetry, present := props["retryPolicy"]; present {
		if rawRetry == nil {
			meta.RetryPolicyJSON = ""
		} else {
			retry, ok := rawRetry.(map[string]any)
			if !ok {
				return meta, false, errString("properties.retryPolicy must be an object")
			}
			b, _ := json.Marshal(retry)
			meta.RetryPolicyJSON = string(b)
		}
	}
	if rawExp, present := props["expirationTimeUtc"]; present {
		if rawExp == nil {
			meta.ExpirationTimeUTC = ""
		} else {
			exp := strings.TrimSpace(asString(rawExp))
			if exp != "" {
				if _, err := time.Parse(time.RFC3339, exp); err != nil {
					return meta, false, errString("properties.expirationTimeUtc must be an RFC3339 timestamp")
				}
			}
			meta.ExpirationTimeUTC = exp
		}
	}
	return meta, destChanged, nil
}

type errString string

func (e errString) Error() string { return string(e) }

func topicJSON(row store.EventGridTopicMeta) map[string]any {
	props := decodeObject(row.PropertiesJSON)
	if len(props) == 0 {
		props = map[string]any{}
	}
	if _, ok := props["provisioningState"]; !ok {
		props["provisioningState"] = "Succeeded"
	}
	if _, ok := props["inputSchema"]; !ok {
		props["inputSchema"] = "EventGridSchema"
	}
	if _, ok := props["publicNetworkAccess"]; !ok {
		props["publicNetworkAccess"] = "Enabled"
	}
	if _, ok := props["disableLocalAuth"]; !ok {
		props["disableLocalAuth"] = false
	}
	if _, ok := props["inboundIpRules"]; !ok {
		props["inboundIpRules"] = []any{}
	}
	if _, ok := props["endpoint"]; !ok {
		loc := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(row.Location), " ", ""))
		if loc == "" {
			loc = "eastus"
		}
		props["endpoint"] = "https://" + row.Name + "." + loc + "-1.eventgrid.azure.net/api/events"
	}
	sku := decodeObject(row.SkuJSON)
	if len(sku) == 0 {
		sku = map[string]any{"name": "Basic"}
	}
	tags := map[string]string{}
	if row.TagsJSON != "" && row.TagsJSON != "{}" {
		_ = json.Unmarshal([]byte(row.TagsJSON), &tags)
	}
	id := "/subscriptions/" + row.SubscriptionID + "/resourceGroups/" + row.ResourceGroup +
		"/providers/Microsoft.EventGrid/topics/" + row.Name
	return map[string]any{
		"id":         id,
		"name":       row.Name,
		"type":       "Microsoft.EventGrid/topics",
		"location":   row.Location,
		"tags":       tags,
		"sku":        sku,
		"kind":       "Azure",
		"identity":   map[string]any{"type": "None"},
		"properties": props,
	}
}

func subscriptionJSON(m store.EventGridSubscriptionMeta) map[string]any {
	filter := decodeObject(m.FilterJSON)
	if filter == nil {
		filter = map[string]any{}
	}
	if _, ok := filter["isSubjectCaseSensitive"]; !ok {
		filter["isSubjectCaseSensitive"] = false
	}
	labels := []string{}
	if m.LabelsJSON != "" && m.LabelsJSON != "[]" {
		_ = json.Unmarshal([]byte(m.LabelsJSON), &labels)
	}
	retry := map[string]any{"maxDeliveryAttempts": float64(30), "eventTimeToLiveInMinutes": float64(1440)}
	if m.RetryPolicyJSON != "" {
		if parsed := decodeObject(m.RetryPolicyJSON); len(parsed) > 0 {
			retry = parsed
		}
	}
	props := map[string]any{
		"destination": map[string]any{
			"endpointType": m.EndpointType,
			"properties":   map[string]any{"endpointUrl": m.DestinationURL},
		},
		"filter":              filter,
		"labels":              labels,
		"eventDeliverySchema": m.EventDeliverySchema,
		"retryPolicy":         retry,
		"provisioningState":   m.ProvisioningState,
	}
	if m.ExpirationTimeUTC != "" {
		props["expirationTimeUtc"] = m.ExpirationTimeUTC
	} else {
		props["expirationTimeUtc"] = nil
	}
	if m.Topic != "" {
		props["topic"] = "/subscriptions/" + m.SubscriptionID + "/resourceGroups/" + m.ResourceGroup +
			"/providers/Microsoft.EventGrid/topics/" + m.Topic
	} else if m.SourceScope != "" {
		props["topic"] = m.SourceScope
	}
	return map[string]any{
		// Topic-scoped event subscriptions are ARM extension resources, so the
		// real resource ID carries a second providers/Microsoft.EventGrid segment
		// beneath the topic. Resource-group and subscription-scoped subscriptions
		// keep the standard single-provider shape through SourceScope.
		"id":         strings.TrimRight(m.SourceScope, "/") + "/providers/Microsoft.EventGrid/eventSubscriptions/" + m.Name,
		"name":       m.Name,
		"type":       "Microsoft.EventGrid/eventSubscriptions",
		"properties": props,
	}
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
		scope = topicScope(sub, rg, topic)
	}
	if key := strings.TrimSpace(r.Header.Get("aeg-sas-key")); key != "" {
		if !exists {
			azerrors.WriteARM(w, http.StatusNotFound, "ResourceNotFound", "Topic not found.")
			return
		}
		row, ok, err := h.Store.GetEventGridTopicInScope(sub, rg, topic)
		if err != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if !ok {
			azerrors.WriteARM(w, http.StatusNotFound, "ResourceNotFound", "Topic not found.")
			return
		}
		if topicLocalAuthDisabled(row) {
			azerrors.WriteARM(w, http.StatusUnauthorized, "AuthenticationFailed", "Local authentication is disabled for this topic.")
			return
		}
		key1, key2 := h.Store.EventGridTopicKeys(row.SubscriptionID, row.ResourceGroup, row.Name)
		valid1 := subtle.ConstantTimeCompare([]byte(key), []byte(key1)) == 1
		valid2 := subtle.ConstantTimeCompare([]byte(key), []byte(key2)) == 1
		if !valid1 && !valid2 {
			azerrors.WriteARM(w, http.StatusUnauthorized, "AuthenticationFailed", "Invalid access key.")
			return
		}
	} else {
		if _, ok := azauth.RequireDataPlaneBearer(w, r, h.Auth, h.Authz, authn.Principal.AllowsEventGrid,
			"Microsoft.EventGrid/topics/events/send/action", scope); !ok {
			return
		}
		if !exists {
			azerrors.WriteARM(w, http.StatusNotFound, "ResourceNotFound", "Topic not found.")
			return
		}
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		azerrors.BadRequest(w, err.Error())
		return
	}
	subs, err := h.Store.ListEventGridDeliverySubscriptions(sub, rg, topic)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	delivered := false
	for _, subRow := range subs {
		body, ok := subscriptionDelivery(raw, subRow.FilterJSON)
		if !ok {
			continue
		}
		if strings.TrimSpace(subRow.DestinationURL) == "" {
			continue
		}
		if err := httpegress.Allowed(subRow.DestinationURL); err != nil {
			continue
		}
		req, err := http.NewRequest(http.MethodPost, subRow.DestinationURL, bytes.NewReader(body))
		if err != nil {
			continue
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("aeg-event-type", "Notification")
		client := httpegress.Client(5 * time.Second)
		res, err := client.Do(req)
		if err == nil {
			res.Body.Close()
			if res.StatusCode >= 200 && res.StatusCode < 300 {
				delivered = true
			}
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
	req.Header.Set("aeg-event-type", "Notification")
	res, err := httpegress.Client(5 * time.Second).Do(req)
	if err != nil {
		return
	}
	res.Body.Close()
	_ = h.Store.InsertEventGridEvent(topic, string(body), true)
}

func (h *Handler) require(w http.ResponseWriter, r *http.Request, action, scope string) bool {
	_, ok := azauth.RequireARMBearer(w, r, h.Auth, h.Authz, action, scope)
	return ok
}

func topicLocalAuthDisabled(row store.EventGridTopicMeta) bool {
	props := decodeObject(row.PropertiesJSON)
	if props == nil {
		return false
	}
	disabled, _ := props["disableLocalAuth"].(bool)
	return disabled
}

func topicScope(sub, rg, name string) string {
	return "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.EventGrid/topics/" + name
}

func topicNotFound(w http.ResponseWriter, sub, rg, name string) {
	msg := "The Resource 'Microsoft.EventGrid/topics/" + name + "' under resource group '" + rg + "' was not found."
	_ = sub
	azerrors.WriteARM(w, http.StatusNotFound, "ResourceNotFound", msg)
}

func readJSONObject(w http.ResponseWriter, r *http.Request, errMsg string) (map[string]any, bool) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequest", errMsg)
		return nil, false
	}
	var obj map[string]any
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequest", errMsg)
		return nil, false
	}
	return obj, true
}

func optionalObject(w http.ResponseWriter, raw any, field string) (map[string]any, bool) {
	if raw == nil {
		return map[string]any{}, true
	}
	obj, ok := raw.(map[string]any)
	if !ok || obj == nil {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequest", field+" must be an object")
		return nil, false
	}
	return obj, true
}

func optionalStringMap(w http.ResponseWriter, raw any, field string) (map[string]string, bool) {
	if raw == nil {
		return map[string]string{}, true
	}
	obj, ok := raw.(map[string]any)
	if !ok || obj == nil {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequest", field+" must be an object")
		return nil, false
	}
	out := make(map[string]string, len(obj))
	for k, v := range obj {
		s, ok := v.(string)
		if !ok {
			azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequest", field+" values must be strings")
			return nil, false
		}
		out[k] = s
	}
	return out, true
}

func validateTopicProperties(props map[string]any) error {
	if props == nil {
		return nil
	}
	if raw, present := props["inputSchema"]; present && raw != nil {
		s := strings.TrimSpace(asString(raw))
		switch s {
		case "EventGridSchema", "CustomEventSchema", "CloudEventSchemaV1_0":
		default:
			return errString("properties.inputSchema is invalid")
		}
	}
	if raw, present := props["disableLocalAuth"]; present && raw != nil {
		if _, ok := raw.(bool); !ok {
			return errString("properties.disableLocalAuth must be a boolean")
		}
	}
	if raw, present := props["publicNetworkAccess"]; present && raw != nil {
		s := strings.TrimSpace(asString(raw))
		switch s {
		case "Enabled", "Disabled":
		default:
			return errString("properties.publicNetworkAccess must be Enabled or Disabled")
		}
	}
	return nil
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func stringSlice(v any) ([]string, bool) {
	if v == nil {
		return []string{}, true
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

func decodeObject(raw string) map[string]any {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	return out
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
