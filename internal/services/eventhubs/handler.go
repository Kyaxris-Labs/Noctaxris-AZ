package eventhubs

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/amqp"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/azauth"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

// Handler serves Event Hubs ARM, management, and legacy root-only seed routes.
type Handler struct {
	Store           *store.Store
	Auth            *authn.Authenticator
	Authz           *authz.Evaluator
	AMQPListenAddr  string
	AMQPSListenAddr string
}

// Register mounts routes.
func (h *Handler) Register(mux *http.ServeMux) {
	base := "/subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.EventHub/namespaces"
	mux.HandleFunc("GET /subscriptions/{sub}/providers/Microsoft.EventHub/namespaces", h.listNamespaces)
	mux.HandleFunc("GET "+base, h.listNamespacesInRG)
	mux.HandleFunc("PUT "+base+"/{name}", h.putNS)
	mux.HandleFunc("PATCH "+base+"/{name}", h.patchNS)
	mux.HandleFunc("GET "+base+"/{name}", h.getNS)
	mux.HandleFunc("DELETE "+base+"/{name}", h.deleteNS)
	mux.HandleFunc("GET "+base+"/{name}/connectionString", h.connectionString)

	mux.HandleFunc("GET "+base+"/{ns}/eventhubs", h.listHubs)
	mux.HandleFunc("PUT "+base+"/{ns}/eventhubs/{hub}", h.putHub)
	mux.HandleFunc("PATCH "+base+"/{ns}/eventhubs/{hub}", h.patchHub)
	mux.HandleFunc("GET "+base+"/{ns}/eventhubs/{hub}", h.getHub)
	mux.HandleFunc("DELETE "+base+"/{ns}/eventhubs/{hub}", h.deleteHub)

	mux.HandleFunc("GET "+base+"/{ns}/eventhubs/{hub}/consumergroups", h.listCG)
	mux.HandleFunc("PUT "+base+"/{ns}/eventhubs/{hub}/consumergroups/{cg}", h.putCG)
	mux.HandleFunc("GET "+base+"/{ns}/eventhubs/{hub}/consumergroups/{cg}", h.getCG)
	mux.HandleFunc("DELETE "+base+"/{ns}/eventhubs/{hub}/consumergroups/{cg}", h.deleteCG)

	// Namespace authorization rules
	mux.HandleFunc("GET "+base+"/{ns}/authorizationRules", h.listNamespaceRules)
	mux.HandleFunc("PUT "+base+"/{ns}/authorizationRules/{rule}", h.putNamespaceRule)
	mux.HandleFunc("GET "+base+"/{ns}/authorizationRules/{rule}", h.getNamespaceRule)
	mux.HandleFunc("DELETE "+base+"/{ns}/authorizationRules/{rule}", h.deleteNamespaceRule)
	mux.HandleFunc("POST "+base+"/{ns}/authorizationRules/{rule}/listKeys", h.listNamespaceRuleKeys)
	mux.HandleFunc("POST "+base+"/{ns}/authorizationRules/{rule}/regenerateKeys", h.regenerateNamespaceRuleKey)

	// Hub authorization rules
	mux.HandleFunc("GET "+base+"/{ns}/eventhubs/{hub}/authorizationRules", h.listHubRules)
	mux.HandleFunc("PUT "+base+"/{ns}/eventhubs/{hub}/authorizationRules/{rule}", h.putHubRule)
	mux.HandleFunc("GET "+base+"/{ns}/eventhubs/{hub}/authorizationRules/{rule}", h.getHubRule)
	mux.HandleFunc("DELETE "+base+"/{ns}/eventhubs/{hub}/authorizationRules/{rule}", h.deleteHubRule)
	mux.HandleFunc("POST "+base+"/{ns}/eventhubs/{hub}/authorizationRules/{rule}/listKeys", h.listHubRuleKeys)
	mux.HandleFunc("POST "+base+"/{ns}/eventhubs/{hub}/authorizationRules/{rule}/regenerateKeys", h.regenerateHubRuleKey)

	// Legacy HTTP data-plane shims kept for root seed compatibility only.
	// Player workflows use the official AMQP SDKs.
	mux.HandleFunc("POST /eventhubs/{ns}/hubs/{hub}/messages", h.postMsg)
	mux.HandleFunc("GET /eventhubs/{ns}/hubs/{hub}/messages", h.getMsg)
	mux.HandleFunc("GET /eventhubs/{ns}/hubs/{hub}/capturedEvents/{id}", h.getCapturedEvent)
	mux.HandleFunc("GET /eventhubs/{ns}/hubs/{hub}/capturedEvents", h.capturedEvents)
}

func namespaceID(sub, rg, name string) string {
	return "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.EventHub/namespaces/" + name
}

func namespaceObject(row store.EventHubsNamespaceRow) map[string]any {
	props := map[string]any{}
	_ = json.Unmarshal([]byte(row.PropertiesJSON), &props)
	if props == nil {
		props = map[string]any{}
	}
	sku, _ := props["sku"].(map[string]any)
	if sku == nil || len(sku) == 0 {
		sku = map[string]any{"name": "Standard", "tier": "Standard", "capacity": 1}
	}
	if _, ok := sku["name"]; !ok {
		sku["name"] = "Standard"
	}
	if _, ok := sku["tier"]; !ok {
		sku["tier"] = sku["name"]
	}
	if _, ok := sku["capacity"]; !ok {
		sku["capacity"] = 1
	}
	props["sku"] = sku
	if _, ok := props["disableLocalAuth"]; !ok {
		props["disableLocalAuth"] = false
	}
	if _, ok := props["retentionInDays"]; !ok {
		props["retentionInDays"] = 1
	}
	props["provisioningState"] = "Succeeded"
	if _, ok := props["status"]; !ok {
		props["status"] = "Active"
	}
	if _, ok := props["serviceBusEndpoint"]; !ok {
		props["serviceBusEndpoint"] = "https://" + row.Name + ".servicebus.windows.net:443/"
	}
	if _, ok := props["namespaceType"]; !ok {
		props["namespaceType"] = "Messaging"
	}
	if _, ok := props["zoneRedundant"]; !ok {
		props["zoneRedundant"] = false
	}
	if _, ok := props["metricId"]; !ok {
		props["metricId"] = row.SubscriptionID + ":" + row.Name
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if _, ok := props["createdAt"]; !ok {
		props["createdAt"] = now
	}
	if _, ok := props["updatedAt"]; !ok {
		props["updatedAt"] = now
	}
	if _, ok := props["privateEndpointConnections"]; !ok {
		props["privateEndpointConnections"] = []any{}
	}
	return map[string]any{
		"id":         namespaceID(row.SubscriptionID, row.ResourceGroup, row.Name),
		"name":       row.Name,
		"type":       "Microsoft.EventHub/namespaces",
		"location":   row.Location,
		"tags":       map[string]any{},
		"sku":        sku,
		"properties": props,
	}
}

func (h *Handler) listNamespaces(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/read", "/subscriptions/"+sub) {
		return
	}
	h.writeNamespaceList(w, sub, "")
}

func (h *Handler) listNamespacesInRG(w http.ResponseWriter, r *http.Request) {
	sub, rg := r.PathValue("sub"), r.PathValue("rg")
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/read", armScope(r)) {
		return
	}
	h.writeNamespaceList(w, sub, rg)
}

func (h *Handler) writeNamespaceList(w http.ResponseWriter, sub, rg string) {
	rows, err := h.Store.ListEventHubsNamespaces(sub, rg)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	value := make([]any, 0, len(rows))
	for _, row := range rows {
		value = append(value, namespaceObject(row))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func decodeNamespaceBody(r *http.Request) (location string, props map[string]any) {
	var body struct {
		Location   string         `json:"location"`
		SKU        map[string]any `json:"sku"`
		Properties map[string]any `json:"properties"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	location = body.Location
	props = body.Properties
	if props == nil {
		props = map[string]any{}
	}
	if _, exists := props["sku"]; !exists && len(body.SKU) > 0 {
		props["sku"] = body.SKU
	}
	return location, props
}

func (h *Handler) putNS(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/write", armScope(r)) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	location, props := decodeNamespaceBody(r)
	if location == "" {
		location = "eastus"
	}
	propsJSON, err := json.Marshal(props)
	if err != nil {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequestContent", err.Error())
		return
	}
	if err := h.Store.UpsertEventHubsNamespaceWithProperties(sub, rg, name, location, string(propsJSON)); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, namespaceObject(store.EventHubsNamespaceRow{
		SubscriptionID: sub, ResourceGroup: rg, Name: name, Location: location, PropertiesJSON: string(propsJSON),
	}))
}

func (h *Handler) patchNS(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/write", armScope(r)) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	existingLoc, existingJSON, ok, err := h.Store.GetEventHubsNamespaceWithProperties(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "namespace not found")
		return
	}
	location, incoming := decodeNamespaceBody(r)
	if location == "" {
		location = existingLoc
	}
	merged := map[string]any{}
	_ = json.Unmarshal([]byte(existingJSON), &merged)
	if merged == nil {
		merged = map[string]any{}
	}
	for k, v := range incoming {
		merged[k] = v
	}
	propsJSON, err := json.Marshal(merged)
	if err != nil {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequestContent", err.Error())
		return
	}
	if err := h.Store.UpsertEventHubsNamespaceWithProperties(sub, rg, name, location, string(propsJSON)); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, namespaceObject(store.EventHubsNamespaceRow{
		SubscriptionID: sub, ResourceGroup: rg, Name: name, Location: location, PropertiesJSON: string(propsJSON),
	}))
}

func (h *Handler) getNS(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/read", armScope(r)) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	location, propsJSON, ok, err := h.Store.GetEventHubsNamespaceWithProperties(sub, rg, name)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "namespace not found")
		return
	}
	writeJSON(w, http.StatusOK, namespaceObject(store.EventHubsNamespaceRow{
		SubscriptionID: sub, ResourceGroup: rg, Name: name, Location: location, PropertiesJSON: propsJSON,
	}))
}

func (h *Handler) deleteNS(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/delete", armScope(r)) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	if _, ok, err := h.Store.GetEventHubsNamespace(sub, rg, name); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !ok {
		azerrors.NotFound(w, "namespace not found")
		return
	}
	if err := h.Store.DeleteEventHubsNamespace(sub, rg, name); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) requireNamespaceRow(w http.ResponseWriter, r *http.Request) (store.EventHubsNamespaceRow, string, bool) {
	sub, rg, ns := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns")
	location, propsJSON, ok, err := h.Store.GetEventHubsNamespaceWithProperties(sub, rg, ns)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return store.EventHubsNamespaceRow{}, "", false
	}
	if !ok {
		azerrors.NotFound(w, "namespace not found")
		return store.EventHubsNamespaceRow{}, "", false
	}
	row := store.EventHubsNamespaceRow{SubscriptionID: sub, ResourceGroup: rg, Name: ns, Location: location, PropertiesJSON: propsJSON}
	return row, store.EventHubNamespaceKey(sub, rg, ns), true
}

func (h *Handler) hubObject(nsRow store.EventHubsNamespaceRow, info store.EventHubInfo) map[string]any {
	if info.PartitionCount <= 0 {
		info.PartitionCount = 2
	}
	props := map[string]any{}
	_ = json.Unmarshal([]byte(info.PropertiesJSON), &props)
	if props == nil {
		props = map[string]any{}
	}
	partitionIDs := make([]any, 0, info.PartitionCount)
	for i := 0; i < info.PartitionCount; i++ {
		partitionIDs = append(partitionIDs, strconv.Itoa(i))
	}
	nsProps := map[string]any{}
	_ = json.Unmarshal([]byte(nsRow.PropertiesJSON), &nsProps)
	retention := 1
	if v, ok := nsProps["retentionInDays"]; ok {
		if n, ok := numericInt(v); ok {
			retention = n
		}
	}
	if v, ok := props["messageRetentionInDays"]; ok {
		if n, ok := numericInt(v); ok {
			retention = n
		}
	}
	created := info.CreatedAt
	if strings.TrimSpace(created) == "" {
		created = time.Now().UTC().Format(time.RFC3339)
	}
	props["partitionCount"] = info.PartitionCount
	props["partitionIds"] = partitionIDs
	props["messageRetentionInDays"] = retention
	if _, ok := props["status"]; !ok {
		props["status"] = "Active"
	}
	props["createdAt"] = created
	if _, ok := props["updatedAt"]; !ok {
		props["updatedAt"] = created
	}
	return map[string]any{
		"id":         namespaceID(nsRow.SubscriptionID, nsRow.ResourceGroup, nsRow.Name) + "/eventhubs/" + info.Name,
		"name":       info.Name,
		"type":       "Microsoft.EventHub/namespaces/eventhubs",
		"location":   nsRow.Location,
		"properties": props,
	}
}

func numericInt(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		return int(t), true
	case int:
		return t, true
	case int64:
		return int(t), true
	case json.Number:
		n, err := t.Int64()
		return int(n), err == nil
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(t))
		return n, err == nil
	default:
		return 0, false
	}
}

func (h *Handler) listHubs(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/read", armScope(r)) {
		return
	}
	nsRow, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	hubs, err := h.Store.ListEventHubsInfo(key)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	value := make([]any, 0, len(hubs))
	for _, info := range hubs {
		value = append(value, h.hubObject(nsRow, info))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func decodeHubBody(r *http.Request) map[string]any {
	var body map[string]any
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if body == nil {
		body = map[string]any{}
	}
	if props, ok := body["properties"].(map[string]any); ok {
		return props
	}
	// Some clients send partitionCount directly.
	if _, ok := body["partitionCount"]; ok {
		return body
	}
	return map[string]any{}
}

func (h *Handler) putHub(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/write", armScope(r)) {
		return
	}
	nsRow, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	hub := r.PathValue("hub")
	incoming := decodeHubBody(r)
	partitions := 0
	props := map[string]any{}
	if existing, found, err := h.Store.GetEventHubInfo(key, hub); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if found {
		partitions = existing.PartitionCount
		_ = json.Unmarshal([]byte(existing.PropertiesJSON), &props)
	}
	if props == nil {
		props = map[string]any{}
	}
	for k, v := range incoming {
		props[k] = v
	}
	if v, ok := props["partitionCount"]; ok {
		if n, ok := numericInt(v); ok && n > 0 {
			partitions = n
		}
	}
	if partitions <= 0 {
		partitions = 2
	}
	propsJSON, err := json.Marshal(props)
	if err != nil {
		azerrors.WriteARM(w, http.StatusBadRequest, "InvalidRequestContent", err.Error())
		return
	}
	if err := h.Store.CreateEventHubWithProperties(key, hub, partitions, string(propsJSON)); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	info, _, err := h.Store.GetEventHubInfo(key, hub)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, h.hubObject(nsRow, info))
}

func (h *Handler) patchHub(w http.ResponseWriter, r *http.Request) {
	h.putHub(w, r)
}

func (h *Handler) getHub(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/read", armScope(r)) {
		return
	}
	nsRow, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	hub := r.PathValue("hub")
	info, found, err := h.Store.GetEventHubInfo(key, hub)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		azerrors.WriteARM(w, http.StatusNotFound, "MessagingEntityNotFound",
			"MessagingEntityNotFound: Event Hub '"+hub+"' does not exist in namespace '"+nsRow.Name+"'.")
		return
	}
	writeJSON(w, http.StatusOK, h.hubObject(nsRow, info))
}

func (h *Handler) deleteHub(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/delete", armScope(r)) {
		return
	}
	_, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	hub := r.PathValue("hub")
	if _, found, err := h.Store.GetEventHubInfo(key, hub); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !found {
		azerrors.WriteARM(w, http.StatusNotFound, "MessagingEntityNotFound",
			"MessagingEntityNotFound: Event Hub '"+hub+"' does not exist.")
		return
	}
	if err := h.Store.DeleteEventHub(key, hub); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
}

// ---------------------------------------------------------------------------
// Consumer groups
// ---------------------------------------------------------------------------

func (h *Handler) cgObject(sub, rg, ns, hub, cg, created, updated string) map[string]any {
	now := time.Now().UTC().Format(time.RFC3339)
	if strings.TrimSpace(created) == "" {
		created = now
	}
	if strings.TrimSpace(updated) == "" {
		updated = created
	}
	return map[string]any{
		"id":   namespaceID(sub, rg, ns) + "/eventhubs/" + hub + "/consumergroups/" + cg,
		"name": cg,
		"type": "Microsoft.EventHub/namespaces/eventhubs/consumergroups",
		"properties": map[string]any{
			"createdAt":    created,
			"updatedAt":    updated,
			"userMetadata": "",
		},
	}
}

func (h *Handler) listCG(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/consumergroups/read", armScope(r)) {
		return
	}
	nsRow, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	hub := r.PathValue("hub")
	info, found, err := h.Store.GetEventHubInfo(key, hub)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		azerrors.NotFound(w, "hub not found")
		return
	}
	groups, err := h.Store.ListEventHubConsumerGroups(key, hub)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	value := make([]any, 0, len(groups))
	for _, cg := range groups {
		created := cg.CreatedAt
		if strings.TrimSpace(created) == "" {
			created = info.CreatedAt
		}
		value = append(value, h.cgObject(nsRow.SubscriptionID, nsRow.ResourceGroup, nsRow.Name, hub, cg.Name, created, cg.UpdatedAt))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (h *Handler) putCG(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/consumergroups/write", armScope(r)) {
		return
	}
	nsRow, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	hub, cg := r.PathValue("hub"), r.PathValue("cg")
	if _, found, err := h.Store.GetEventHubInfo(key, hub); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !found {
		azerrors.NotFound(w, "hub not found")
		return
	}
	if strings.TrimSpace(cg) == "" {
		azerrors.BadRequest(w, "consumer group name is required")
		return
	}
	if err := h.Store.CreateEventHubConsumerGroup(key, hub, cg); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	writeJSON(w, http.StatusOK, h.cgObject(nsRow.SubscriptionID, nsRow.ResourceGroup, nsRow.Name, hub, cg, now, now))
}

func (h *Handler) getCG(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/consumergroups/read", armScope(r)) {
		return
	}
	nsRow, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	hub, cg := r.PathValue("hub"), r.PathValue("cg")
	if _, found, err := h.Store.GetEventHubInfo(key, hub); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !found {
		azerrors.NotFound(w, "hub not found")
		return
	}
	groups, err := h.Store.ListEventHubConsumerGroups(key, hub)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	for _, g := range groups {
		if strings.EqualFold(g.Name, cg) {
			writeJSON(w, http.StatusOK, h.cgObject(nsRow.SubscriptionID, nsRow.ResourceGroup, nsRow.Name, hub, g.Name, g.CreatedAt, g.UpdatedAt))
			return
		}
	}
	azerrors.NotFound(w, "consumer group not found")
}

func (h *Handler) deleteCG(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/consumergroups/delete", armScope(r)) {
		return
	}
	_, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	hub, cg := r.PathValue("hub"), r.PathValue("cg")
	if _, found, err := h.Store.GetEventHubInfo(key, hub); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !found {
		azerrors.NotFound(w, "hub not found")
		return
	}
	if strings.EqualFold(cg, store.DefaultEventHubConsumerGroup) {
		azerrors.Conflict(w, "the $Default consumer group cannot be deleted")
		return
	}
	deleted, err := h.Store.DeleteEventHubConsumerGroup(key, hub, cg)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !deleted {
		azerrors.NotFound(w, "consumer group not found")
		return
	}
	w.WriteHeader(http.StatusOK)
}

// ---------------------------------------------------------------------------
// Authorization rules (namespace and hub scoped)
// ---------------------------------------------------------------------------

func (h *Handler) connectionEndpoint() (string, bool) {
	amqps := strings.TrimSpace(h.AMQPSListenAddr)
	tlsEnabled := false
	if amqps != "" && !addrDisabled(amqps) {
		tlsEnabled = true
	} else if amqps == "" && h.AMQPListenAddr == "" {
		// Default emulator listener.
		tlsEnabled = true
		amqps = "127.0.0.1:5671"
	}
	addr := amqps
	if !tlsEnabled {
		addr = strings.TrimSpace(h.AMQPListenAddr)
		if addr == "" || addrDisabled(addr) {
			addr = "127.0.0.1:5672"
		}
	}
	host, port := addr, ""
	if hh, pp, err := net.SplitHostPort(addr); err == nil {
		host, port = hh, pp
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	endpointHost := host
	if port != "" && (!tlsEnabled || port != "5671") {
		endpointHost = net.JoinHostPort(host, port)
	}
	return "sb://" + endpointHost + "/", tlsEnabled
}

func addrDisabled(addr string) bool {
	switch strings.ToLower(strings.TrimSpace(addr)) {
	case "off", "disabled", "none", "-":
		return true
	default:
		return false
	}
}

func (h *Handler) ruleConnectionString(ruleName, key, entity string) string {
	endpoint, tlsEnabled := h.connectionEndpoint()
	cs := "Endpoint=" + endpoint + ";SharedAccessKeyName=" + ruleName + ";SharedAccessKey=" + key
	if entity != "" {
		cs += ";EntityPath=" + entity
	}
	if !tlsEnabled {
		cs += ";UseDevelopmentEmulator=true"
	}
	return cs
}

func (h *Handler) keysObject(rule store.EHAuthRule) map[string]any {
	primary := h.ruleConnectionString(rule.Name, rule.Keys.PrimaryKey, rule.Entity)
	secondary := h.ruleConnectionString(rule.Name, rule.Keys.SecondaryKey, rule.Entity)
	return map[string]any{
		"primaryConnectionString":        primary,
		"secondaryConnectionString":      secondary,
		"aliasPrimaryConnectionString":   primary,
		"aliasSecondaryConnectionString": secondary,
		"primaryKey":                     rule.Keys.PrimaryKey,
		"secondaryKey":                   rule.Keys.SecondaryKey,
		"keyName":                        rule.Name,
	}
}

func ehRuleObject(id, typ string, rule store.EHAuthRule) map[string]any {
	rights := store.SBRightsList(rule.Rights)
	if rights == nil {
		rights = []string{}
	}
	return map[string]any{
		"id":   id,
		"name": rule.Name,
		"type": typ,
		"properties": map[string]any{
			"rights": rights,
		},
	}
}

func decodeRuleRights(r *http.Request) []string {
	var body map[string]any
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	extract := func(m map[string]any) []string {
		raw, ok := m["rights"]
		if !ok {
			return nil
		}
		var out []string
		switch v := raw.(type) {
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok {
					out = append(out, s)
				}
			}
		case string:
			out = append(out, strings.Split(v, ",")...)
		}
		return out
	}
	if props, ok := body["properties"].(map[string]any); ok {
		if rights := extract(props); len(rights) > 0 {
			return rights
		}
	}
	return extract(body)
}

func validEHRights(rights []string) bool {
	for _, r := range rights {
		switch strings.ToLower(strings.TrimSpace(r)) {
		case "manage", "send", "listen":
		default:
			if strings.TrimSpace(r) != "" {
				return false
			}
		}
	}
	return len(store.SBRightsList(store.CanonicalSBRights(rights))) > 0
}

func decodeKeyType(r *http.Request) string {
	var body map[string]any
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	for _, k := range []string{"keyType", "policyKey", "keytype"} {
		if v, ok := body[k].(string); ok && v != "" {
			return v
		}
	}
	return "PrimaryKey"
}

func (h *Handler) ruleID(sub, rg, ns, hub, rule string) string {
	id := namespaceID(sub, rg, ns)
	if hub != "" {
		id += "/eventhubs/" + hub
	}
	return id + "/authorizationRules/" + rule
}

func (h *Handler) listRules(w http.ResponseWriter, r *http.Request, hub string) {
	_, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	if hub != "" {
		if _, found, err := h.Store.GetEventHubInfo(key, hub); err != nil || !found {
			azerrors.NotFound(w, "hub not found")
			return
		}
	}
	sub, rg, ns := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns")
	var rules []store.EHAuthRule
	var err error
	if hub == "" {
		rules, err = h.Store.ListEHNamespaceAuthRules(ns)
	} else {
		rules, err = h.Store.ListEHHubAuthRules(ns, hub)
	}
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if hub == "" {
		sort.SliceStable(rules, func(i, j int) bool {
			if rules[i].Name == store.RootEHAuthRuleName {
				return true
			}
			if rules[j].Name == store.RootEHAuthRuleName {
				return false
			}
			return rules[i].Name < rules[j].Name
		})
	}
	typ := "Microsoft.EventHub/namespaces/AuthorizationRules"
	if hub != "" {
		typ = "Microsoft.EventHub/namespaces/eventhubs/AuthorizationRules"
	}
	value := make([]any, 0, len(rules))
	for _, rule := range rules {
		value = append(value, ehRuleObject(h.ruleID(sub, rg, ns, hub, rule.Name), typ, rule))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (h *Handler) putRule(w http.ResponseWriter, r *http.Request, hub string) {
	_, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	if hub != "" {
		if _, found, err := h.Store.GetEventHubInfo(key, hub); err != nil || !found {
			azerrors.NotFound(w, "hub not found")
			return
		}
	}
	sub, rg, ns, ruleName := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("rule")
	rights := decodeRuleRights(r)
	if !validEHRights(rights) {
		azerrors.BadRequest(w, "rights must contain Listen, Send, or Manage")
		return
	}
	var rule store.EHAuthRule
	var err error
	if hub == "" {
		rule, err = h.Store.UpsertEHNamespaceAuthRule(ns, ruleName, rights)
	} else {
		rule, err = h.Store.UpsertEHHubAuthRule(ns, hub, ruleName, rights)
	}
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	typ := "Microsoft.EventHub/namespaces/AuthorizationRules"
	if hub != "" {
		typ = "Microsoft.EventHub/namespaces/eventhubs/AuthorizationRules"
	}
	writeJSON(w, http.StatusOK, ehRuleObject(h.ruleID(sub, rg, ns, hub, ruleName), typ, rule))
}

func (h *Handler) getRule(w http.ResponseWriter, r *http.Request, hub string) {
	_, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	if hub != "" {
		if _, found, err := h.Store.GetEventHubInfo(key, hub); err != nil || !found {
			azerrors.NotFound(w, "hub not found")
			return
		}
	}
	sub, rg, ns, ruleName := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("rule")
	var rule store.EHAuthRule
	var found bool
	var err error
	if hub == "" {
		rule, found, err = h.Store.GetEHNamespaceAuthRule(ns, ruleName)
	} else {
		rule, found, err = h.Store.GetEHHubAuthRule(ns, hub, ruleName)
	}
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		azerrors.NotFound(w, "authorization rule not found")
		return
	}
	typ := "Microsoft.EventHub/namespaces/AuthorizationRules"
	if hub != "" {
		typ = "Microsoft.EventHub/namespaces/eventhubs/AuthorizationRules"
	}
	writeJSON(w, http.StatusOK, ehRuleObject(h.ruleID(sub, rg, ns, hub, ruleName), typ, rule))
}

func (h *Handler) deleteRule(w http.ResponseWriter, r *http.Request, hub string) {
	_, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	if hub != "" {
		if _, found, err := h.Store.GetEventHubInfo(key, hub); err != nil || !found {
			azerrors.NotFound(w, "hub not found")
			return
		}
	}
	ns, ruleName := r.PathValue("ns"), r.PathValue("rule")
	if hub == "" && strings.EqualFold(ruleName, store.RootEHAuthRuleName) {
		azerrors.Conflict(w, "RootManageSharedAccessKey cannot be deleted")
		return
	}
	var deleted bool
	var err error
	if hub == "" {
		deleted, err = h.Store.DeleteEHNamespaceAuthRule(ns, ruleName)
	} else {
		deleted, err = h.Store.DeleteEHHubAuthRule(ns, hub, ruleName)
	}
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !deleted {
		azerrors.NotFound(w, "authorization rule not found")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) ruleKeys(w http.ResponseWriter, r *http.Request, hub string) {
	_, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	if hub != "" {
		if _, found, err := h.Store.GetEventHubInfo(key, hub); err != nil || !found {
			azerrors.NotFound(w, "hub not found")
			return
		}
	}
	ns, ruleName := r.PathValue("ns"), r.PathValue("rule")
	var rule store.EHAuthRule
	var found bool
	var err error
	if hub == "" {
		rule, found, err = h.Store.GetEHNamespaceAuthRule(ns, ruleName)
	} else {
		rule, found, err = h.Store.GetEHHubAuthRule(ns, hub, ruleName)
	}
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		azerrors.NotFound(w, "authorization rule not found")
		return
	}
	writeJSON(w, http.StatusOK, h.keysObject(rule))
}

func (h *Handler) regenerateRuleKey(w http.ResponseWriter, r *http.Request, hub string) {
	_, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return
	}
	if hub != "" {
		if _, found, err := h.Store.GetEventHubInfo(key, hub); err != nil || !found {
			azerrors.NotFound(w, "hub not found")
			return
		}
	}
	ns, ruleName := r.PathValue("ns"), r.PathValue("rule")
	keyType := decodeKeyType(r)
	var rule store.EHAuthRule
	var err error
	if hub == "" {
		rule, err = h.Store.RegenerateEHNamespaceAuthRuleKey(ns, ruleName, keyType)
	} else {
		rule, err = h.Store.RegenerateEHHubAuthRuleKey(ns, hub, ruleName, keyType)
	}
	if err != nil {
		azerrors.NotFound(w, "authorization rule not found")
		return
	}
	writeJSON(w, http.StatusOK, h.keysObject(rule))
}

func (h *Handler) listNamespaceRules(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/authorizationRules/read", armScope(r)) {
		return
	}
	h.listRules(w, r, "")
}
func (h *Handler) putNamespaceRule(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/authorizationRules/write", armScope(r)) {
		return
	}
	h.putRule(w, r, "")
}
func (h *Handler) getNamespaceRule(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/authorizationRules/read", armScope(r)) {
		return
	}
	h.getRule(w, r, "")
}
func (h *Handler) deleteNamespaceRule(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/authorizationRules/delete", armScope(r)) {
		return
	}
	h.deleteRule(w, r, "")
}
func (h *Handler) listNamespaceRuleKeys(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/authorizationRules/listKeys/action", armScope(r)) {
		return
	}
	h.ruleKeys(w, r, "")
}
func (h *Handler) regenerateNamespaceRuleKey(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/authorizationRules/regenerateKeys/action", armScope(r)) {
		return
	}
	h.regenerateRuleKey(w, r, "")
}

func (h *Handler) hubNameForRule(w http.ResponseWriter, r *http.Request) (string, bool) {
	hub := r.PathValue("hub")
	_, key, ok := h.requireNamespaceRow(w, r)
	if !ok {
		return "", false
	}
	if _, found, err := h.Store.GetEventHubInfo(key, hub); err != nil || !found {
		azerrors.NotFound(w, "hub not found")
		return "", false
	}
	return hub, true
}

func (h *Handler) listHubRules(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/authorizationRules/read", armScope(r)) {
		return
	}
	hub, ok := h.hubNameForRule(w, r)
	if !ok {
		return
	}
	h.listRules(w, r, hub)
}
func (h *Handler) putHubRule(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/authorizationRules/write", armScope(r)) {
		return
	}
	hub, ok := h.hubNameForRule(w, r)
	if !ok {
		return
	}
	h.putRule(w, r, hub)
}
func (h *Handler) getHubRule(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/authorizationRules/read", armScope(r)) {
		return
	}
	hub, ok := h.hubNameForRule(w, r)
	if !ok {
		return
	}
	h.getRule(w, r, hub)
}
func (h *Handler) deleteHubRule(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/authorizationRules/delete", armScope(r)) {
		return
	}
	hub, ok := h.hubNameForRule(w, r)
	if !ok {
		return
	}
	h.deleteRule(w, r, hub)
}
func (h *Handler) listHubRuleKeys(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/authorizationRules/listKeys/action", armScope(r)) {
		return
	}
	hub, ok := h.hubNameForRule(w, r)
	if !ok {
		return
	}
	h.ruleKeys(w, r, hub)
}
func (h *Handler) regenerateHubRuleKey(w http.ResponseWriter, r *http.Request) {
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/eventhubs/authorizationRules/regenerateKeys/action", armScope(r)) {
		return
	}
	hub, ok := h.hubNameForRule(w, r)
	if !ok {
		return
	}
	h.regenerateRuleKey(w, r, hub)
}

func (h *Handler) connectionString(w http.ResponseWriter, r *http.Request) {
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	if !h.requireARM(w, r, "Microsoft.EventHub/namespaces/authorizationRules/listKeys/action", namespaceID(sub, rg, name)) {
		return
	}
	if _, ok, err := h.Store.GetEventHubsNamespace(sub, rg, name); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !ok {
		azerrors.NotFound(w, "namespace not found")
		return
	}
	rule, ok, err := h.Store.GetEHNamespaceAuthRule(name, store.RootEHAuthRuleName)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "namespace not found")
		return
	}
	cs := h.ruleConnectionString(rule.Name, rule.Keys.PrimaryKey, "")
	endpoint, _ := h.connectionEndpoint()
	writeJSON(w, http.StatusOK, map[string]any{
		"connectionString": cs,
		"endpoint":         "amqps://" + strings.TrimPrefix(endpoint, "sb://"),
	})
}

// ---------------------------------------------------------------------------
// Legacy root-only HTTP routes (seed compatibility)
// ---------------------------------------------------------------------------

func (h *Handler) requireRoot(w http.ResponseWriter, r *http.Request) bool {
	if h.Auth == nil {
		azerrors.Unauthenticated(w, "")
		return false
	}
	p, err := h.Auth.AuthenticateRequest(r)
	if err != nil {
		azerrors.Unauthenticated(w, "")
		return false
	}
	if !p.IsRoot {
		azerrors.Forbidden(w, "")
		return false
	}
	return true
}

func (h *Handler) namespaceRowsForRoot(w http.ResponseWriter, ns string) ([]store.EventHubsNamespaceRow, bool) {
	rows, err := h.Store.ListEventHubsNamespacesByName(ns)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return nil, false
	}
	if len(rows) == 0 {
		azerrors.NotFound(w, "namespace not found")
		return nil, false
	}
	return rows, true
}

func (h *Handler) postMsg(w http.ResponseWriter, r *http.Request) {
	if !h.requireRoot(w, r) {
		return
	}
	ns := r.PathValue("ns")
	hub := r.PathValue("hub")
	rows, ok := h.namespaceRowsForRoot(w, ns)
	if !ok {
		return
	}
	if len(rows) != 1 {
		azerrors.NotFound(w, "namespace not found")
		return
	}
	key := store.EventHubNamespaceKey(rows[0].SubscriptionID, rows[0].ResourceGroup, rows[0].Name)
	info, found, err := h.Store.GetEventHubInfo(key, hub)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		azerrors.NotFound(w, "hub not found")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		azerrors.BadRequest(w, err.Error())
		return
	}
	partition := r.URL.Query().Get("partition")
	if strings.TrimSpace(partition) == "" {
		partition = "0"
	}
	if n, perr := strconv.Atoi(partition); perr != nil || n < 0 || n >= info.PartitionCount {
		azerrors.BadRequest(w, "invalid partition")
		return
	}
	contentType := strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0])
	raw := amqp.NewDataMessagePayload(body, contentType)
	if _, err := h.Store.EnqueueEventHubRaw(key, hub, store.EventHubEnqueueOptions{
		Partition:  partition,
		Body:       body,
		RawMessage: raw,
	}); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"status": "enqueued"})
}

func (h *Handler) getMsg(w http.ResponseWriter, r *http.Request) {
	if !h.requireRoot(w, r) {
		return
	}
	rows, ok := h.namespaceRowsForRoot(w, r.PathValue("ns"))
	if !ok {
		return
	}
	if len(rows) != 1 {
		azerrors.NotFound(w, "namespace not found")
		return
	}
	key := store.EventHubNamespaceKey(rows[0].SubscriptionID, rows[0].ResourceGroup, rows[0].Name)
	h.writeStreamList(w, r, []string{key})
}

func (h *Handler) writeStreamList(w http.ResponseWriter, r *http.Request, keys []string) {
	list, err := h.Store.ListEventHubMessagesForNamespaces(keys, r.PathValue("hub"), r.URL.Query().Get("partition"))
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	value := make([]any, 0, len(list))
	for _, msg := range list {
		value = append(value, map[string]any{
			"id":           msg.ID,
			"partitionId":  msg.PartitionID,
			"enqueuedTime": msg.InsertedAt,
			"body":         string(msg.Body),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (h *Handler) capturedEvents(w http.ResponseWriter, r *http.Request) {
	if !h.requireRoot(w, r) {
		return
	}
	rows, ok := h.namespaceRowsForRoot(w, r.PathValue("ns"))
	if !ok {
		return
	}
	keys := make([]string, 0, len(rows))
	for _, row := range rows {
		keys = append(keys, store.EventHubNamespaceKey(row.SubscriptionID, row.ResourceGroup, row.Name))
	}
	h.writeStreamList(w, r, keys)
}

func (h *Handler) getCapturedEvent(w http.ResponseWriter, r *http.Request) {
	if !h.requireRoot(w, r) {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		azerrors.BadRequest(w, "captured event id must be a positive integer")
		return
	}
	rows, ok := h.namespaceRowsForRoot(w, r.PathValue("ns"))
	if !ok {
		return
	}
	keys := make([]string, 0, len(rows))
	for _, row := range rows {
		keys = append(keys, store.EventHubNamespaceKey(row.SubscriptionID, row.ResourceGroup, row.Name))
	}
	ev, found, err := h.Store.GetEventHubCapturedForNamespaces(keys, r.PathValue("hub"), id)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !found {
		azerrors.NotFound(w, "captured event not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":           ev.ID,
		"partitionId":  ev.PartitionID,
		"enqueuedTime": ev.InsertedAt,
		"body":         string(ev.Body),
	})
}

func (h *Handler) requireARM(w http.ResponseWriter, r *http.Request, action, scope string) bool {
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
