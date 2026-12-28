package servicebus

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/azauth"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

// Handler serves Service Bus ARM, authorization-rule, and HTTP message routes.
type Handler struct {
	Store           *store.Store
	Auth            *authn.Authenticator
	Authz           *authz.Evaluator
	AMQPListenAddr  string
	AMQPSListenAddr string
}

// Register mounts Service Bus routes on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	// Namespaces
	mux.HandleFunc("GET /subscriptions/{sub}/providers/Microsoft.ServiceBus/namespaces", h.listNamespaces)
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{name}", h.putNamespace)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{name}", h.getNamespace)
	mux.HandleFunc("PATCH /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{name}", h.putNamespace)
	mux.HandleFunc("DELETE /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{name}", h.deleteNamespace)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces", h.listNamespacesInRG)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{name}/connectionString", h.connectionString)

	// Queues
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues", h.listQueues)
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues/{queue}", h.putQueue)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues/{queue}", h.getQueue)
	mux.HandleFunc("PATCH /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues/{queue}", h.putQueue)
	mux.HandleFunc("DELETE /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues/{queue}", h.deleteQueue)

	// Namespace authorization rules
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/authorizationRules", h.listNamespaceRules)
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/authorizationRules/{rule}", h.putNamespaceRule)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/authorizationRules/{rule}", h.getNamespaceRule)
	mux.HandleFunc("DELETE /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/authorizationRules/{rule}", h.deleteNamespaceRule)
	mux.HandleFunc("POST /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/authorizationRules/{rule}/listKeys", h.listNamespaceRuleKeys)
	mux.HandleFunc("POST /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/authorizationRules/{rule}/regenerateKeys", h.regenerateNamespaceRuleKey)

	// Queue authorization rules
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues/{queue}/authorizationRules", h.listQueueRules)
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues/{queue}/authorizationRules/{rule}", h.putQueueRule)
	mux.HandleFunc("GET /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues/{queue}/authorizationRules/{rule}", h.getQueueRule)
	mux.HandleFunc("DELETE /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues/{queue}/authorizationRules/{rule}", h.deleteQueueRule)
	mux.HandleFunc("POST /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues/{queue}/authorizationRules/{rule}/listKeys", h.listQueueRuleKeys)
	mux.HandleFunc("POST /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/queues/{queue}/authorizationRules/{rule}/regenerateKeys", h.regenerateQueueRuleKey)

	// HTTP lab data-plane routes
	mux.HandleFunc("POST /servicebus/{ns}/queues/{q}/messages", h.postMessage)
	mux.HandleFunc("GET /servicebus/{ns}/queues/{q}/messages", h.getMessage)

	// Topics / subscriptions
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/topics/{topic}", h.putTopic)
	mux.HandleFunc("PUT /subscriptions/{sub}/resourceGroups/{rg}/providers/Microsoft.ServiceBus/namespaces/{ns}/topics/{topic}/subscriptions/{subName}", h.putSubscription)
	mux.HandleFunc("POST /servicebus/{ns}/topics/{t}/subscriptions/{s}/messages", h.postTopicMessage)
	mux.HandleFunc("GET /servicebus/{ns}/topics/{t}/subscriptions/{s}/messages", h.getTopicMessage)
}

func namespaceID(sub, rg, name string) string {
	return "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.ServiceBus/namespaces/" + name
}

func (h *Handler) namespaceObject(sub, rg, name, location string) map[string]any {
	return map[string]any{
		"id":       namespaceID(sub, rg, name),
		"name":     name,
		"type":     "Microsoft.ServiceBus/namespaces",
		"location": location,
		"tags":     map[string]any{},
		"sku": map[string]any{
			"name":     "Standard",
			"tier":     "Standard",
			"capacity": 1,
		},
		"properties": map[string]any{
			"provisioningState":          "Succeeded",
			"status":                     "Active",
			"serviceBusEndpoint":         "https://" + name + ".servicebus.windows.net:443/",
			"namespaceType":              "Messaging",
			"zoneRedundant":              false,
			"disableLocalAuth":           false,
			"metricId":                   sub + ":" + name,
			"createdAt":                  time.Now().UTC().Format(time.RFC3339),
			"updatedAt":                  time.Now().UTC().Format(time.RFC3339),
			"privateEndpointConnections": []any{},
		},
	}
}

func (h *Handler) listNamespaces(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	scope := "/subscriptions/" + sub
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/read", scope) {
		return
	}
	h.writeNamespaceList(w, sub, "")
}

func (h *Handler) listNamespacesInRG(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/read", armScope(r)) {
		return
	}
	h.writeNamespaceList(w, sub, rg)
}

func (h *Handler) writeNamespaceList(w http.ResponseWriter, sub, rg string) {
	items, err := h.Store.ListServiceBusNamespaces(sub, rg)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	value := make([]any, 0, len(items))
	for _, item := range items {
		value = append(value, h.namespaceObject(item.SubscriptionID, item.ResourceGroup, item.Name, item.Location))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (h *Handler) deleteNamespace(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/delete", armScope(r)) {
		return
	}
	sub, rg, name := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("name")
	if _, ok, err := h.Store.GetServiceBusNamespace(sub, rg, name); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	} else if !ok {
		azerrors.NotFound(w, "namespace not found")
		return
	}
	if err := h.Store.DeleteServiceBusNamespace(sub, rg, name); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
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
	if _, err := h.Store.UpsertServiceBusNamespace(sub, rg, name, location); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, h.namespaceObject(sub, rg, name, location))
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
	writeJSON(w, http.StatusOK, h.namespaceObject(sub, rg, name, location))
}

func (h *Handler) requireNamespace(w http.ResponseWriter, sub, rg, ns string) bool {
	if _, ok, err := h.Store.GetServiceBusNamespace(sub, rg, ns); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return false
	} else if !ok {
		azerrors.NotFound(w, "namespace not found")
		return false
	}
	return true
}

func (h *Handler) listQueues(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/queues/read", armScope(r)) {
		return
	}
	sub, rg, ns := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	queues, err := h.Store.ListServiceBusQueues(ns)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	value := make([]any, 0, len(queues))
	for _, q := range queues {
		value = append(value, h.queueObject(sub, rg, ns, q.Name, q.PropertiesJSON))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (h *Handler) putQueue(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/queues/write", armScope(r)) {
		return
	}
	sub, rg, ns, queue := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("queue")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	existing := map[string]any{}
	if raw, ok, err := h.Store.GetServiceBusQueue(ns, queue); err == nil && ok {
		_ = json.Unmarshal([]byte(raw), &existing)
	}
	var body map[string]any
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if props, ok := body["properties"].(map[string]any); ok {
		for k, v := range props {
			existing[k] = v
		}
	}
	encoded, _ := json.Marshal(existing)
	if err := h.Store.UpsertServiceBusQueue(ns, queue, string(encoded)); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, h.queueObject(sub, rg, ns, queue, string(encoded)))
}

func (h *Handler) queueObject(sub, rg, ns, queue, propsJSON string) map[string]any {
	active, dead, scheduled, _ := h.Store.SBQueueCounts(ns, queue)
	props := map[string]any{
		"countDetails": map[string]any{
			"activeMessageCount":             active,
			"deadLetterMessageCount":         dead,
			"scheduledMessageCount":          scheduled,
			"transferMessageCount":           0,
			"transferDeadLetterMessageCount": 0,
		},
		"maxDeliveryCount":                    10,
		"maxSizeInMegabytes":                  1024,
		"sizeInBytes":                         0,
		"requiresDuplicateDetection":          false,
		"requiresSession":                     false,
		"defaultMessageTimeToLive":            "P10675199DT2H48M5.4775807S",
		"deadLetteringOnMessageExpiration":    false,
		"duplicateDetectionHistoryTimeWindow": "PT10M",
		"lockDuration":                        "PT1M",
		"status":                              "Active",
		"autoDeleteOnIdle":                    "P10675199DT2H48M5.4775807S",
		"enablePartitioning":                  false,
		"enableExpress":                       false,
		"forwardTo":                           "",
		"forwardDeadLetteredMessagesTo":       "",
		"isAnonymousAccessible":               false,
		"supportOrdering":                     true,
	}
	if strings.TrimSpace(propsJSON) != "" {
		var stored map[string]any
		if err := json.Unmarshal([]byte(propsJSON), &stored); err == nil {
			for k, v := range stored {
				props[k] = v
			}
		}
	}
	props["countDetails"] = map[string]any{
		"activeMessageCount":             active,
		"deadLetterMessageCount":         dead,
		"scheduledMessageCount":          scheduled,
		"transferMessageCount":           0,
		"transferDeadLetterMessageCount": 0,
	}
	return map[string]any{
		"id":         namespaceID(sub, rg, ns) + "/queues/" + queue,
		"name":       queue,
		"type":       "Microsoft.ServiceBus/namespaces/queues",
		"properties": props,
	}
}

func (h *Handler) getQueue(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/queues/read", armScope(r)) {
		return
	}
	sub, rg, ns, queue := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("queue")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	props, ok, err := h.Store.GetServiceBusQueue(ns, queue)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.WriteARM(w, http.StatusNotFound, "MessagingEntityNotFound",
			"MessagingEntityNotFound: queue '"+queue+"' does not exist in namespace '"+ns+"'.")
		return
	}
	writeJSON(w, http.StatusOK, h.queueObject(sub, rg, ns, queue, props))
}

func (h *Handler) deleteQueue(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/queues/delete", armScope(r)) {
		return
	}
	ns, queue := r.PathValue("ns"), r.PathValue("queue")
	if !h.requireNamespace(w, r.PathValue("sub"), r.PathValue("rg"), ns) {
		return
	}
	exists, err := h.Store.ServiceBusQueueExists(ns, queue)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !exists {
		azerrors.WriteARM(w, http.StatusNotFound, "MessagingEntityNotFound",
			"MessagingEntityNotFound: queue '"+queue+"' does not exist in namespace '"+ns+"'.")
		return
	}
	if err := h.Store.DeleteServiceBusQueue(ns, queue); err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	w.WriteHeader(http.StatusOK)
}

// ---------------------------------------------------------------------------
// Authorization rules
// ---------------------------------------------------------------------------

func (h *Handler) connectionEndpoint() string {
	addr := strings.TrimSpace(h.AMQPSListenAddr)
	if addr == "" {
		addr = strings.TrimSpace(h.AMQPListenAddr)
		if addr == "" {
			addr = "127.0.0.1:5672"
		}
	}
	host := addr
	port := ""
	if hh, pp, err := net.SplitHostPort(addr); err == nil {
		host, port = hh, pp
	}
	host = strings.Trim(host, "[]")
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	endpointHost := host
	if port != "" && port != "5671" {
		endpointHost = net.JoinHostPort(host, port)
	}
	return "sb://" + endpointHost + "/"
}

func (h *Handler) ruleConnectionString(ruleName, key, entity string) string {
	cs := "Endpoint=" + h.connectionEndpoint() + ";SharedAccessKeyName=" + ruleName + ";SharedAccessKey=" + key
	if entity != "" {
		cs += ";EntityPath=" + entity
	}
	if strings.TrimSpace(h.AMQPSListenAddr) == "" {
		cs += ";UseDevelopmentEmulator=true"
	}
	return cs
}

func (h *Handler) keysObject(rule store.SBAuthRule) map[string]any {
	queueEntity := ""
	if rule.Entity != "" {
		queueEntity = rule.Entity
	}
	primary := h.ruleConnectionString(rule.Name, rule.Keys.PrimaryKey, queueEntity)
	secondary := h.ruleConnectionString(rule.Name, rule.Keys.SecondaryKey, queueEntity)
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

func ruleObject(id, typ string, rule store.SBAuthRule) map[string]any {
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

func validSBRights(rights []string) bool {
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

func clauseKind(kind string) string {
	if kind == "queue" {
		return "Microsoft.ServiceBus/namespaces/queues/AuthorizationRules"
	}
	return "Microsoft.ServiceBus/namespaces/AuthorizationRules"
}

func (h *Handler) ruleID(sub, rg, ns, queue, rule string) string {
	id := namespaceID(sub, rg, ns)
	if queue != "" {
		id += "/queues/" + queue
	}
	return id + "/authorizationRules/" + rule
}

func (h *Handler) listRuleKeys(w http.ResponseWriter, rule store.SBAuthRule) {
	writeJSON(w, http.StatusOK, h.keysObject(rule))
}

// Namespace rules
func (h *Handler) listNamespaceRules(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/authorizationRules/read", armScope(r)) {
		return
	}
	sub, rg, ns := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	rules, err := h.Store.ListSBNamespaceAuthRules(ns)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	sort.SliceStable(rules, func(i, j int) bool {
		if rules[i].Name == store.RootSBAuthRuleName {
			return true
		}
		if rules[j].Name == store.RootSBAuthRuleName {
			return false
		}
		return rules[i].Name < rules[j].Name
	})
	value := make([]any, 0, len(rules))
	for _, rule := range rules {
		value = append(value, ruleObject(h.ruleID(sub, rg, ns, "", rule.Name), clauseKind("namespace"), rule))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (h *Handler) putNamespaceRule(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/authorizationRules/write", armScope(r)) {
		return
	}
	sub, rg, ns, ruleName := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("rule")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	rights := decodeRuleRights(r)
	if !validSBRights(rights) {
		azerrors.BadRequest(w, "rights must contain Listen, Send, or Manage")
		return
	}
	rule, err := h.Store.UpsertSBNamespaceAuthRule(ns, ruleName, rights)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ruleObject(h.ruleID(sub, rg, ns, "", ruleName), clauseKind("namespace"), rule))
}

func (h *Handler) getNamespaceRule(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/authorizationRules/read", armScope(r)) {
		return
	}
	sub, rg, ns, ruleName := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("rule")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	rule, ok, err := h.Store.GetSBNamespaceAuthRule(ns, ruleName)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "authorization rule not found")
		return
	}
	writeJSON(w, http.StatusOK, ruleObject(h.ruleID(sub, rg, ns, "", ruleName), clauseKind("namespace"), rule))
}

func (h *Handler) deleteNamespaceRule(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/authorizationRules/delete", armScope(r)) {
		return
	}
	sub, rg, ns, ruleName := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("rule")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	if strings.EqualFold(ruleName, store.RootSBAuthRuleName) {
		azerrors.Conflict(w, "RootManageSharedAccessKey cannot be deleted")
		return
	}
	ok, err := h.Store.DeleteSBNamespaceAuthRule(ns, ruleName)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "authorization rule not found")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) listNamespaceRuleKeys(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/authorizationRules/listKeys/action", armScope(r)) {
		return
	}
	sub, rg, ns, ruleName := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("rule")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	rule, ok, err := h.Store.GetSBNamespaceAuthRule(ns, ruleName)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "authorization rule not found")
		return
	}
	h.listRuleKeys(w, rule)
}

func (h *Handler) regenerateNamespaceRuleKey(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/authorizationRules/regenerateKeys/action", armScope(r)) {
		return
	}
	ns, ruleName := r.PathValue("ns"), r.PathValue("rule")
	if !h.requireNamespace(w, r.PathValue("sub"), r.PathValue("rg"), ns) {
		return
	}
	body := decodeKeyType(r)
	rule, err := h.Store.RegenerateSBNamespaceAuthRuleKey(ns, ruleName, body)
	if err != nil {
		azerrors.NotFound(w, "authorization rule not found")
		return
	}
	h.listRuleKeys(w, rule)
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

// Queue rules
func (h *Handler) listQueueRules(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/queues/authorizationRules/read", armScope(r)) {
		return
	}
	sub, rg, ns, queue := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("queue")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	if !h.requireQueue(w, ns, queue) {
		return
	}
	rules, err := h.Store.ListSBQueueAuthRules(ns, queue)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	value := make([]any, 0, len(rules))
	for _, rule := range rules {
		value = append(value, ruleObject(h.ruleID(sub, rg, ns, queue, rule.Name), clauseKind("queue"), rule))
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (h *Handler) putQueueRule(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/queues/authorizationRules/write", armScope(r)) {
		return
	}
	sub, rg, ns, queue, ruleName := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("queue"), r.PathValue("rule")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	if !h.requireQueue(w, ns, queue) {
		return
	}
	rights := decodeRuleRights(r)
	if !validSBRights(rights) {
		azerrors.BadRequest(w, "rights must contain Listen, Send, or Manage")
		return
	}
	rule, err := h.Store.UpsertSBQueueAuthRule(ns, queue, ruleName, rights)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ruleObject(h.ruleID(sub, rg, ns, queue, ruleName), clauseKind("queue"), rule))
}

func (h *Handler) getQueueRule(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/queues/authorizationRules/read", armScope(r)) {
		return
	}
	sub, rg, ns, queue, ruleName := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("queue"), r.PathValue("rule")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	if !h.requireQueue(w, ns, queue) {
		return
	}
	rule, ok, err := h.Store.GetSBQueueAuthRule(ns, queue, ruleName)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "authorization rule not found")
		return
	}
	writeJSON(w, http.StatusOK, ruleObject(h.ruleID(sub, rg, ns, queue, ruleName), clauseKind("queue"), rule))
}

func (h *Handler) deleteQueueRule(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/queues/authorizationRules/delete", armScope(r)) {
		return
	}
	sub, rg, ns, queue, ruleName := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("queue"), r.PathValue("rule")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	if !h.requireQueue(w, ns, queue) {
		return
	}
	ok, err := h.Store.DeleteSBQueueAuthRule(ns, queue, ruleName)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "authorization rule not found")
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *Handler) listQueueRuleKeys(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/queues/authorizationRules/listKeys/action", armScope(r)) {
		return
	}
	sub, rg, ns, queue, ruleName := r.PathValue("sub"), r.PathValue("rg"), r.PathValue("ns"), r.PathValue("queue"), r.PathValue("rule")
	if !h.requireNamespace(w, sub, rg, ns) {
		return
	}
	if !h.requireQueue(w, ns, queue) {
		return
	}
	rule, ok, err := h.Store.GetSBQueueAuthRule(ns, queue, ruleName)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "authorization rule not found")
		return
	}
	h.listRuleKeys(w, rule)
}

func (h *Handler) regenerateQueueRuleKey(w http.ResponseWriter, r *http.Request) {
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/queues/authorizationRules/regenerateKeys/action", armScope(r)) {
		return
	}
	ns, queue, ruleName := r.PathValue("ns"), r.PathValue("queue"), r.PathValue("rule")
	if !h.requireNamespace(w, r.PathValue("sub"), r.PathValue("rg"), ns) {
		return
	}
	if !h.requireQueue(w, ns, queue) {
		return
	}
	body := decodeKeyType(r)
	rule, err := h.Store.RegenerateSBQueueAuthRuleKey(ns, queue, ruleName, body)
	if err != nil {
		azerrors.NotFound(w, "authorization rule not found")
		return
	}
	h.listRuleKeys(w, rule)
}

func (h *Handler) connectionString(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	rg := r.PathValue("rg")
	name := r.PathValue("name")
	scope := namespaceID(sub, rg, name)
	if !h.requireBearerARM(w, r, "Microsoft.ServiceBus/namespaces/authorizationRules/listKeys/action", scope) {
		return
	}
	if !h.requireNamespace(w, sub, rg, name) {
		return
	}
	rule, ok, err := h.Store.GetSBNamespaceAuthRule(name, store.RootSBAuthRuleName)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if !ok {
		azerrors.NotFound(w, "namespace not found")
		return
	}
	cs := h.ruleConnectionString(rule.Name, rule.Keys.PrimaryKey, "")
	writeJSON(w, http.StatusOK, map[string]any{
		"connectionString": cs,
		"endpoint":         "amqps://" + strings.TrimPrefix(h.connectionEndpoint(), "sb://"),
	})
}

// ---------------------------------------------------------------------------
// HTTP lab message routes
// ---------------------------------------------------------------------------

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
	if _, err := h.Store.EnqueueSBRaw(ns, q, store.SBEnqueueOptions{
		Body:       body,
		SessionID:  sessionID,
		DeadLetter: deadLetter,
	}); err != nil {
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
	peek := r.URL.Query().Get("peek")
	if peek == "1" || strings.EqualFold(peek, "true") || strings.EqualFold(peek, "peekonly") {
		msgs, err := h.Store.PeekSBMessages(ns, q, deadLetter, 1, 1, sessionID)
		if err != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
			return
		}
		if len(msgs) == 0 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		body := msgs[0].Body
		if len(body) == 0 && len(msgs[0].RawMessage) > 0 {
			body = msgs[0].RawMessage
		}
		_, _ = w.Write(body)
		return
	}
	msg, err := h.Store.ReceiveSBMessage(ns, q, deadLetter, sessionID, false, "", time.Minute, 0, time.Now().UTC())
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalError", err.Error())
		return
	}
	if msg == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(msg.Body)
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
