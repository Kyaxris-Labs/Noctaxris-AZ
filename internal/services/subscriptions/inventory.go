package subscriptions

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func (s *Service) listSubscriptions(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	p, ok := s.subscriptionListCaller(w, r)
	if !ok {
		return
	}
	list, err := s.Store.ListSubscriptions()
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	value := make([]map[string]any, 0, len(list))
	for _, row := range list {
		id := row["id"]
		scope := "/subscriptions/" + id
		allowed, err := s.subscriptionVisible(w, p, scope)
		if err != nil {
			return
		}
		if !allowed {
			continue
		}
		value = append(value, map[string]any{
			"id":             scope,
			"subscriptionId": id,
			"displayName":    row["displayName"],
			"state":          row["state"],
			"tenantId":       row["tenantId"],
		})
	}
	// Azure returns 200 with the subscriptions the principal can read (possibly empty).
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (s *Service) listTenants(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	if _, ok := s.require(w, r, "Microsoft.Resources/tenants/read", "/tenants"); !ok {
		return
	}
	tid := ""
	subs, _ := s.Store.ListSubscriptions()
	if len(subs) > 0 {
		tid = subs[0]["tenantId"]
	}
	if tid == "" {
		tid = s.SubscriptionID
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"value": []map[string]any{{
			"id":             "/tenants/" + tid,
			"tenantId":       tid,
			"displayName":    config.OrganizationName(),
			"tenantCategory": "Home",
		}},
	})
}

func (s *Service) listManagementGroups(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	if _, ok := s.require(w, r, "Microsoft.Management/managementGroups/read", "/providers/Microsoft.Management/managementGroups"); !ok {
		return
	}
	list, err := s.Store.ListManagementGroups()
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	value := make([]map[string]any, 0, len(list))
	for _, row := range list {
		id := row["id"]
		value = append(value, map[string]any{
			"id":   "/providers/Microsoft.Management/managementGroups/" + id,
			"name": id,
			"type": "Microsoft.Management/managementGroups",
			"properties": map[string]any{
				"displayName": row["displayName"],
				"tenantId":    row["tenantId"],
			},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (s *Service) listManagementGroupDescendants(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	groupID := strings.TrimSpace(r.PathValue("id"))
	if groupID == "" {
		azerrors.BadRequest(w, "management group id is required")
		return
	}
	scope := "/providers/Microsoft.Management/managementGroups/" + groupID
	if _, ok := s.require(w, r, "Microsoft.Management/managementGroups/read", scope); !ok {
		return
	}
	_, tenantID, parentID, ok, err := s.Store.GetManagementGroup(groupID)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	if !ok || (strings.TrimSpace(s.TenantID) != "" && tenantID != s.TenantID) {
		azerrors.NotFound(w, "Management group not found")
		return
	}
	value := make([]map[string]any, 0)
	children, err := s.Store.ListChildManagementGroups(groupID, tenantID)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	for _, row := range children {
		id := row["id"]
		value = append(value, map[string]any{
			"id":   "/providers/Microsoft.Management/managementGroups/" + id,
			"name": id,
			"type": "Microsoft.Management/managementGroups",
		})
	}
	if parentID == "" {
		subs, err := s.Store.ListSubscriptionsForTenant(tenantID)
		if err != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		for _, row := range subs {
			id := row["id"]
			value = append(value, map[string]any{
				"id":   "/subscriptions/" + id,
				"name": id,
				"type": "Microsoft.Management/managementGroups/subscriptions",
			})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (s *Service) listEmptyARM(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	subID := r.PathValue("subscriptionId")
	if _, ok := s.requireExistingSubscription(w, r, "Microsoft.Resources/resources/read", subID); !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": []any{}})
}

func (s *Service) listSubProvider(armType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !requireAPIVersion(w, r) {
			return
		}
		subID := r.PathValue("subscriptionId")
		if _, ok := s.requireExistingSubscription(w, r, "Microsoft.Resources/resources/read", subID); !ok {
			return
		}
		rows, err := s.Store.ListProviderResourcesInSubscription(armType, subID)
		if err != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		value := make([]map[string]any, 0, len(rows))
		for _, row := range rows {
			value = append(value, armResourceJSON(row, armType))
		}
		writeJSON(w, http.StatusOK, map[string]any{"value": value})
	}
}

func armResourceJSON(row store.ProviderResource, armType string) map[string]any {
	return map[string]any{
		"id":       "/subscriptions/" + row.SubscriptionID + "/resourceGroups/" + row.ResourceGroup + "/providers/" + armType + "/" + row.Name,
		"name":     row.Name,
		"type":     armType,
		"location": row.Location,
		"properties": map[string]any{
			"provisioningState": "Succeeded",
		},
	}
}

func (s *Service) listStorageAccounts(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	subID := r.PathValue("subscriptionId")
	if _, ok := s.requireExistingSubscription(w, r, "Microsoft.Storage/storageAccounts/read", subID); !ok {
		return
	}
	rows, err := s.Store.ListStorageAccountsInSubscription(subID)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	value := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		item := map[string]any{
			"id":       "/subscriptions/" + row.SubscriptionID + "/resourceGroups/" + row.ResourceGroup + "/providers/Microsoft.Storage/storageAccounts/" + row.Name,
			"name":     row.Name,
			"type":     "Microsoft.Storage/storageAccounts",
			"location": row.Location,
		}
		containers, _ := s.Store.ListContainers(row.Name)
		if len(containers) > 0 {
			item["properties"] = map[string]any{"containerCount": len(containers)}
		}
		value = append(value, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (s *Service) listWebSites(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	subID := r.PathValue("subscriptionId")
	if _, ok := s.requireExistingSubscription(w, r, "Microsoft.Web/sites/read", subID); !ok {
		return
	}
	web, err := s.Store.ListProviderResourcesInSubscription("Microsoft.Web/sites", subID)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	value := make([]map[string]any, 0)
	for _, row := range web {
		item := armResourceJSON(row, "Microsoft.Web/sites")
		item["kind"] = "app"
		value = append(value, item)
	}
	apps, err := s.Store.ListFunctionAppsInSubscription(subID)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	for _, app := range apps {
		value = append(value, map[string]any{
			"id":       "/subscriptions/" + app.SubscriptionID + "/resourceGroups/" + app.ResourceGroup + "/providers/Microsoft.Web/sites/" + app.Name,
			"name":     app.Name,
			"type":     "Microsoft.Web/sites",
			"kind":     "functionapp",
			"location": app.Location,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"value": value})
}

func (s *Service) queryResourceGraph(w http.ResponseWriter, r *http.Request) {
	if !requireAPIVersion(w, r) {
		return
	}
	p, ok := s.principal(r.Context())
	if !ok {
		azerrors.Unauthenticated(w, "")
		return
	}
	if !p.AllowsARM() {
		azerrors.InvalidAuthenticationTokenAudience(w, "")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		azerrors.BadRequest(w, "unable to read body")
		return
	}
	var req struct {
		Query         string   `json:"query"`
		Subscriptions []string `json:"subscriptions"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			azerrors.BadRequest(w, "invalid JSON body")
			return
		}
	}
	subs := uniqueNonEmpty(req.Subscriptions)
	if len(subs) == 0 && strings.TrimSpace(s.SubscriptionID) != "" {
		subs = []string{s.SubscriptionID}
	}
	allowed := make([]string, 0, len(subs))
	for _, sub := range subs {
		ok, err := s.Authz.Evaluate(p.ID, p.IsRoot, "Microsoft.ResourceGraph/resources/read", "/subscriptions/"+sub)
		if err != nil {
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		if ok {
			allowed = append(allowed, sub)
		}
	}
	if len(allowed) == 0 {
		azerrors.Forbidden(w, "")
		return
	}
	table, typeFilter, limit := parseARGQuery(req.Query)
	rows, err := s.Store.ListARGResources(table, typeFilter)
	if err != nil {
		azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
		return
	}
	rows = filterARGBySubscriptions(rows, allowed, p.IsRoot)
	if limit > 0 && limit < len(rows) {
		rows = rows[:limit]
	}
	if rows == nil {
		rows = []map[string]any{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"totalRecords":    len(rows),
		"count":           len(rows),
		"data":            rows,
		"resultTruncated": "false",
	})
}

func parseEqualityFilter(filter, field string) string {
	if strings.TrimSpace(filter) == "" {
		return ""
	}
	// Handles the OData forms sent by az resource list, e.g.
	// "resourceGroup eq 'rg-name'" or "resourceType eq 'Microsoft.X/y'".
	parts := strings.Split(filter, " and ")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		lower := strings.ToLower(part)
		needle := strings.ToLower(field) + " eq "
		if !strings.HasPrefix(lower, needle) {
			continue
		}
		value := strings.TrimSpace(part[len(needle):])
		value = strings.Trim(value, "'\"")
		return value
	}
	return ""
}

func resourceGroupFromID(id string) string {
	const marker = "/resourceGroups/"
	i := strings.Index(id, marker)
	if i < 0 {
		return ""
	}
	rest := id[i+len(marker):]
	if j := strings.IndexByte(rest, '/'); j >= 0 {
		return rest[:j]
	}
	return rest
}

func uniqueNonEmpty(in []string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func filterARGBySubscriptions(rows []map[string]any, allowed []string, includeEmpty bool) []map[string]any {
	allow := map[string]struct{}{}
	for _, s := range allowed {
		allow[s] = struct{}{}
	}
	out := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		sub, _ := row["subscriptionId"].(string)
		sub = strings.TrimSpace(sub)
		if sub == "" {
			if includeEmpty {
				out = append(out, row)
			}
			continue
		}
		if _, ok := allow[sub]; ok {
			out = append(out, row)
		}
	}
	return out
}

func parseARGQuery(q string) (table, typeFilter string, limit int) {
	q = strings.TrimSpace(q)
	lower := strings.ToLower(q)
	switch {
	case strings.Contains(lower, "securityresources"):
		table = "SecurityResources"
	case strings.Contains(lower, "resources"):
		table = "Resources"
	}
	if i := strings.Index(lower, "type =="); i >= 0 {
		rest := q[i+len("type =="):]
		rest = strings.TrimSpace(rest)
		rest = strings.Trim(rest, `"'`)
		if j := strings.IndexAny(rest, " |"); j >= 0 {
			rest = rest[:j]
		}
		typeFilter = strings.Trim(rest, `"'`)
	}
	if i := strings.Index(lower, "limit "); i >= 0 {
		fmtN := strings.TrimSpace(q[i+6:])
		n, _ := strconv.Atoi(strings.Fields(fmtN + " 0")[0])
		limit = n
	}
	return table, typeFilter, limit
}
