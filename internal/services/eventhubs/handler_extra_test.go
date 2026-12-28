package eventhubs_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/eventhubs"
)

func ehJSON(t *testing.T, client *http.Client, method, url, token, body string) (int, map[string]any) {
	t.Helper()
	code, raw := ehDo(t, client, method, url, token, body)
	if len(strings.TrimSpace(string(raw))) == 0 {
		return code, nil
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("%s %s: invalid json %v body=%s", method, url, err, raw)
	}
	return code, doc
}

func TestEventHubsARMManagementCRUDAndRules(t *testing.T) {
	st := openEHStore(t)
	h := &eventhubs.Handler{
		Store:           st,
		Auth:            &authn.Authenticator{RootClientID: "r", RootAccessToken: "tok"},
		Authz:           &authz.Evaluator{Assignments: st},
		AMQPListenAddr:  "127.0.0.1:5672",
		AMQPSListenAddr: "127.0.0.1:15671",
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := srv.Client()

	nsBase := "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces"
	nsURL := srv.URL + nsBase + "/ns1"
	code, doc := ehJSON(t, client, http.MethodPut, nsURL, "tok", `{"location":"eastus","sku":{"name":"Standard","tier":"Standard","capacity":1},"properties":{"disableLocalAuth":true,"retentionInDays":3}}`)
	if code != 200 || doc["name"] != "ns1" {
		t.Fatalf("put ns %d %#v", code, doc)
	}
	// Namespace list (subscription + resource group).
	code, list := ehJSON(t, client, http.MethodGet, srv.URL+"/subscriptions/s/providers/Microsoft.EventHub/namespaces", "tok", "")
	if code != 200 || len(list["value"].([]any)) != 1 {
		t.Fatalf("list ns sub %d %#v", code, list)
	}
	code, list = ehJSON(t, client, http.MethodGet, srv.URL+nsBase, "tok", "")
	if code != 200 || len(list["value"].([]any)) != 1 {
		t.Fatalf("list ns rg %d %#v", code, list)
	}

	// Hub create/list/get/update/delete.
	hubURL := nsURL + "/eventhubs/hub1"
	code, hub := ehJSON(t, client, http.MethodPut, hubURL, "tok", `{"properties":{"partitionCount":3,"messageRetentionInDays":2}}`)
	if code != 200 || hub["name"] != "hub1" {
		t.Fatalf("put hub %d %#v", code, hub)
	}
	hp := hub["properties"].(map[string]any)
	if hp["partitionCount"] != float64(3) || len(hp["partitionIds"].([]any)) != 3 {
		t.Fatalf("hub props %#v", hp)
	}
	code, hub = ehJSON(t, client, http.MethodGet, hubURL, "tok", "")
	if code != 200 || hub["properties"].(map[string]any)["partitionCount"] != float64(3) {
		t.Fatalf("get hub %d %#v", code, hub)
	}
	code, hub = ehJSON(t, client, http.MethodPut, hubURL, "tok", `{"properties":{"messageRetentionInDays":4}}`)
	if code != 200 || hub["properties"].(map[string]any)["partitionCount"] != float64(3) ||
		hub["properties"].(map[string]any)["messageRetentionInDays"] != float64(4) {
		t.Fatalf("update hub preserve partitions %d %#v", code, hub)
	}
	code, list = ehJSON(t, client, http.MethodGet, nsURL+"/eventhubs", "tok", "")
	if code != 200 || len(list["value"].([]any)) != 1 {
		t.Fatalf("list hubs %d %#v", code, list)
	}

	// Consumer groups: $Default always present; create/get/list/delete; $Default protected.
	code, list = ehJSON(t, client, http.MethodGet, hubURL+"/consumergroups", "tok", "")
	vals := list["value"].([]any)
	if code != 200 || len(vals) != 1 || vals[0].(map[string]any)["name"] != "$Default" {
		t.Fatalf("default cg list %d %#v", code, list)
	}
	code, cg := ehJSON(t, client, http.MethodGet, hubURL+"/consumergroups/$Default", "tok", "")
	if code != 200 || cg["name"] != "$Default" {
		t.Fatalf("get default cg %d %#v", code, cg)
	}
	code, cg = ehJSON(t, client, http.MethodPut, hubURL+"/consumergroups/cg1", "tok", `{}`)
	if code != 200 || cg["name"] != "cg1" {
		t.Fatalf("put cg %d %#v", code, cg)
	}
	code, cg = ehJSON(t, client, http.MethodGet, hubURL+"/consumergroups/cg1", "tok", "")
	if code != 200 || cg["name"] != "cg1" {
		t.Fatalf("get cg %d %#v", code, cg)
	}
	code, _ = ehJSON(t, client, http.MethodGet, hubURL+"/consumergroups/missing", "tok", "")
	if code != 404 {
		t.Fatalf("get missing cg %d", code)
	}
	code, _ = ehJSON(t, client, http.MethodDelete, hubURL+"/consumergroups/$Default", "tok", "")
	if code != http.StatusConflict {
		t.Fatalf("delete default cg %d", code)
	}
	code, _ = ehJSON(t, client, http.MethodDelete, hubURL+"/consumergroups/cg1", "tok", "")
	if code != 200 {
		t.Fatalf("delete cg %d", code)
	}
	code, _ = ehJSON(t, client, http.MethodDelete, hubURL+"/consumergroups/cg1", "tok", "")
	if code != 404 {
		t.Fatalf("delete missing cg %d", code)
	}

	// Namespace authorization rules + keys.
	rulesBase := nsURL + "/authorizationRules"
	code, list = ehJSON(t, client, http.MethodGet, rulesBase, "tok", "")
	if code != 200 || len(list["value"].([]any)) != 1 ||
		list["value"].([]any)[0].(map[string]any)["name"] != "RootManageSharedAccessKey" {
		t.Fatalf("list ns rules %d %#v", code, list)
	}
	code, rule := ehJSON(t, client, http.MethodGet, rulesBase+"/RootManageSharedAccessKey", "tok", "")
	if code != 200 || rule["name"] != "RootManageSharedAccessKey" {
		t.Fatalf("get root rule %d %#v", code, rule)
	}
	code, keys := ehJSON(t, client, http.MethodPost, rulesBase+"/RootManageSharedAccessKey/listKeys", "tok", "")
	if code != 200 {
		t.Fatalf("root listKeys %d %#v", code, keys)
	}
	cs, _ := keys["primaryConnectionString"].(string)
	if !strings.HasPrefix(cs, "Endpoint=sb://127.0.0.1:15671/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=") ||
		strings.Contains(cs, "EntityPath=") || strings.Contains(cs, "UseDevelopmentEmulator") {
		t.Fatalf("root connection string %q", cs)
	}
	if pk, _ := keys["primaryKey"].(string); pk == "" {
		t.Fatalf("empty primary key %#v", keys)
	}
	code, rule = ehJSON(t, client, http.MethodPut, rulesBase+"/send-rule", "tok", `{"properties":{"rights":["Send"]}}`)
	if code != 200 || rule["name"] != "send-rule" {
		t.Fatalf("put ns rule %d %#v", code, rule)
	}
	rp := rule["properties"].(map[string]any)
	rights := rp["rights"].([]any)
	if len(rights) != 1 || rights[0] != "Send" {
		t.Fatalf("rule rights %#v", rp)
	}
	code, keys = ehJSON(t, client, http.MethodPost, rulesBase+"/send-rule/listKeys", "tok", "")
	if code != 200 || keys["primaryConnectionString"] == cs {
		t.Fatalf("send rule keys %d %#v", code, keys)
	}
	oldPrimary := keys["primaryKey"].(string)
	code, keys = ehJSON(t, client, http.MethodPost, rulesBase+"/send-rule/regenerateKeys", "tok", `{"keyType":"PrimaryKey"}`)
	if code != 200 || keys["primaryKey"].(string) == oldPrimary {
		t.Fatalf("regenerate key %d keys=%#v old=%s", code, keys, oldPrimary)
	}
	code, _ = ehJSON(t, client, http.MethodDelete, rulesBase+"/RootManageSharedAccessKey", "tok", "")
	if code != http.StatusConflict {
		t.Fatalf("delete root rule %d", code)
	}
	code, _ = ehJSON(t, client, http.MethodDelete, rulesBase+"/send-rule", "tok", "")
	if code != 200 {
		t.Fatalf("delete ns rule %d", code)
	}
	code, _ = ehJSON(t, client, http.MethodGet, rulesBase+"/missing", "tok", "")
	if code != 404 {
		t.Fatalf("get missing rule %d", code)
	}
	code, _ = ehJSON(t, client, http.MethodPost, rulesBase+"/missing/listKeys", "tok", "")
	if code != 404 {
		t.Fatalf("missing rule listKeys %d", code)
	}

	// Hub authorization rules + keys (EntityPath appended).
	hrules := hubURL + "/authorizationRules"
	code, rule = ehJSON(t, client, http.MethodPut, hrules+"/hub-listen", "tok", `{"properties":{"rights":["Listen"]}}`)
	if code != 200 || rule["name"] != "hub-listen" {
		t.Fatalf("put hub rule %d %#v", code, rule)
	}
	code, list = ehJSON(t, client, http.MethodGet, hrules, "tok", "")
	if code != 200 || len(list["value"].([]any)) != 1 {
		t.Fatalf("list hub rules %d %#v", code, list)
	}
	code, keys = ehJSON(t, client, http.MethodPost, hrules+"/hub-listen/listKeys", "tok", "")
	if code != 200 || !strings.Contains(keys["primaryConnectionString"].(string), "EntityPath=hub1") {
		t.Fatalf("hub rule keys %d %#v", code, keys)
	}
	code, _ = ehJSON(t, client, http.MethodPost, hrules+"/hub-listen/regenerateKeys", "tok", `{"keyType":"SecondaryKey"}`)
	if code != 200 {
		t.Fatalf("hub regenerate %d", code)
	}
	code, _ = ehJSON(t, client, http.MethodDelete, hrules+"/hub-listen", "tok", "")
	if code != 200 {
		t.Fatalf("hub rule delete %d", code)
	}

	// Legacy plaintext connection string format when AMQPS is disabled.
	h.AMQPSListenAddr = "off"
	h.AMQPListenAddr = "127.0.0.1:5672"
	code, keys = ehJSON(t, client, http.MethodPost, rulesBase+"/RootManageSharedAccessKey/listKeys", "tok", "")
	if code != 200 || !strings.Contains(keys["primaryConnectionString"].(string), "Endpoint=sb://127.0.0.1:5672/") ||
		strings.Contains(keys["primaryConnectionString"].(string), "Endpoint=sb://127.0.0.1:5672:") ||
		!strings.Contains(keys["primaryConnectionString"].(string), "UseDevelopmentEmulator=true") {
		t.Fatalf("plaintext keys %d %#v", code, keys)
	}

	// Delete hub, then namespace (cascades).
	code, _ = ehJSON(t, client, http.MethodDelete, hubURL, "tok", "")
	if code != 200 {
		t.Fatalf("delete hub %d", code)
	}
	code, _ = ehJSON(t, client, http.MethodGet, hubURL, "tok", "")
	if code != 404 {
		t.Fatalf("get deleted hub %d", code)
	}
	code, _ = ehJSON(t, client, http.MethodDelete, nsURL, "tok", "")
	if code != 200 {
		t.Fatalf("delete ns %d", code)
	}
	code, _ = ehJSON(t, client, http.MethodGet, nsURL, "tok", "")
	if code != 404 {
		t.Fatalf("get deleted ns %d", code)
	}
}

func TestEventHubsARMErrorsAndRBAC(t *testing.T) {
	st := openEHStore(t)
	if err := st.EnsureRoot("00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002", "root"); err != nil {
		t.Fatal(err)
	}
	es := &entra.Service{Store: st, TenantID: "00000000-0000-0000-0000-000000000001", PublicBase: "http://127.0.0.1:4599"}
	h := &eventhubs.Handler{
		Store: st,
		Auth: &authn.Authenticator{
			RootClientID: "r", RootAccessToken: "tok",
			Tokens: st, JWT: es,
		},
		Authz: &authz.Evaluator{Assignments: st},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := srv.Client()

	nsURL := srv.URL + "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns1"
	if code, _ := ehJSON(t, client, http.MethodGet, nsURL, "", ""); code != 401 {
		t.Fatalf("missing bearer %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodGet, nsURL, "tok", ""); code != 404 {
		t.Fatalf("missing ns %d", code)
	}
	// Non-ARM (Graph) audience token denied on ARM route.
	graphTok, _, err := es.MintAccessToken("nobody", authn.AudienceGraph)
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := ehJSON(t, client, http.MethodGet, nsURL, graphTok, ""); code != 403 && code != 401 {
		t.Fatalf("graph token on ARM %d", code)
	}
	// Create namespace as root.
	if code, _ := ehJSON(t, client, http.MethodPut, nsURL, "tok", `{"location":"eastus"}`); code != 200 {
		t.Fatalf("put ns %d", code)
	}
	// Contributor can read/write control plane and list keys.
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-contrib", Scope: "/subscriptions/s/resourceGroups/rg",
		RoleDefinitionID: authz.RoleContributor, PrincipalID: "contrib", PrincipalType: "User",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-reader", Scope: "/subscriptions/s/resourceGroups/rg",
		RoleDefinitionID: authz.RoleReader, PrincipalID: "reader", PrincipalType: "User",
	}); err != nil {
		t.Fatal(err)
	}
	contribTok, _, err := es.MintAccessToken("contrib", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	readerTok, _, err := es.MintAccessToken("reader", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	if code, body := ehJSON(t, client, http.MethodGet, nsURL, contribTok, ""); code != 200 {
		t.Fatalf("contributor get ns %d %#v", code, body)
	}
	if code, body := ehJSON(t, client, http.MethodPut, nsURL+"/eventhubs/hub1", contribTok, `{}`); code != 200 {
		t.Fatalf("contributor put hub %d %#v", code, body)
	}
	if code, body := ehJSON(t, client, http.MethodGet, nsURL+"/eventhubs", readerTok, ""); code != 200 {
		t.Fatalf("reader list hubs %d %#v", code, body)
	}
	if code, _ := ehJSON(t, client, http.MethodPut, nsURL+"/eventhubs/hub2", readerTok, `{}`); code != 403 {
		t.Fatalf("reader put hub %d", code)
	}
	if code, body := ehJSON(t, client, http.MethodPost, nsURL+"/authorizationRules/RootManageSharedAccessKey/listKeys", contribTok, ""); code != 200 {
		t.Fatalf("contributor listKeys %d %#v", code, body)
	}
	if code, _ := ehJSON(t, client, http.MethodPost, nsURL+"/authorizationRules/RootManageSharedAccessKey/listKeys", readerTok, ""); code != 403 {
		t.Fatalf("reader listKeys %d", code)
	}
	// Hub / CG / rules error paths.
	if code, _ := ehJSON(t, client, http.MethodPut, srv.URL+"/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/missing/eventhubs/h", "tok", `{}`); code != 404 {
		t.Fatalf("hub missing ns %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodPut, nsURL+"/eventhubs/hub1/consumergroups/cg1", "tok", `{}`); code != 200 {
		t.Fatalf("put cg %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodPut, nsURL+"/eventhubs/missing/consumergroups/cg1", "tok", `{}`); code != 404 {
		t.Fatalf("cg missing hub %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodPut, nsURL+"/authorizationRules/bad", "tok", `{"properties":{"rights":["Nope"]}}`); code != 400 {
		t.Fatalf("invalid rights %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodPost, nsURL+"/authorizationRules/nope/regenerateKeys", "tok", `{"keyType":"PrimaryKey"}`); code != 404 {
		t.Fatalf("regenerate missing rule %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodGet, nsURL+"/eventhubs/hub1/authorizationRules/nope", "tok", ""); code != 404 {
		t.Fatalf("get missing hub rule %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodDelete, nsURL+"/eventhubs/hub1/authorizationRules/nope", "tok", ""); code != 404 {
		t.Fatalf("delete missing hub rule %d", code)
	}
	// Missing namespace data-plane legacy route returns 404 for root.
	if code, _ := ehJSON(t, client, http.MethodGet, srv.URL+"/eventhubs/missing/hubs/hub1/messages", "tok", ""); code != 404 {
		t.Fatalf("legacy missing ns %d", code)
	}
}
