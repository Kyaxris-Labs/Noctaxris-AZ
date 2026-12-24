package eventhubs_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/eventhubs"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

type ehStreamItem struct {
	ID           int64  `json:"id"`
	PartitionID  string `json:"partitionId"`
	EnqueuedTime string `json:"enqueuedTime"`
	Body         string `json:"body"`
}

type ehStreamResponse struct {
	Value []ehStreamItem `json:"value"`
}

func openEHStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(dir + "/master.key")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir+"/data", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func ehDo(t *testing.T, client *http.Client, method, url, token, body string) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

func decodeEHStream(t *testing.T, body []byte) []ehStreamItem {
	t.Helper()
	var out ehStreamResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("stream JSON %v body=%s", err, body)
	}
	return out.Value
}

func TestEventHubsNamespacePropertiesPersistence(t *testing.T) {
	st := openEHStore(t)
	h := &eventhubs.Handler{Store: st, Auth: &authn.Authenticator{RootClientID: "r", RootAccessToken: "tok"}}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := srv.Client()

	nsURL := srv.URL + "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns1"
	body := `{"location":"westus","sku":{"name":"Standard","tier":"Standard","capacity":1},"properties":{"disableLocalAuth":true,"retentionInDays":3}}`
	code, respBody := ehDo(t, client, http.MethodPut, nsURL, "tok", body)
	if code != http.StatusOK {
		t.Fatalf("put ns status=%d body=%s", code, respBody)
	}
	var putResp map[string]any
	if err := json.Unmarshal(respBody, &putResp); err != nil {
		t.Fatal(err)
	}
	props, _ := putResp["properties"].(map[string]any)
	if props["disableLocalAuth"] != true || props["retentionInDays"] != float64(3) {
		t.Fatalf("put properties %#v", props)
	}
	sku, _ := props["sku"].(map[string]any)
	if sku["name"] != "Standard" {
		t.Fatalf("put sku %#v", sku)
	}
	if props["provisioningState"] != "Succeeded" {
		t.Fatalf("put provisioningState %#v", props)
	}

	code, getBody := ehDo(t, client, http.MethodGet, nsURL, "tok", "")
	if code != http.StatusOK {
		t.Fatalf("get ns status=%d body=%s", code, getBody)
	}
	var getResp map[string]any
	if err := json.Unmarshal(getBody, &getResp); err != nil {
		t.Fatal(err)
	}
	if getResp["location"] != "westus" || getResp["name"] != "ns1" || getResp["type"] != "Microsoft.EventHub/namespaces" {
		t.Fatalf("get namespace %#v", getResp)
	}
	getProps, _ := getResp["properties"].(map[string]any)
	if getProps["disableLocalAuth"] != true || getProps["retentionInDays"] != float64(3) ||
		getProps["provisioningState"] != "Succeeded" {
		t.Fatalf("get properties %#v", getProps)
	}
	getSKU, _ := getProps["sku"].(map[string]any)
	if getSKU["name"] != "Standard" || getSKU["tier"] != "Standard" || getSKU["capacity"] != float64(1) {
		t.Fatalf("get sku %#v", getSKU)
	}

	update := `{"location":"eastus","properties":{"disableLocalAuth":false,"retentionInDays":7,"sku":{"name":"Premium","tier":"Premium","capacity":2}}}`
	code, respBody = ehDo(t, client, http.MethodPut, nsURL, "tok", update)
	if code != http.StatusOK {
		t.Fatalf("update ns status=%d body=%s", code, respBody)
	}
	_, getBody = ehDo(t, client, http.MethodGet, nsURL, "tok", "")
	_ = json.Unmarshal(getBody, &getResp)
	getProps, _ = getResp["properties"].(map[string]any)
	if getProps["disableLocalAuth"] != false || getProps["retentionInDays"] != float64(7) {
		t.Fatalf("updated properties %#v", getProps)
	}
	getSKU, _ = getProps["sku"].(map[string]any)
	if getSKU["name"] != "Premium" {
		t.Fatalf("updated sku %#v", getSKU)
	}

	location, propsJSON, ok, err := st.GetEventHubsNamespaceWithProperties("s", "rg", "ns1")
	if err != nil || !ok || location != "eastus" || !strings.Contains(propsJSON, `"disableLocalAuth":false`) {
		t.Fatalf("stored properties location=%q json=%s ok=%v err=%v", location, propsJSON, ok, err)
	}
}

func TestEventHubsRetainedStreamNonDestructiveAndPartitionFilter(t *testing.T) {
	st := openEHStore(t)
	h := &eventhubs.Handler{Store: st, Auth: &authn.Authenticator{RootClientID: "r", RootAccessToken: "tok"}}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := srv.Client()

	nsURL := srv.URL + "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns1"
	if code, body := ehDo(t, client, http.MethodPut, nsURL, "tok", `{"location":"eastus"}`); code != http.StatusOK {
		t.Fatalf("put ns %d %s", code, body)
	}
	if code, body := ehDo(t, client, http.MethodPut, nsURL+"/eventhubs/hub1", "tok", `{}`); code != http.StatusOK {
		t.Fatalf("put hub %d %s", code, body)
	}

	post := func(partition, payload string) {
		t.Helper()
		code, body := ehDo(t, client, http.MethodPost,
			srv.URL+"/eventhubs/ns1/hubs/hub1/messages?partition="+partition, "tok", payload)
		if code != http.StatusCreated {
			t.Fatalf("post %s %d %s", payload, code, body)
		}
	}
	post("0", "first")
	post("1", "second")
	post("0", "third")

	messagesURL := srv.URL + "/eventhubs/ns1/hubs/hub1/messages"
	code, body := ehDo(t, client, http.MethodGet, messagesURL, "tok", "")
	if code != http.StatusOK {
		t.Fatalf("get messages %d %s", code, body)
	}
	firstRead := decodeEHStream(t, body)
	if len(firstRead) != 3 {
		t.Fatalf("want 3 retained events, got %#v", firstRead)
	}
	wantBodies := []string{"first", "second", "third"}
	wantParts := []string{"0", "1", "0"}
	seenIDs := map[int64]bool{}
	for i, item := range firstRead {
		if item.Body != wantBodies[i] || item.PartitionID != wantParts[i] || item.ID <= 0 || item.EnqueuedTime == "" {
			t.Fatalf("item %d %#v", i, item)
		}
		if seenIDs[item.ID] {
			t.Fatalf("duplicate id %#v", firstRead)
		}
		seenIDs[item.ID] = true
	}

	for i := 0; i < 2; i++ {
		code, againBody := ehDo(t, client, http.MethodGet, messagesURL, "tok", "")
		if code != http.StatusOK {
			t.Fatalf("reread %d status=%d %s", i, code, againBody)
		}
		again := decodeEHStream(t, againBody)
		if len(again) != 3 {
			t.Fatalf("reread %d lost events: %#v", i, again)
		}
		for j, item := range again {
			if item.ID != firstRead[j].ID || item.Body != firstRead[j].Body {
				t.Fatalf("reread %d changed item %d: %#v vs %#v", i, j, item, firstRead[j])
			}
		}
	}

	code, body = ehDo(t, client, http.MethodGet, messagesURL+"?partition=1", "tok", "")
	if code != http.StatusOK {
		t.Fatalf("partition filter %d %s", code, body)
	}
	part1 := decodeEHStream(t, body)
	if len(part1) != 1 || part1[0].Body != "second" || part1[0].PartitionID != "1" {
		t.Fatalf("partition filter result %#v", part1)
	}

	code, body = ehDo(t, client, http.MethodGet, messagesURL+"?partition=0", "tok", "")
	if code != http.StatusOK {
		t.Fatalf("partition 0 filter %d %s", code, body)
	}
	part0 := decodeEHStream(t, body)
	if len(part0) != 2 || part0[0].Body != "first" || part0[1].Body != "third" {
		t.Fatalf("partition 0 result %#v", part0)
	}

	capturedURL := srv.URL + "/eventhubs/ns1/hubs/hub1/capturedEvents"
	code, body = ehDo(t, client, http.MethodGet, capturedURL, "tok", "")
	if code != http.StatusOK {
		t.Fatalf("capturedEvents %d %s", code, body)
	}
	captured := decodeEHStream(t, body)
	if len(captured) != 3 {
		t.Fatalf("capturedEvents list %#v", captured)
	}
	code, body = ehDo(t, client, http.MethodGet, capturedURL, "tok", "")
	if code != http.StatusOK || len(decodeEHStream(t, body)) != 3 {
		t.Fatalf("capturedEvents reread %d %s", code, body)
	}
	code, body = ehDo(t, client, http.MethodGet, capturedURL+"?partition=1", "tok", "")
	if code != http.StatusOK {
		t.Fatalf("capturedEvents partition %d %s", code, body)
	}
	if got := decodeEHStream(t, body); len(got) != 1 || got[0].Body != "second" {
		t.Fatalf("capturedEvents partition result %#v", got)
	}

	post("0", "fourth")
	code, body = ehDo(t, client, http.MethodGet, messagesURL, "tok", "")
	if code != http.StatusOK || len(decodeEHStream(t, body)) != 4 {
		t.Fatalf("after fourth post %d %s", code, body)
	}
}

func TestEventHubsNamespaceScopedDataPlaneRoles(t *testing.T) {
	st := openEHStore(t)
	if err := st.EnsureRoot("00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002", "root"); err != nil {
		t.Fatal(err)
	}
	es := &entra.Service{Store: st, TenantID: "00000000-0000-0000-0000-000000000001", PublicBase: "http://127.0.0.1:4599"}
	h := &eventhubs.Handler{
		Store: st,
		Auth: &authn.Authenticator{
			RootClientID:    "r",
			RootAccessToken: "tok",
			Tokens:          st,
			JWT:             es,
		},
		Authz: &authz.Evaluator{Assignments: st},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := srv.Client()

	nsURL := srv.URL + "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns1"
	if code, body := ehDo(t, client, http.MethodPut, nsURL, "tok", `{"location":"eastus"}`); code != http.StatusOK {
		t.Fatalf("put ns %d %s", code, body)
	}
	if code, body := ehDo(t, client, http.MethodPut, nsURL+"/eventhubs/hub1", "tok", `{}`); code != http.StatusOK {
		t.Fatalf("put hub %d %s", code, body)
	}

	nsScope := "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns1"
	rgScope := "/subscriptions/s/resourceGroups/rg"
	assignments := []authz.Assignment{
		{ID: "ra-ns-sender", Scope: nsScope, RoleDefinitionID: authz.RoleEventHubsDataSender, PrincipalID: "ns-sender", PrincipalType: "User"},
		{ID: "ra-ns-recv", Scope: nsScope, RoleDefinitionID: authz.RoleEventHubsDataReceiver, PrincipalID: "ns-recv", PrincipalType: "User"},
		{ID: "ra-rg-recv", Scope: rgScope, RoleDefinitionID: authz.RoleEventHubsDataReceiver, PrincipalID: "rg-recv", PrincipalType: "User"},
		{ID: "ra-owner", Scope: rgScope, RoleDefinitionID: authz.RoleOwner, PrincipalID: "owner", PrincipalType: "User"},
		{ID: "ra-contrib", Scope: nsScope, RoleDefinitionID: authz.RoleContributor, PrincipalID: "contrib", PrincipalType: "User"},
	}
	for _, a := range assignments {
		if err := st.UpsertRoleAssignment(a); err != nil {
			t.Fatal(err)
		}
	}
	token := func(id string, aud string) string {
		t.Helper()
		tok, _, err := es.MintAccessToken(id, aud)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	nsSenderTok := token("ns-sender", authn.AudienceEventHubs)
	nsRecvTok := token("ns-recv", authn.AudienceEventHubs)
	rgRecvTok := token("rg-recv", authn.AudienceEventHubs)
	ownerTok := token("owner", authn.AudienceARM)
	contribTok := token("contrib", authn.AudienceARM)

	messagesURL := srv.URL + "/eventhubs/ns1/hubs/hub1/messages"
	capturedURL := srv.URL + "/eventhubs/ns1/hubs/hub1/capturedEvents"

	code, body := ehDo(t, client, http.MethodPost, messagesURL+"?partition=0", nsSenderTok, "ns-scoped-payload")
	if code != http.StatusCreated {
		t.Fatalf("namespace sender post %d %s", code, body)
	}
	if code, body = ehDo(t, client, http.MethodGet, messagesURL, nsSenderTok, ""); code != http.StatusForbidden {
		t.Fatalf("sender read %d %s", code, body)
	}
	if code, body = ehDo(t, client, http.MethodGet, capturedURL, nsSenderTok, ""); code != http.StatusForbidden {
		t.Fatalf("sender capturedEvents %d %s", code, body)
	}
	if code, body = ehDo(t, client, http.MethodPost, messagesURL, nsRecvTok, "wrong-role"); code != http.StatusForbidden {
		t.Fatalf("receiver send %d %s", code, body)
	}
	for _, label := range []string{"namespace receiver", "inherited RG receiver"} {
		tok := nsRecvTok
		if label == "inherited RG receiver" {
			tok = rgRecvTok
		}
		code, body = ehDo(t, client, http.MethodGet, messagesURL, tok, "")
		if code != http.StatusOK {
			t.Fatalf("%s read %d %s", label, code, body)
		}
		items := decodeEHStream(t, body)
		if len(items) != 1 || items[0].Body != "ns-scoped-payload" {
			t.Fatalf("%s stream %#v", label, items)
		}
		code, body = ehDo(t, client, http.MethodGet, capturedURL, tok, "")
		if code != http.StatusOK || !strings.Contains(string(body), "ns-scoped-payload") {
			t.Fatalf("%s capturedEvents %d %s", label, code, body)
		}
	}
	for _, tc := range []struct {
		name string
		tok  string
	}{
		{"owner", ownerTok},
		{"contributor", contribTok},
	} {
		if code, body = ehDo(t, client, http.MethodPost, messagesURL, tc.tok, "denied"); code != http.StatusForbidden {
			t.Fatalf("%s send %d %s", tc.name, code, body)
		}
		if code, body = ehDo(t, client, http.MethodGet, messagesURL, tc.tok, ""); code != http.StatusForbidden {
			t.Fatalf("%s read %d %s", tc.name, code, body)
		}
		if code, body = ehDo(t, client, http.MethodGet, capturedURL, tc.tok, ""); code != http.StatusForbidden {
			t.Fatalf("%s capturedEvents %d %s", tc.name, code, body)
		}
	}
}

func TestEventHubsNamespaceScopeIsolatedByResourceGroup(t *testing.T) {
	st := openEHStore(t)
	if err := st.UpsertEventHubsNamespace("s", "rg-attacker", "shared", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEventHubsNamespace("s", "rg-victim", "shared", "eastus"); err != nil {
		t.Fatal(err)
	}
	victimKey := store.EventHubNamespaceKey("s", "rg-victim", "shared")
	if err := st.CreateEventHub(victimKey, "hub1", 2); err != nil {
		t.Fatal(err)
	}
	if err := st.EnqueueEventHub(victimKey, "hub1", "0", []byte("victim-secret")); err != nil {
		t.Fatal(err)
	}
	attackerScope := store.EventHubNamespaceKey("s", "rg-attacker", "shared")
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-att-ns", Scope: attackerScope,
		RoleDefinitionID: authz.RoleEventHubsDataReceiver,
		PrincipalID:      "eh-recv", PrincipalType: "User",
	}); err != nil {
		t.Fatal(err)
	}
	h := &eventhubs.Handler{
		Store: st,
		Auth: &authn.Authenticator{
			RootClientID: "r", RootAccessToken: "tok",
			Tokens: directoryTokens{id: "eh-recv"},
		},
		Authz: &authz.Evaluator{Assignments: st},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	for _, suffix := range []string{"/messages", "/capturedEvents"} {
		code, body := ehDo(t, srv.Client(), http.MethodGet, srv.URL+"/eventhubs/shared/hubs/hub1"+suffix, "directory-token", "")
		if code != http.StatusOK {
			t.Fatalf("attacker %s status=%d body=%s", suffix, code, body)
		}
		if strings.Contains(string(body), "victim-secret") {
			t.Fatalf("cross-RG namespace-scope leak on %s: %s", suffix, body)
		}
	}
}
