package servicebus_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/servicebus"
)

func newRulesTestServer(t *testing.T, amqps string) (*httptest.Server, *servicebus.Handler) {
	t.Helper()
	st := openStore(t)
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.UpsertServiceBusNamespace("sub", "rg", "ns1", "eastus"); err != nil {
		t.Fatal(err)
	}
	h := &servicebus.Handler{
		Store:           st,
		Auth:            &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token"},
		AMQPListenAddr:  "127.0.0.1:5672",
		AMQPSListenAddr: amqps,
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, h
}

func doJSON(t *testing.T, method, url, body string, out any) int {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer root-token")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("decode %s %s: %v body=%s", method, url, err, raw)
		}
	}
	return res.StatusCode
}

func TestServiceBusARMCRUDAndAuthorizationRules(t *testing.T) {
	srv, _ := newRulesTestServer(t, "127.0.0.1:5671")
	base := srv.URL + "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ServiceBus/namespaces"

	// Namespace list / create / get / list again.
	var list struct {
		Value []map[string]any `json:"value"`
	}
	if code := doJSON(t, http.MethodGet, srv.URL+"/subscriptions/sub/providers/Microsoft.ServiceBus/namespaces", "", &list); code != 200 || len(list.Value) != 1 {
		t.Fatalf("subscription ns list %d %#v", code, list)
	}
	var ns map[string]any
	if code := doJSON(t, http.MethodPut, base+"/ns1", `{"location":"westus"}`, &ns); code != 200 || ns["name"] != "ns1" {
		t.Fatalf("put ns %d %#v", code, ns)
	}
	if code := doJSON(t, http.MethodGet, base, "", &list); code != 200 || len(list.Value) != 1 {
		t.Fatalf("rg ns list %d %#v", code, list)
	}
	if code := doJSON(t, http.MethodGet, base+"/missing", "", nil); code != 404 {
		t.Fatalf("missing ns %d", code)
	}

	// Queue CRUD with properties and list.
	var queue map[string]any
	if code := doJSON(t, http.MethodPut, base+"/ns1/queues/orders", `{"properties":{"maxDeliveryCount":7,"lockDuration":"PT30S","status":"Active"}}`, &queue); code != 200 {
		t.Fatalf("put queue %d", code)
	}
	props := queue["properties"].(map[string]any)
	if props["maxDeliveryCount"].(float64) != 7 || props["lockDuration"] != "PT30S" {
		t.Fatalf("queue props %#v", props)
	}
	if code := doJSON(t, http.MethodGet, base+"/ns1/queues/orders", "", &queue); code != 200 || queue["name"] != "orders" {
		t.Fatalf("get queue %d %#v", code, queue)
	}
	if code := doJSON(t, http.MethodGet, base+"/ns1/queues/missing", "", nil); code != 404 {
		t.Fatalf("missing queue get %d", code)
	}
	var qlist struct {
		Value []map[string]any `json:"value"`
	}
	if code := doJSON(t, http.MethodGet, base+"/ns1/queues", "", &qlist); code != 200 || len(qlist.Value) != 1 {
		t.Fatalf("queue list %d %#v", code, qlist)
	}
	if code := doJSON(t, http.MethodPut, base+"/ns1/queues/bad", `{"properties":{"maxDeliveryCount":1}}`, nil); code != 200 {
		t.Fatalf("put bad queue %d", code)
	}
	if code := doJSON(t, http.MethodDelete, base+"/ns1/queues/bad", "", nil); code != 200 {
		t.Fatalf("delete queue %d", code)
	}
	if code := doJSON(t, http.MethodDelete, base+"/ns1/queues/bad", "", nil); code != 404 {
		t.Fatalf("delete missing queue %d", code)
	}

	// Namespace rules: implicit root list/get/keys + custom create/update/delete/regenerate.
	var rules struct {
		Value []map[string]any `json:"value"`
	}
	if code := doJSON(t, http.MethodGet, base+"/ns1/authorizationRules", "", &rules); code != 200 || len(rules.Value) != 1 {
		t.Fatalf("root rules %d %#v", code, rules)
	}
	if rules.Value[0]["name"] != "RootManageSharedAccessKey" {
		t.Fatalf("root rule name %#v", rules.Value[0])
	}
	var keys map[string]any
	if code := doJSON(t, http.MethodPost, base+"/ns1/authorizationRules/RootManageSharedAccessKey/listKeys", "", &keys); code != 200 {
		t.Fatalf("root keys %d", code)
	}
	primary := keys["primaryKey"].(string)
	if primary == "" || keys["secondaryKey"] == "" || !strings.Contains(keys["primaryConnectionString"].(string), "Endpoint=sb://127.0.0.1/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=") {
		t.Fatalf("root keys %#v", keys)
	}
	if strings.Contains(keys["primaryConnectionString"].(string), "UseDevelopmentEmulator") {
		t.Fatal("TLS connection string should not set UseDevelopmentEmulator")
	}
	var rule map[string]any
	if code := doJSON(t, http.MethodPut, base+"/ns1/authorizationRules/ns-listen", `{"properties":{"rights":["Listen"]}}`, &rule); code != 200 {
		t.Fatalf("put ns rule %d %#v", code, rule)
	}
	if rp := rule["properties"].(map[string]any)["rights"].([]any); len(rp) != 1 || rp[0] != "Listen" {
		t.Fatalf("rule rights %#v", rule)
	}
	if code := doJSON(t, http.MethodPut, base+"/ns1/authorizationRules/ns-bad", `{"properties":{"rights":["Bogus"]}}`, nil); code != 400 {
		t.Fatalf("bad rights %d", code)
	}
	if code := doJSON(t, http.MethodGet, base+"/ns1/authorizationRules/ns-listen", "", &rule); code != 200 || rule["name"] != "ns-listen" {
		t.Fatalf("get ns rule %d %#v", code, rule)
	}
	if code := doJSON(t, http.MethodGet, base+"/ns1/authorizationRules/missing", "", nil); code != 404 {
		t.Fatalf("missing ns rule %d", code)
	}
	if code := doJSON(t, http.MethodPost, base+"/ns1/authorizationRules/ns-listen/listKeys", "", &keys); code != 200 {
		t.Fatalf("ns rule keys %d", code)
	}
	oldKey := keys["primaryKey"].(string)
	if strings.Contains(keys["primaryConnectionString"].(string), "EntityPath") {
		t.Fatal("namespace rule connection string has EntityPath")
	}
	if code := doJSON(t, http.MethodPost, base+"/ns1/authorizationRules/ns-listen/regenerateKeys", `{"keyType":"PrimaryKey"}`, &keys); code != 200 || keys["primaryKey"] == oldKey {
		t.Fatalf("regenerate ns rule %d %#v", code, keys)
	}
	if code := doJSON(t, http.MethodPost, base+"/ns1/authorizationRules/ns-listen/regenerateKeys", `{"keyType":"SecondaryKey"}`, &keys); code != 200 {
		t.Fatalf("regenerate secondary %d", code)
	}
	if code := doJSON(t, http.MethodDelete, base+"/ns1/authorizationRules/RootManageSharedAccessKey", "", nil); code != 409 {
		t.Fatalf("delete root rule %d", code)
	}
	if code := doJSON(t, http.MethodDelete, base+"/ns1/authorizationRules/ns-listen", "", nil); code != 200 {
		t.Fatalf("delete ns rule %d", code)
	}
	if code := doJSON(t, http.MethodDelete, base+"/ns1/authorizationRules/ns-listen", "", nil); code != 404 {
		t.Fatalf("delete missing ns rule %d", code)
	}

	// Queue rules.
	if code := doJSON(t, http.MethodPut, base+"/ns1/queues/orders/authorizationRules/q-listen", `{"rights":["Listen","Send"]}`, &rule); code != 200 {
		t.Fatalf("put queue rule %d %#v", code, rule)
	}
	if code := doJSON(t, http.MethodGet, base+"/ns1/queues/orders/authorizationRules", "", &rules); code != 200 || len(rules.Value) != 1 {
		t.Fatalf("queue rule list %d %#v", code, rules)
	}
	if code := doJSON(t, http.MethodGet, base+"/ns1/queues/orders/authorizationRules/q-listen", "", &rule); code != 200 {
		t.Fatalf("get queue rule %d", code)
	}
	if code := doJSON(t, http.MethodGet, base+"/ns1/queues/orders/authorizationRules/missing", "", nil); code != 404 {
		t.Fatalf("missing queue rule %d", code)
	}
	if code := doJSON(t, http.MethodPost, base+"/ns1/queues/orders/authorizationRules/q-listen/listKeys", "", &keys); code != 200 {
		t.Fatalf("queue rule keys %d", code)
	}
	if !strings.Contains(keys["primaryConnectionString"].(string), ";EntityPath=orders") {
		t.Fatalf("queue rule connection string %#v", keys)
	}
	oldKey = keys["primaryKey"].(string)
	if code := doJSON(t, http.MethodPost, base+"/ns1/queues/orders/authorizationRules/q-listen/regenerateKeys", `{"keyType":"SecondaryKey"}`, &keys); code != 200 || keys["primaryKey"] != oldKey {
		t.Fatalf("regenerate queue secondary %d %#v", code, keys)
	}
	if code := doJSON(t, http.MethodDelete, base+"/ns1/queues/orders/authorizationRules/q-listen", "", nil); code != 200 {
		t.Fatalf("delete queue rule %d", code)
	}
	if code := doJSON(t, http.MethodDelete, base+"/ns1/queues/orders/authorizationRules/q-listen", "", nil); code != 404 {
		t.Fatalf("delete missing queue rule %d", code)
	}
	// Missing queue rule target -> 404.
	if code := doJSON(t, http.MethodPut, base+"/ns1/queues/missing/authorizationRules/q", `{"rights":["Listen"]}`, nil); code != 404 {
		t.Fatalf("rule on missing queue %d", code)
	}
	if code := doJSON(t, http.MethodGet, base+"/ns1/queues/missing/authorizationRules", "", nil); code != 404 {
		t.Fatalf("rules on missing queue %d", code)
	}

	// Custom connection string route + namespace delete.
	var connDoc map[string]any
	if code := doJSON(t, http.MethodGet, base+"/ns1/connectionString", "", &connDoc); code != 200 {
		t.Fatalf("connectionString %d", code)
	}
	cs, _ := connDoc["connectionString"].(string)
	if !strings.HasPrefix(cs, "Endpoint=sb://127.0.0.1/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=") {
		t.Fatalf("connection string %q", cs)
	}
	if ep, _ := connDoc["endpoint"].(string); !strings.HasPrefix(ep, "amqps://") {
		t.Fatalf("endpoint %q", ep)
	}
	if code := doJSON(t, http.MethodDelete, base+"/ns1", "", nil); code != 200 {
		t.Fatalf("delete ns %d", code)
	}
	if code := doJSON(t, http.MethodDelete, base+"/ns1", "", nil); code != 404 {
		t.Fatalf("delete missing ns %d", code)
	}
}

func TestServiceBusPlaintextConnectionStringAndHTTPPeekDeadLetter(t *testing.T) {
	srv, _ := newRulesTestServer(t, "")
	base := srv.URL + "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ServiceBus/namespaces/ns1"
	var doc map[string]any
	if code := doJSON(t, http.MethodGet, base+"/connectionString", "", &doc); code != 200 {
		t.Fatalf("connectionString %d", code)
	}
	cs := doc["connectionString"].(string)
	if !strings.Contains(cs, "Endpoint=sb://127.0.0.1:5672/;") || !strings.Contains(cs, ";UseDevelopmentEmulator=true") {
		t.Fatalf("plaintext connection string %q", cs)
	}
	if ep := doc["endpoint"].(string); !strings.HasPrefix(ep, "amqps://") {
		t.Fatalf("endpoint %q", ep)
	}
	if code := doJSON(t, http.MethodPut, base+"/queues/q1", `{}`, nil); code != 200 {
		t.Fatalf("put queue %d", code)
	}
	msgURL := srv.URL + "/servicebus/ns1/queues/q1/messages"
	if code := doJSON(t, http.MethodPost, msgURL, `{"kind":"a"}`, nil); code != 201 {
		t.Fatalf("post %d", code)
	}
	if code := doJSON(t, http.MethodPost, msgURL+"?deadLetter=1", `{"kind":"dead"}`, nil); code != 201 {
		t.Fatalf("post dl %d", code)
	}
	// Peek twice must not consume the message.
	var peeked string
	for i := 0; i < 2; i++ {
		req, _ := http.NewRequest(http.MethodGet, msgURL+"?peek=true", nil)
		req.Header.Set("Authorization", "Bearer root-token")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || string(raw) != `{"kind":"a"}` {
			t.Fatalf("peek %d %q", res.StatusCode, raw)
		}
		peeked = string(raw)
	}
	if peeked != `{"kind":"a"}` {
		t.Fatal("peek mismatch")
	}
	// Normal GET consumes only the normal message, not the dead-letter one.
	req, _ := http.NewRequest(http.MethodGet, msgURL, nil)
	req.Header.Set("Authorization", "Bearer root-token")
	res, _ := http.DefaultClient.Do(req)
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(raw) != `{"kind":"a"}` {
		t.Fatalf("get normal %d %q", res.StatusCode, raw)
	}
	// Empty normal queue returns 204 (dead-letter row not mixed in); DLQ returns dead.
	req, _ = http.NewRequest(http.MethodGet, msgURL, nil)
	req.Header.Set("Authorization", "Bearer root-token")
	res, _ = http.DefaultClient.Do(req)
	res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("empty normal queue %d", res.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodGet, msgURL+"?deadLetter=1", nil)
	req.Header.Set("Authorization", "Bearer root-token")
	res, _ = http.DefaultClient.Do(req)
	raw, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || string(raw) != `{"kind":"dead"}` {
		t.Fatalf("dlq get %d %q", res.StatusCode, raw)
	}
	// Peek on empty dead-letter queue returns 204; peek dead letter before consume was possible.
	if code := doJSON(t, http.MethodGet, msgURL+"?peek=1&deadLetter=1", "", nil); code != http.StatusNoContent {
		t.Fatalf("empty dlq peek %d", code)
	}
}
