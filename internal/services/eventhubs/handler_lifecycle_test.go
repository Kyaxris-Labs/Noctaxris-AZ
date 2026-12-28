package eventhubs_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/eventhubs"
)

func TestEventHubsConnectionStringEndpointModes(t *testing.T) {
	st := openEHStore(t)
	cases := []struct {
		name       string
		amqps      string
		amqp       string
		wantPrefix string
		wantSuffix string
		wantEP     string
	}{
		{
			name:       "default tls",
			wantPrefix: "Endpoint=sb://127.0.0.1/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=",
			wantEP:     "amqps://127.0.0.1/",
		},
		{
			name:       "explicit 5671 omits port",
			amqps:      "127.0.0.1:5671",
			amqp:       "127.0.0.1:5672",
			wantPrefix: "Endpoint=sb://127.0.0.1/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=",
			wantEP:     "amqps://127.0.0.1/",
		},
		{
			name:       "custom tls port",
			amqps:      "127.0.0.1:15671",
			amqp:       "127.0.0.1:5672",
			wantPrefix: "Endpoint=sb://127.0.0.1:15671/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=",
			wantEP:     "amqps://127.0.0.1:15671/",
		},
		{
			name:       "plaintext only",
			amqps:      "off",
			amqp:       "127.0.0.1:5672",
			wantPrefix: "Endpoint=sb://127.0.0.1:5672/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=",
			wantSuffix: ";UseDevelopmentEmulator=true",
			wantEP:     "amqps://127.0.0.1:5672/",
		},
		{
			name:       "both disabled falls back plaintext",
			amqps:      "off",
			amqp:       "off",
			wantPrefix: "Endpoint=sb://127.0.0.1:5672/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=",
			wantSuffix: ";UseDevelopmentEmulator=true",
			wantEP:     "amqps://127.0.0.1:5672/",
		},
		{
			name:       "empty amqps with explicit amqp",
			amqp:       "127.0.0.1:5673",
			wantPrefix: "Endpoint=sb://127.0.0.1:5673/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=",
			wantSuffix: ";UseDevelopmentEmulator=true",
			wantEP:     "amqps://127.0.0.1:5673/",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &eventhubs.Handler{
				Store:           st,
				Auth:            &authn.Authenticator{RootClientID: "r", RootAccessToken: "tok"},
				Authz:           &authz.Evaluator{Assignments: st},
				AMQPSListenAddr: tc.amqps,
				AMQPListenAddr:  tc.amqp,
			}
			mux := http.NewServeMux()
			h.Register(mux)
			srv := httptest.NewServer(mux)
			defer srv.Close()
			client := srv.Client()
			nsURL := srv.URL + "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns-" + strings.ReplaceAll(tc.name, " ", "-")
			code, _ := ehJSON(t, client, http.MethodPut, nsURL, "tok", `{"location":"eastus"}`)
			if code != 200 {
				t.Fatalf("put ns %d", code)
			}
			code, doc := ehJSON(t, client, http.MethodGet, nsURL+"/connectionString", "tok", "")
			if code != 200 {
				t.Fatalf("connectionString %d %#v", code, doc)
			}
			cs, _ := doc["connectionString"].(string)
			if !strings.HasPrefix(cs, tc.wantPrefix) {
				t.Fatalf("connection string %q want prefix %q", cs, tc.wantPrefix)
			}
			if tc.wantSuffix != "" && !strings.HasSuffix(cs, tc.wantSuffix) {
				t.Fatalf("connection string %q want suffix %q", cs, tc.wantSuffix)
			}
			if tc.wantSuffix == "" && strings.Contains(cs, "UseDevelopmentEmulator") {
				t.Fatalf("unexpected plaintext marker %q", cs)
			}
			if got, _ := doc["endpoint"].(string); got != tc.wantEP {
				t.Fatalf("endpoint %q want %q", got, tc.wantEP)
			}
			// Missing namespace is 404.
			missing := srv.URL + "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/missing-" + strings.ReplaceAll(tc.name, " ", "-") + "/connectionString"
			if code, _ := ehJSON(t, client, http.MethodGet, missing, "tok", ""); code != http.StatusNotFound {
				t.Fatalf("missing namespace connectionString %d", code)
			}
		})
	}
}

func TestEventHubsNamespaceHubPatchAndDeleteLifecycle(t *testing.T) {
	st := openEHStore(t)
	h := &eventhubs.Handler{
		Store:           st,
		Auth:            &authn.Authenticator{RootClientID: "r", RootAccessToken: "tok"},
		Authz:           &authz.Evaluator{Assignments: st},
		AMQPSListenAddr: "127.0.0.1:15671",
		AMQPListenAddr:  "127.0.0.1:5672",
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := srv.Client()

	nsURL := srv.URL + "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns1"
	code, ns := ehJSON(t, client, http.MethodPut, nsURL, "tok", `{"location":"westus","properties":{"disableLocalAuth":true,"retentionInDays":2}}`)
	if code != 200 || ns["location"] != "westus" {
		t.Fatalf("put ns %d %#v", code, ns)
	}
	// PATCH merges incoming properties and preserves existing ones and location.
	code, ns = ehJSON(t, client, http.MethodPatch, nsURL, "tok", `{"properties":{"retentionInDays":5}}`)
	if code != 200 {
		t.Fatalf("patch ns %d %#v", code, ns)
	}
	props := ns["properties"].(map[string]any)
	if props["disableLocalAuth"] != true || props["retentionInDays"] != float64(5) || ns["location"] != "westus" {
		t.Fatalf("patched ns %#v", ns)
	}
	code, _ = ehJSON(t, client, http.MethodPatch, srv.URL+"/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/missing", "tok", `{}`)
	if code != http.StatusNotFound {
		t.Fatalf("patch missing ns %d", code)
	}

	hubURL := nsURL + "/eventhubs/hub1"
	code, _ = ehJSON(t, client, http.MethodPut, hubURL, "tok", `{"properties":{"partitionCount":2}}`)
	if code != 200 {
		t.Fatalf("put hub %d", code)
	}
	code, hub := ehJSON(t, client, http.MethodPatch, hubURL, "tok", `{"properties":{"messageRetentionInDays":5}}`)
	if code != 200 {
		t.Fatalf("patch hub %d %#v", code, hub)
	}
	hp := hub["properties"].(map[string]any)
	if hp["partitionCount"] != float64(2) || hp["messageRetentionInDays"] != float64(5) {
		t.Fatalf("patched hub props %#v", hp)
	}
	if code, _ := ehJSON(t, client, http.MethodGet, nsURL+"/eventhubs/missing", "tok", ""); code != http.StatusNotFound {
		t.Fatalf("get missing hub %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodDelete, nsURL+"/eventhubs/missing", "tok", ""); code != http.StatusNotFound {
		t.Fatalf("delete missing hub %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodDelete, hubURL, "tok", ""); code != 200 {
		t.Fatalf("delete hub %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodGet, hubURL, "tok", ""); code != http.StatusNotFound {
		t.Fatalf("get deleted hub %d", code)
	}
	// Consumer group operations on a missing hub return 404.
	if code, _ := ehJSON(t, client, http.MethodGet, hubURL+"/consumergroups", "tok", ""); code != http.StatusNotFound {
		t.Fatalf("list cg missing hub %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodPut, hubURL+"/consumergroups/cg", "tok", `{}`); code != http.StatusNotFound {
		t.Fatalf("put cg missing hub %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodGet, hubURL+"/consumergroups/cg", "tok", ""); code != http.StatusNotFound {
		t.Fatalf("get cg missing hub %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodDelete, hubURL+"/consumergroups/cg", "tok", ""); code != http.StatusNotFound {
		t.Fatalf("delete cg missing hub %d", code)
	}

	if code, _ := ehJSON(t, client, http.MethodDelete, nsURL, "tok", ""); code != 200 {
		t.Fatalf("delete ns %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodGet, nsURL, "tok", ""); code != http.StatusNotFound {
		t.Fatalf("get deleted ns %d", code)
	}
	if code, _ := ehJSON(t, client, http.MethodDelete, nsURL, "tok", ""); code != http.StatusNotFound {
		t.Fatalf("delete missing ns %d", code)
	}
	// Store assertions verify rows were actually removed.
	if _, ok, err := st.GetEventHubsNamespace("s", "rg", "ns1"); err != nil || ok {
		t.Fatalf("namespace still present ok=%v err=%v", ok, err)
	}
	if names, err := st.ListEventHubsNamespaceNames(); err != nil || len(names) != 0 {
		t.Fatalf("namespace names %#v err=%v", names, err)
	}
}
