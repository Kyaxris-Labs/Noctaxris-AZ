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

type armErrorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func TestServiceBusHTTPMessagesMissingQueueNotFound(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if _, err := st.UpsertServiceBusNamespace("sub", "rg", "ns1", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateServiceBusQueue("ns1", "q1"); err != nil {
		t.Fatal(err)
	}

	h := &servicebus.Handler{
		Store:          st,
		Auth:           &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token"},
		AMQPListenAddr: "127.0.0.1:5672",
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	do := func(method, path, body string) (*http.Response, []byte) {
		t.Helper()
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+path, reader)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer root-token")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, b
	}

	// Existing queue keeps send/receive behavior and empty receive returns 204.
	res, b := do(http.MethodPost, "/servicebus/ns1/queues/q1/messages", "hello")
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("post existing queue = %d: %s", res.StatusCode, b)
	}
	res, b = do(http.MethodGet, "/servicebus/ns1/queues/q1/messages", "")
	if res.StatusCode != http.StatusOK || string(b) != "hello" {
		t.Fatalf("get existing queue = %d %q", res.StatusCode, b)
	}
	res, _ = do(http.MethodGet, "/servicebus/ns1/queues/q1/messages", "")
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("empty existing queue = %d, want 204", res.StatusCode)
	}

	// Missing queues return HTTP 404 MessagingEntityNotFound on both routes.
	for _, tc := range []struct {
		name, method, body string
	}{
		{"send", http.MethodPost, "payload"},
		{"receive", http.MethodGet, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, b := do(tc.method, "/servicebus/ns1/queues/ghost/messages", tc.body)
			if res.StatusCode != http.StatusNotFound {
				t.Fatalf("status = %d, want 404: %s", res.StatusCode, b)
			}
			var env armErrorEnvelope
			if err := json.Unmarshal(b, &env); err != nil {
				t.Fatalf("decode error body %q: %v", b, err)
			}
			if env.Error.Code != "MessagingEntityNotFound" {
				t.Fatalf("code = %q, want MessagingEntityNotFound", env.Error.Code)
			}
			if !strings.Contains(env.Error.Message, "MessagingEntityNotFound") {
				t.Fatalf("message = %q", env.Error.Message)
			}
		})
	}
	exists, err := st.ServiceBusQueueExists("ns1", "ghost")
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("HTTP message route implicitly created missing queue")
	}
}
