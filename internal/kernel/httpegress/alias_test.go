package httpegress_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/httpegress"
)

func TestLoopbackAliasExactAllowlistAndDial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("alias-ok:" + r.URL.Path))
	}))
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "http://")
	const aliasURL = "http://webhook.lab.test/eventgrid/deliver"

	t.Setenv(httpegress.EnvHTTPAllowlist, aliasURL)
	t.Setenv(httpegress.EnvHTTPLoopbackAliases, "webhook.lab.test="+target)

	if err := httpegress.Allowed(aliasURL); err != nil {
		t.Fatalf("exact allowlisted alias denied: %v", err)
	}
	if err := httpegress.Allowed("http://webhook.lab.test/other"); err == nil {
		t.Fatal("non-allowlisted alias path allowed")
	}
	if err := httpegress.Allowed("http://other.lab.test/eventgrid/deliver"); err == nil {
		t.Fatal("unknown alias host allowed")
	}

	client := httpegress.Client(2 * time.Second)
	res, err := client.Get(aliasURL)
	if err != nil {
		t.Fatalf("alias delivery request failed: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("alias delivery status %d", res.StatusCode)
	}
}

func TestLoopbackAliasRejectsNonLoopbackTarget(t *testing.T) {
	const aliasURL = "http://webhook.lab.test/eventgrid/deliver"
	t.Setenv(httpegress.EnvHTTPAllowlist, aliasURL)
	t.Setenv(httpegress.EnvHTTPLoopbackAliases, "webhook.lab.test=203.0.113.10:8080")
	if err := httpegress.Allowed(aliasURL); err == nil {
		t.Fatal("alias with non-loopback target allowed")
	}
}
