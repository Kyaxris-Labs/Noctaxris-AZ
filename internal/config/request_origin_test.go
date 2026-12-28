package config

import (
	"crypto/tls"
	"net/http"
	"testing"
)

func TestCANameEnvOverridesStrip(t *testing.T) {
	t.Setenv("NOCTAXRIS_AZ_STRIP_PRODUCT", "1")
	t.Setenv("NOCTAXRIS_AZ_CA_CN", "Route Board")
	t.Setenv("NOCTAXRIS_AZ_CA_ORG", "Route Board")
	if got := LabCACommonName(); got != "Route Board" {
		t.Fatalf("cn=%q", got)
	}
	if got := LabCAOrganization(); got != "Route Board" {
		t.Fatalf("org=%q", got)
	}
}

func TestRequestOriginFollowsHostUnlessPinned(t *testing.T) {
	cfg := Config{ListenAddr: "0.0.0.0:4599"}
	req := httptestRequest("203.0.113.10:59991", false)
	if got := cfg.RequestOrigin(req); got != "http://203.0.113.10:59991" {
		t.Fatalf("origin=%q", got)
	}
	req.TLS = &tls.ConnectionState{}
	if got := cfg.RequestOrigin(req); got != "https://203.0.113.10:59991" {
		t.Fatalf("tls origin=%q", got)
	}
	req.Host = ""
	req.TLS = nil
	if got := cfg.RequestOrigin(req); got != "http://127.0.0.1:4599" {
		t.Fatalf("empty host origin=%q", got)
	}

	cfg.PublicURL = "https://lab.example:8443/"
	req.Host = "203.0.113.10:59991"
	if got := cfg.RequestOrigin(req); got != "https://lab.example:8443" {
		t.Fatalf("public url origin=%q", got)
	}

	cfg = Config{CloudHosts: true, ListenAddr: "127.0.0.1:4599"}
	req.Host = "203.0.113.10:59991"
	if got := cfg.RequestOrigin(req); got != "https://login.microsoftonline.com" {
		t.Fatalf("cloud hosts origin=%q", got)
	}
}

func TestRequestOriginUsesValidForwardedHeaders(t *testing.T) {
	cfg := Config{ListenAddr: "0.0.0.0:4599"}
	req := httptestRequest("127.0.0.1:4599", false)
	req.Header.Set("X-Forwarded-Host", "203.0.113.10:32803")
	req.Header.Set("X-Forwarded-Proto", "https")
	if got := cfg.RequestOrigin(req); got != "https://203.0.113.10:32803" {
		t.Fatalf("forwarded origin=%q", got)
	}
	req.Header.Set("X-Forwarded-Host", "bad host")
	if got := OriginFromRequest(req); got != "" {
		t.Fatalf("invalid forwarded host origin=%q", got)
	}
	req.Header.Del("X-Forwarded-Host")
	req.Header.Set("X-Forwarded-Proto", "gopher")
	if got := OriginFromRequest(req); got != "http://127.0.0.1:4599" {
		t.Fatalf("invalid forwarded proto origin=%q", got)
	}
	req.Header.Set("X-Forwarded-Host", "203.0.113.10:32803")
	req.Header.Set("X-Forwarded-Proto", "http")
	req.Header.Set("X-Forwarded-Prefix", "/proxy/4599/")
	if got := OriginFromRequest(req); got != "http://203.0.113.10:32803/proxy/4599" {
		t.Fatalf("forwarded prefix origin=%q", got)
	}
	req.Header.Set("X-Forwarded-Prefix", "/../bad")
	if got := OriginFromRequest(req); got != "http://203.0.113.10:32803" {
		t.Fatalf("invalid prefix origin=%q", got)
	}
}

func TestRewriteLoopbackOrigin(t *testing.T) {
	raw := "http://127.0.0.1:4599/appconfig/cfg1"
	req := httptestRequest("203.0.113.10:59991", false)
	if got := RewriteLoopbackOrigin(raw, req); got != "http://203.0.113.10:59991/appconfig/cfg1" {
		t.Fatalf("rewrite=%q", got)
	}
	req.TLS = &tls.ConnectionState{}
	if got := RewriteLoopbackOrigin(raw, req); got != "https://203.0.113.10:59991/appconfig/cfg1" {
		t.Fatalf("tls rewrite=%q", got)
	}
	req.Host = ""
	req.TLS = nil
	if got := RewriteLoopbackOrigin(raw, req); got != raw {
		t.Fatalf("empty host rewrite=%q", got)
	}
	other := "https://config.example/appconfig/cfg1"
	req.Host = "203.0.113.10:59991"
	if got := RewriteLoopbackOrigin(other, req); got != other {
		t.Fatalf("non-loopback rewrite=%q", got)
	}
}

func TestLabOIDCIssuersMatchRequiresExactHost(t *testing.T) {
	con := "https://ci.northbeam.dev/_lab/oidc-lab"
	if !LabOIDCIssuersMatch(con, con) {
		t.Fatal("same issuer must match")
	}
	if !LabOIDCIssuersMatch(con, con+"/") {
		t.Fatal("trailing slash on the same lab issuer should normalize")
	}
	if !LabOIDCIssuersMatch("https://CI.NORTHBEAM.DEV:443/_lab/oidc-lab", con) {
		t.Fatal("host case and default port should normalize")
	}
	for _, spoof := range []string{
		"http://127.0.0.1:4599/_lab/oidc-lab",
		"https://127.0.0.1:4599/_lab/oidc-lab",
		"https://localhost:4599/_lab/oidc-lab",
		"https://ci.northbeam.dev:4599/_lab/oidc-lab",
		"https://evil.invalid/_lab/oidc-lab",
		"http://ci.northbeam.dev/_lab/oidc-lab",
	} {
		if LabOIDCIssuersMatch(con, spoof) || LabOIDCIssuersMatch(spoof, con) {
			t.Fatalf("spoofed issuer %q matched %q", spoof, con)
		}
	}
	product := "https://ci.northbeam.dev/_noctaxris-az/oidc-lab"
	if LabOIDCIssuersMatch(con, product) {
		t.Fatal("different lab paths must not match")
	}
	if LabOIDCIssuersMatch(con, "https://ci.northbeam.dev/_lab/oidc-lab/extra") {
		t.Fatal("longer path must not match")
	}
	if LabOIDCIssuersMatch(con, "https://ci.northbeam.dev/_lab/oidc-laboratory") {
		t.Fatal("prefix lookalike must not match")
	}
	gh := "https://token.actions.githubusercontent.com"
	if LabOIDCIssuersMatch(con, gh) || LabOIDCIssuersMatch(gh, con) {
		t.Fatal("unrelated issuer must not match a lab path")
	}
	if !LabOIDCIssuersMatch(gh, gh) {
		t.Fatal("equal unrelated issuers should match")
	}
	if LabOIDCIssuersMatch(gh, gh+"/") {
		t.Fatal("other issuers stay exact strings")
	}
}

func TestNormalizeLabOIDCIssuer(t *testing.T) {
	got, ok := NormalizeLabOIDCIssuer(" https://CI.NORTHBEAM.DEV:443/_lab/oidc-lab/ ")
	if !ok || got != "https://ci.northbeam.dev/_lab/oidc-lab" {
		t.Fatalf("normalized=%q ok=%v", got, ok)
	}
	for _, bad := range []string{
		"",
		"ftp://ci.northbeam.dev/_lab/oidc-lab",
		"https://ci.northbeam.dev/other",
		"https://ci.northbeam.dev/_lab/oidc-lab?x=1",
		"https://user@ci.northbeam.dev/_lab/oidc-lab",
	} {
		if _, ok := NormalizeLabOIDCIssuer(bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func httptestRequest(host string, tlsOn bool) *http.Request {
	req, err := http.NewRequest(http.MethodGet, "http://example.com/", nil)
	if err != nil {
		panic(err)
	}
	req.Host = host
	if tlsOn {
		req.TLS = &tls.ConnectionState{}
	}
	return req
}
