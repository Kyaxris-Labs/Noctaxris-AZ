package httpegress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	EnvHTTPEgress          = "NOCTAXRIS_AZ_HTTP_EGRESS"
	EnvHTTPAllowlist       = "NOCTAXRIS_AZ_HTTP_ALLOWLIST"
	EnvHTTPLoopbackAliases = "NOCTAXRIS_AZ_HTTP_LOOPBACK_ALIASES"
	EnvHTTPTLSRoots        = "NOCTAXRIS_AZ_HTTP_TLS_ROOTS"
)

// Allowed reports whether destURL may be fetched for lab push/webhook delivery.
// When an allowlist is configured, loopback destinations must also match an
// exact allowlist entry; the unconfigured loopback fallback only exists for
// local development and tests.
func Allowed(destURL string) error {
	u, err := url.Parse(destURL)
	if err != nil {
		return fmt.Errorf("egress: invalid destination url")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("egress: scheme not allowed")
	}
	host := u.Hostname()
	if _, ok := loopbackAliasForHost(host); ok {
		if !exactAllowlisted(destURL) {
			return fmt.Errorf("egress: destination is not allowlisted")
		}
		return nil
	}
	if isLabLocal(u) {
		if strings.TrimSpace(os.Getenv(EnvHTTPAllowlist)) != "" && !exactAllowlisted(destURL) {
			return fmt.Errorf("egress: destination is not allowlisted")
		}
		return nil
	}
	if !egressEnabled() {
		return fmt.Errorf("egress: external delivery is disabled")
	}
	if !exactAllowlisted(destURL) {
		return fmt.Errorf("egress: destination is not allowlisted")
	}
	if isPrivateOrMetadataHost(host) {
		return fmt.Errorf("egress: destination host is not allowed")
	}
	return nil
}

// Client returns an HTTP client that denies redirects and pins dial to non-private IPs.
func Client(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = PinnedDialContext
	if tlsCfg := tlsClientRoots(); tlsCfg != nil {
		transport.TLSClientConfig = tlsCfg
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return fmt.Errorf("egress: redirects are not allowed")
		},
	}
}

// tlsClientRoots loads the optional lab webhook receiver CA bundle. When set,
// HTTPS webhook delivery verifies against the system pool plus this bundle so
// an allowlisted receiver hostname can use a private CA certificate in an
// offline lab. An unreadable or empty bundle fails closed (no trusted roots).
func tlsClientRoots() *tls.Config {
	path := strings.TrimSpace(os.Getenv(EnvHTTPTLSRoots))
	if path == "" {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: x509.NewCertPool()}
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(raw) {
		pool = x509.NewCertPool()
	}
	return &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}
}

// PinnedDialContext resolves addr, rejects unsafe IPs at dial time, and connects to a validated address.
func PinnedDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("egress: dial addr: %w", err)
	}
	var dialer net.Dialer
	if target, ok := loopbackAliasForHost(host); ok {
		return dialer.DialContext(ctx, network, target)
	}
	// Lab-local emulator/httptest endpoints bind on loopback with an explicit port.
	if host == "127.0.0.1" || host == "localhost" {
		return dialer.DialContext(ctx, network, addr)
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			return nil, fmt.Errorf("egress: resolve dial host: %w", err)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("egress: no addresses for %s", host)
	}
	var last error
	for _, ip := range ips {
		if ipUnsafe(ip) {
			last = fmt.Errorf("egress: private/metadata address denied")
			continue
		}
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	if last == nil {
		last = fmt.Errorf("egress: private/metadata address denied")
	}
	return nil, last
}

func egressEnabled() bool {
	v := os.Getenv(EnvHTTPEgress)
	return v == "1" || strings.EqualFold(v, "true")
}

func exactAllowlisted(dest string) bool {
	raw := strings.TrimSpace(os.Getenv(EnvHTTPAllowlist))
	for _, p := range strings.Split(raw, ",") {
		if strings.TrimSpace(p) == dest {
			return true
		}
	}
	return false
}

// loopbackAliasForHost maps an operator-configured synthetic delivery host to
// a loopback listener addr (host:port). Aliases only ever target loopback.
func loopbackAliasForHost(host string) (string, bool) {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" {
		return "", false
	}
	for _, entry := range strings.Split(os.Getenv(EnvHTTPLoopbackAliases), ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		name, target, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
		name = strings.Trim(name, "[]")
		if name != host {
			continue
		}
		th, tp, err := net.SplitHostPort(strings.TrimSpace(target))
		if err != nil || tp == "" {
			return "", false
		}
		if th != "127.0.0.1" && th != "localhost" && th != "::1" {
			return "", false
		}
		return net.JoinHostPort(th, tp), true
	}
	return "", false
}

func isLabLocal(u *url.URL) bool {
	host := u.Hostname()
	port := u.Port()
	// Explicit-port loopback only (httptest and API :4599). Bare localhost/127.0.0.1 without a port stays gated.
	if port == "" {
		return false
	}
	return host == "127.0.0.1" || host == "localhost"
}

func isPrivateOrMetadataHost(host string) bool {
	if strings.EqualFold(host, "metadata.google.internal") ||
		strings.EqualFold(host, "169.254.169.254") ||
		strings.EqualFold(host, "metadata") ||
		strings.EqualFold(host, "metadata.azure.com") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ipUnsafe(ip)
	}
	ips, err := net.LookupIP(host)
	if err != nil || len(ips) == 0 {
		// Unresolvable names are not treated as private here; PinnedDialContext enforces at dial time.
		return false
	}
	for _, ip := range ips {
		if ipUnsafe(ip) {
			return true
		}
	}
	return false
}

func ipUnsafe(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
}
