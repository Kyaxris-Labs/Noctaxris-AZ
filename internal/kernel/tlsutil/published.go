package tlsutil

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxPublishedIPs = 16
	maxPublishedDNS = 32
)

// PublishedCerts is the TLS-auto leaf. It always names loopback. Request Host
// values and TLS SNI names seen by the listener are added to the next leaf so
// dynamic challenge hostnames and IPs validate without a pre-seeded SAN list.
type PublishedCerts struct {
	mu       sync.Mutex
	ca       *x509.Certificate
	caKey    *ecdsa.PrivateKey
	srvKey   *ecdsa.PrivateKey
	notAfter time.Time
	seen     map[string]net.IP
	dnsNames map[string]struct{}
	current  *tls.Certificate
}

// OpenPublishedCerts loads the TLS-auto CA key and server key.
// A missing CA key returns (nil, nil) so callers keep the static leaf.
func OpenPublishedCerts(p Paths) (*PublishedCerts, error) {
	if p.CAKey == "" || p.CACert == "" || p.ServerKey == "" || p.ServerCert == "" {
		return nil, nil
	}
	if !fileExists(p.CAKey) {
		return nil, nil
	}
	ca, err := readCert(p.CACert)
	if err != nil {
		return nil, err
	}
	caKey, err := readECKey(p.CAKey)
	if err != nil {
		return nil, err
	}
	srvKey, err := readECKey(p.ServerKey)
	if err != nil {
		return nil, err
	}
	leaf, err := tls.LoadX509KeyPair(p.ServerCert, p.ServerKey)
	if err != nil {
		return nil, err
	}
	notAfter := time.Now().UTC().Add(365 * 24 * time.Hour)
	seen := map[string]net.IP{}
	dnsNames := map[string]struct{}{}
	if parsed, err := x509.ParseCertificate(leaf.Certificate[0]); err == nil {
		notAfter = parsed.NotAfter
		for _, ip := range parsed.IPAddresses {
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}
			seen[ip.String()] = ip
		}
		for _, name := range parsed.DNSNames {
			name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
			if name != "" {
				dnsNames[name] = struct{}{}
			}
		}
	}
	return &PublishedCerts{
		ca:       ca,
		caKey:    caKey,
		srvKey:   srvKey,
		notAfter: notAfter,
		seen:     seen,
		dnsNames: dnsNames,
		current:  &leaf,
	}, nil
}

// Note records an IP or DNS name from a request Host (host or host:port).
func (p *PublishedCerts) Note(hostport string) {
	if p == nil {
		return
	}
	if ip := hostIP(hostport); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			return
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		key := ip.String()
		if _, ok := p.seen[key]; ok {
			return
		}
		if len(p.seen) >= maxPublishedIPs {
			return
		}
		p.seen[key] = ip
		if err := p.rebuildLocked(); err != nil {
			delete(p.seen, key)
		}
		return
	}
	name := hostDNSName(hostport)
	if name == "" || name == "localhost" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.dnsNames[name]; ok {
		return
	}
	if len(p.dnsNames) >= maxPublishedDNS {
		return
	}
	p.dnsNames[name] = struct{}{}
	if err := p.rebuildLocked(); err != nil {
		delete(p.dnsNames, name)
	}
}

// GetCertificate returns the current leaf, adding the TLS SNI name when it is
// valid and not yet present so first HTTPS connections to a dynamic hostname
// validate without a prior insecure request.
func (p *PublishedCerts) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if p == nil {
		return nil, errors.New("no certificate")
	}
	if hello != nil && strings.TrimSpace(hello.ServerName) != "" {
		p.Note(hello.ServerName)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.current == nil {
		return nil, errors.New("no certificate")
	}
	c := *p.current
	return &c, nil
}

func (p *PublishedCerts) rebuildLocked() error {
	serial, err := randSerial()
	if err != nil {
		return err
	}
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	for _, ip := range p.seen {
		ips = append(ips, ip)
	}
	dnsSet := map[string]struct{}{"localhost": {}}
	for name := range p.dnsNames {
		if name != "" {
			dnsSet[name] = struct{}{}
		}
	}
	dns := make([]string, 0, len(dnsSet))
	for name := range dnsSet {
		dns = append(dns, name)
	}
	sort.Strings(dns)
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().UTC().Add(-time.Hour),
		NotAfter:     p.notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.ca, &p.srvKey.PublicKey, p.caKey)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	p.current = &tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  p.srvKey,
		Leaf:        leaf,
	}
	return nil
}

func hostIP(hostport string) net.IP {
	host := strings.TrimSpace(hostport)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return net.ParseIP(host)
}

func hostDNSName(hostport string) string {
	host := strings.TrimSpace(hostport)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.Trim(host, "[]")
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if net.ParseIP(host) != nil || !validPublishedDNSName(host) {
		return ""
	}
	return host
}

func validPublishedDNSName(name string) bool {
	if len(name) == 0 || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return false
		}
	}
	return true
}

func readCert(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("ca pem")
	}
	return x509.ParseCertificate(block.Bytes)
}

func readECKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("key pem")
	}
	return x509.ParseECPrivateKey(block.Bytes)
}
