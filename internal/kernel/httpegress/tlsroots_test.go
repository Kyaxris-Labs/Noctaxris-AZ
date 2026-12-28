package httpegress_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/httpegress"
)

func testReceiverTLS(t *testing.T, dnsName string) (tls.Certificate, []byte) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Receiver Test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: leafKeyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

func TestLoopbackAliasHTTPSReceiverUsesConfiguredRoots(t *testing.T) {
	const aliasURL = "https://webhooks.lab.test/eventgrid/deliver"
	const aliasHost = "webhooks.lab.test"
	cert, caPEM := testReceiverTLS(t, aliasHost)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tls-alias-ok:" + r.URL.Path))
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "https://")
	caPath := filepath.Join(t.TempDir(), "receiver-ca.crt")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv(httpegress.EnvHTTPAllowlist, aliasURL)
	t.Setenv(httpegress.EnvHTTPLoopbackAliases, aliasHost+"="+target)
	t.Setenv(httpegress.EnvHTTPTLSRoots, caPath)

	if err := httpegress.Allowed(aliasURL); err != nil {
		t.Fatalf("allowlisted https alias denied: %v", err)
	}
	res, err := httpegress.Client(2*time.Second).Post(aliasURL, "application/json", strings.NewReader(`{"ok":true}`))
	if err != nil {
		t.Fatalf("alias TLS delivery failed: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("alias TLS delivery status %d", res.StatusCode)
	}
}

func TestLoopbackAliasHTTPSRejectsUntrustedReceiver(t *testing.T) {
	const aliasURL = "https://webhooks.lab.test/eventgrid/deliver"
	const aliasHost = "webhooks.lab.test"
	cert, _ := testReceiverTLS(t, aliasHost)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "https://")

	emptyRoots := filepath.Join(t.TempDir(), "no-roots.pem")
	if err := os.WriteFile(emptyRoots, []byte("not a certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(httpegress.EnvHTTPAllowlist, aliasURL)
	t.Setenv(httpegress.EnvHTTPLoopbackAliases, aliasHost+"="+target)
	t.Setenv(httpegress.EnvHTTPTLSRoots, emptyRoots)

	res, err := httpegress.Client(2*time.Second).Post(aliasURL, "application/json", strings.NewReader(`{"ok":true}`))
	if err == nil {
		res.Body.Close()
		t.Fatal("untrusted receiver certificate was accepted")
	}
}
