package managedidentity_test

import (
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/managedidentity"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func TestIMDSHostGateAndEmptyRemoteAddr(t *testing.T) {
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "data"), key)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertManagedIdentity("s", "rg", "mi1", "eastus", "pid-1", "cid-1"); err != nil {
		t.Fatal(err)
	}
	es := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	h := &managedidentity.Handler{
		Store: st,
		Auth:  &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token", Tokens: st, JWT: es},
		Authz: &authz.Evaluator{Assignments: st},
		Entra: es,
	}
	mux := http.NewServeMux()
	h.Register(mux)

	path := "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/&client_id=cid-1"

	empty := httptest.NewRequest(http.MethodGet, path, nil)
	empty.Header.Set("Metadata", "true")
	empty.RemoteAddr = ""
	empty.Host = "169.254.169.254"
	erec := httptest.NewRecorder()
	mux.ServeHTTP(erec, empty)
	if erec.Code != http.StatusForbidden {
		t.Fatalf("empty RemoteAddr status=%d body=%s", erec.Code, erec.Body.String())
	}

	privateBadHost := httptest.NewRequest(http.MethodGet, path, nil)
	privateBadHost.Header.Set("Metadata", "true")
	privateBadHost.RemoteAddr = "10.0.0.5:9"
	privateBadHost.Host = "127.0.0.1:4599"
	prec := httptest.NewRecorder()
	mux.ServeHTTP(prec, privateBadHost)
	if prec.Code != http.StatusForbidden {
		t.Fatalf("private peer without metadata Host status=%d body=%s", prec.Code, prec.Body.String())
	}

	privateMetaHost := httptest.NewRequest(http.MethodGet, path, nil)
	privateMetaHost.Header.Set("Metadata", "true")
	privateMetaHost.RemoteAddr = "10.0.0.5:9"
	privateMetaHost.Host = "169.254.169.254"
	okRec := httptest.NewRecorder()
	mux.ServeHTTP(okRec, privateMetaHost)
	if okRec.Code != http.StatusForbidden {
		t.Fatalf("RFC1918 peer must not mint even with metadata Host status=%d body=%s", okRec.Code, okRec.Body.String())
	}

	rfc1918 := httptest.NewRequest(http.MethodGet, path, nil)
	rfc1918.Header.Set("Metadata", "true")
	rfc1918.RemoteAddr = "192.168.1.9:1234"
	rfc1918.Host = "169.254.169.254"
	rrec := httptest.NewRecorder()
	mux.ServeHTTP(rrec, rfc1918)
	if rrec.Code != http.StatusForbidden {
		t.Fatalf("192.168 peer status=%d body=%s", rrec.Code, rrec.Body.String())
	}

	linkLocal := httptest.NewRequest(http.MethodGet, path, nil)
	linkLocal.Header.Set("Metadata", "true")
	linkLocal.RemoteAddr = "169.254.1.2:9"
	linkLocal.Host = "169.254.169.254"
	llRec := httptest.NewRecorder()
	mux.ServeHTTP(llRec, linkLocal)
	if llRec.Code != http.StatusOK {
		t.Fatalf("link-local peer status=%d body=%s", llRec.Code, llRec.Body.String())
	}

	loopback := httptest.NewRequest(http.MethodGet, path, nil)
	loopback.Header.Set("Metadata", "true")
	loopback.RemoteAddr = "127.0.0.1:9"
	loopback.Host = "127.0.0.1:4599"
	lrec := httptest.NewRecorder()
	mux.ServeHTTP(lrec, loopback)
	if lrec.Code != http.StatusOK {
		t.Fatalf("loopback peer status=%d body=%s", lrec.Code, lrec.Body.String())
	}
}

func TestIMDSTrustedCIDRAllowlist(t *testing.T) {
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(filepath.Join(dir, "master.key"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "data"), key)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.UpsertManagedIdentity("s", "rg", "mi1", "eastus", "pid-1", "cid-1"); err != nil {
		t.Fatal(err)
	}
	_, network, err := net.ParseCIDR("10.8.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	es := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	h := &managedidentity.Handler{
		Store:        st,
		Auth:         &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token", Tokens: st, JWT: es},
		Authz:        &authz.Evaluator{Assignments: st},
		Entra:        es,
		TrustedCIDRs: []*net.IPNet{},
	}
	mux := http.NewServeMux()
	h.Register(mux)

	mintPath := "/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/&client_id=cid-1"
	noVersionPath := "/metadata/identity/oauth2/token?resource=https://management.azure.com/&client_id=cid-1"

	serve := func(path, remote, host, metadata string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		if metadata != "" {
			req.Header.Set("Metadata", metadata)
		}
		req.RemoteAddr = remote
		req.Host = host
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	expect := func(path, remote, host, metadata string, want int) *httptest.ResponseRecorder {
		t.Helper()
		rec := serve(path, remote, host, metadata)
		if rec.Code != want {
			t.Fatalf("remote=%s host=%s metadata=%q status=%d want=%d body=%s", remote, host, metadata, rec.Code, want, rec.Body.String())
		}
		return rec
	}

	expect(mintPath, "10.8.1.4:1234", "127.0.0.1:4599", "true", http.StatusForbidden)
	expect(mintPath, "10.1.2.3:9", "169.254.169.254", "true", http.StatusForbidden)
	expect(mintPath, "192.168.1.9:1234", "169.254.169.254", "true", http.StatusForbidden)
	expect(mintPath, "127.0.0.1:9", "127.0.0.1:4599", "true", http.StatusOK)
	expect(mintPath, "169.254.1.2:9", "169.254.169.254", "true", http.StatusOK)

	h.TrustedCIDRs = []*net.IPNet{network}

	expect(mintPath, "10.8.1.4:1234", "127.0.0.1:4599", "true", http.StatusOK)
	expect(mintPath, "192.168.1.9:1234", "169.254.169.254", "true", http.StatusForbidden)
	expect(mintPath, "10.0.0.5:9", "169.254.169.254", "true", http.StatusForbidden)
	expect(mintPath, "127.0.0.1:9", "127.0.0.1:4599", "true", http.StatusOK)
	expect(mintPath, "169.254.1.2:9", "169.254.169.254", "true", http.StatusOK)
	expect(mintPath, "", "169.254.169.254", "true", http.StatusForbidden)
	expect(mintPath, "10.8.1.4:1234", "169.254.169.254", "True", http.StatusBadRequest)

	missing := expect(noVersionPath, "10.8.1.4:1234", "169.254.169.254", "", http.StatusBadRequest)
	body := missing.Body.String()
	if !strings.Contains(body, "Required metadata header not specified") {
		t.Fatalf("missing metadata body=%s", body)
	}
	if strings.Contains(body, "api-version is required") {
		t.Fatalf("api-version consulted before metadata header: %s", body)
	}

	_, slash24, err := net.ParseCIDR("192.168.5.0/24")
	if err != nil {
		t.Fatal(err)
	}
	h.TrustedCIDRs = []*net.IPNet{slash24}
	expect(mintPath, "192.168.5.10:1234", "127.0.0.1:4599", "true", http.StatusOK)
	outside := expect(mintPath, "192.168.6.10:9", "169.254.169.254", "true", http.StatusForbidden)
	if strings.Contains(outside.Body.String(), "192.168.5.0/24") {
		t.Fatalf("deny echoed trusted CIDR: %s", outside.Body.String())
	}
	expect(mintPath, "10.0.0.5:9", "169.254.169.254", "true", http.StatusForbidden)
	expect(mintPath, "[::ffff:192.168.5.10]:9", "127.0.0.1:4599", "true", http.StatusOK)

	spoof := httptest.NewRequest(http.MethodGet, mintPath, nil)
	spoof.Header.Set("Metadata", "true")
	spoof.Header.Set("X-Forwarded-For", "192.168.5.10")
	spoof.RemoteAddr = "203.0.113.10:9"
	spoof.Host = "169.254.169.254"
	srec := httptest.NewRecorder()
	mux.ServeHTTP(srec, spoof)
	if srec.Code != http.StatusForbidden {
		t.Fatalf("X-Forwarded-For status=%d body=%s", srec.Code, srec.Body.String())
	}
	if strings.Contains(srec.Body.String(), "192.168.5.0/24") {
		t.Fatalf("deny echoed trusted CIDR: %s", srec.Body.String())
	}

	h.TrustedCIDRs = []*net.IPNet{nil}
	expect(mintPath, "192.168.5.10:1234", "169.254.169.254", "true", http.StatusForbidden)
	h.TrustedCIDRs = []*net.IPNet{nil, slash24}
	expect(mintPath, "192.168.5.10:1234", "127.0.0.1:4599", "true", http.StatusOK)
	expect(mintPath, "[fe80::1%eth0]:9", "169.254.169.254", "true", http.StatusForbidden)
	expect(mintPath, "[::1]", "169.254.169.254", "true", http.StatusForbidden)
}
