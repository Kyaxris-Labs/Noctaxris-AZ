package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/amqp"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/audit"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/hostroute"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/tlsutil"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/version"
)

const (
	requestIDHeader = "X-Request-Id"
	shutdownTimeout = 10 * time.Second
)

type ctxKey int

const ctxRequestID ctxKey = 1

// Server is the HTTP listener for Noctaxris-AZ.
type Server struct {
	cfg           config.Config
	store         *store.Store
	audit         *audit.Writer
	authn         *authn.Authenticator
	authz         *authz.Evaluator
	entra         *entra.Service
	mux           *http.ServeMux
	published     *tlsutil.PublishedCerts
	clockMu       sync.RWMutex
	clockOverride *time.Time
}

// New builds a Server with health routes and service mounts.
func New(cfg config.Config, st *store.Store, aud *audit.Writer) *Server {
	s := &Server{
		cfg:   cfg,
		store: st,
		audit: aud,
		authn: &authn.Authenticator{
			RootClientID:    cfg.RootClientID,
			RootAccessToken: cfg.RootAccessToken,
			Tokens:          st,
		},
		authz: &authz.Evaluator{Assignments: st},
		mux:   http.NewServeMux(),
	}
	s.registerREST()
	s.registerIdentity()
	s.registerData()
	s.registerNetwork()
	s.registerApp()
	s.registerEdge()
	s.registerObserve()
	s.registerLabForensics()
	s.registerLabStandalone()
	return s
}

// Authz returns the RBAC evaluator for handlers.
func (s *Server) Authz() *authz.Evaluator { return s.authz }

// PrincipalFromContext returns the authenticated principal when present.
func PrincipalFromContext(ctx context.Context) (authn.Principal, bool) {
	return authn.PrincipalFromContext(ctx)
}

// RequestIDFromContext returns the request id when present.
func RequestIDFromContext(ctx context.Context) string {
	id, _ := ctx.Value(ctxRequestID).(string)
	return id
}

func (s *Server) registerREST() {
	s.mux.HandleFunc(s.cfg.HealthPath(), s.handleHealth)
	s.mux.HandleFunc(s.cfg.ReadyPath(), s.handleReady)
	s.mux.HandleFunc(s.cfg.VersionPath(), s.handleVersion)
	s.mux.HandleFunc(s.cfg.CAPath(), s.handleCA)
	// Always register the inactive ops CA path as public 404-capable sibling for strip mode.
	if s.cfg.StripProduct {
		s.mux.HandleFunc("/_noctaxris-az/ca.pem", s.handleCA)
	} else {
		s.mux.HandleFunc("/_lab/ca.pem", s.handleCA)
	}
	s.mux.HandleFunc("GET /metadata/endpoints", s.handleMetadataEndpoints)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		azerrors.BadRequest(w, "method not allowed")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		azerrors.BadRequest(w, "method not allowed")
		return
	}
	if s.store == nil {
		azerrors.WriteARM(w, http.StatusServiceUnavailable, "ServiceUnavailable", "store not ready")
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		azerrors.BadRequest(w, "method not allowed")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"version": version.Version})
}

func (s *Server) secretsDir() string {
	if s.cfg.MasterKeyPath != "" {
		return filepath.Dir(s.cfg.MasterKeyPath)
	}
	return filepath.Dir(store.DefaultMasterKeyPath(s.cfg.DataRoot))
}

func (s *Server) handleCA(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		azerrors.BadRequest(w, "method not allowed")
		return
	}
	path := tlsutil.DefaultPaths(s.secretsDir()).CACert
	if _, err := os.Stat(path); err != nil {
		// Generate listen certs (writes lab-ca.crt) when TLS auto or cloud-hosts would.
		if s.cfg.TLSAuto || s.cfg.CloudHosts || s.cfg.TLSEnabled() {
			extra := tlsutil.HostnamesFromPublicURL(s.cfg.PublicURL)
			if _, err := tlsutil.EnsureListenCert(s.secretsDir(), time.Time{}, extra...); err != nil {
				azerrors.WriteARM(w, http.StatusServiceUnavailable, "ServiceUnavailable", "lab CA unavailable")
				return
			}
		} else {
			azerrors.WriteARM(w, http.StatusNotFound, "ResourceNotFound", "lab CA not generated; enable TLS auto or cloud-hosts mode")
			return
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		azerrors.WriteARM(w, http.StatusServiceUnavailable, "ServiceUnavailable", "lab CA unreadable")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="lab-ca.pem"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleMetadataEndpoints(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		azerrors.BadRequest(w, "method not allowed")
		return
	}
	base := s.metadataRequestOrigin(r)
	rm := base
	if s.cfg.PinPublicOrigin() {
		base = s.cfg.PublicBase()
		rm = s.cfg.ResourceManagerBase()
	}
	login := base + "/"
	writeJSONMeta(w, http.StatusOK, map[string]any{
		"name":            "AzureCloud",
		"resourceManager": rm,
		"gallery":         rm + "/gallery",
		"graph":           base,
		"portal":          base,
		"graphAudience":   "https://graph.microsoft.com/",
		"galleryEndpoint": rm + "/gallery",
		"graphEndpoint":   base,
		"portalEndpoint":  base,
		"authentication": map[string]any{
			"loginEndpoint":    login,
			"audiences":        []string{"https://management.azure.com/", "https://management.core.windows.net/", rm},
			"tenant":           "common",
			"identityProvider": "AAD",
		},
		"suffixes": map[string]any{
			"acrLoginServer":                      ".azurecr.io",
			"azureDataLakeAnalyticsCatalogAndJob": "azuredatalakeanalytics.net",
			"azureDataLakeStoreFileSystem":        "azuredatalakestore.net",
			"keyVaultDns":                         ".vault.azure.net",
			"sqlServerHostname":                   ".database.windows.net",
			"storage":                             "core.windows.net",
		},
	})
}

func (s *Server) metadataRequestOrigin(r *http.Request) string {
	if s.cfg.PinPublicOrigin() {
		return s.cfg.PublicBase()
	}
	if metadataHostAllowed(r) {
		if origin := config.OriginFromRequest(r); origin != "" {
			return origin
		}
	}
	return s.cfg.PublicBase()
}

// metadataHostAllowed limits /metadata/endpoints host reflection to IP
// literals, localhost, and recognized wildcard DNS hosts used by lab
// environments. Arbitrary domains fall back to the configured/listener origin.
func metadataHostAllowed(r *http.Request) bool {
	if r == nil {
		return false
	}
	raw := strings.TrimSpace(r.Host)
	if raw == "" {
		return false
	}
	host := raw
	if h, _, err := net.SplitHostPort(raw); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	// IP literals cover loopback, private lab IPs, and public challenge IPs;
	// none of these can be used to reflect an arbitrary domain into responses.
	if net.ParseIP(host) != nil {
		return true
	}
	for _, suffix := range []string{".nip.io", ".sslip.io", ".xip.io", ".localtest.me", ".lvh.me"} {
		if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
			return true
		}
	}
	return false
}

func writeJSONMeta(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// Handler returns the HTTP handler with auth middleware.
func (s *Server) Handler() http.Handler {
	return s.withMiddleware(s.mux)
}

func (s *Server) withMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.published != nil && !s.cfg.PinPublicOrigin() {
			s.published.Note(r.Host)
			if forwarded := strings.TrimSpace(r.Header.Get("X-Forwarded-Host")); forwarded != "" {
				if i := strings.IndexByte(forwarded, ','); i >= 0 {
					forwarded = forwarded[:i]
				}
				s.published.Note(forwarded)
			}
		}
		reqID := r.Header.Get(requestIDHeader)
		if reqID == "" {
			reqID = newRequestID()
		}
		w.Header().Set(requestIDHeader, reqID)
		ctx := context.WithValue(r.Context(), ctxRequestID, reqID)
		r = r.WithContext(ctx)
		hostroute.Apply(r)
		// Azure PowerShell clients built from a ResourceManagerUrl without a
		// trailing slash issue //subscriptions/... requests. Go's ServeMux
		// answers those with a 307 redirect, which drops the Authorization
		// header. Normalize leading duplicate slashes before routing.
		if strings.HasPrefix(r.URL.Path, "//") {
			u := *r.URL
			u.Path = "/" + strings.TrimLeft(r.URL.Path, "/")
			u.RawPath = ""
			r = r.Clone(ctx)
			r.URL = &u
		}
		if p := canonicalizeARMPath(r.URL.Path); p != r.URL.Path {
			u := *r.URL
			u.Path = p
			u.RawPath = ""
			r = r.Clone(ctx)
			r.URL = &u
		}
		if keyVaultDataPlanePath(r.URL.Path) && len(r.URL.Path) > 1 && strings.HasSuffix(r.URL.Path, "/") {
			u := *r.URL
			u.Path = strings.TrimRight(r.URL.Path, "/")
			if u.Path == "" {
				u.Path = "/"
			}
			u.RawPath = ""
			r = r.Clone(ctx)
			r.URL = &u
		}

		if !s.cfg.LabStandalone && (r.URL.Path == standaloneSubscriptionSeedPath || r.URL.Path == roleAssignmentAllowlistPath || r.URL.Path == heldEventGridPath) {
			http.NotFound(w, r)
			return
		}

		if authn.IsPublicPath(r.URL.Path) || authn.IsRegistryDataPath(r.URL.Path) {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		path := r.URL.Path
		// Key Vault data plane issues its own Key Vault-shaped 401 challenge
		// (WWW-Authenticate with vault resource) so official SDK challenge-auth
		// clients can obtain a vault-audience token.
		if keyVaultDataPlanePath(path) {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		if strings.HasPrefix(path, "/blob/") || strings.HasPrefix(path, "/queue/") || strings.HasPrefix(path, "/table/") {
			authzHeader := r.Header.Get("Authorization")
			if strings.HasPrefix(authzHeader, "SharedKey") || authn.HasSAS(r) {
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}
		// Cosmos master-key HMAC and the legacy lab account-key header are verified in the handler.
		if strings.HasPrefix(path, "/cosmos/") &&
			(strings.TrimSpace(r.Header.Get("x-ms-cosmos-account-key")) != "" ||
				authn.LooksLikeCosmosDataPlaneAuthorization(r.Header.Get("Authorization"))) {
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		p, err := s.authn.AuthenticateRequest(r)
		if err != nil {
			if errors.Is(err, authn.ErrUnauthenticated) {
				azerrors.Unauthenticated(w, "")
				return
			}
			azerrors.WriteARM(w, http.StatusInternalServerError, "InternalServerError", err.Error())
			return
		}
		ctx = authn.WithPrincipal(ctx, p)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func keyVaultDataPlanePath(path string) bool {
	if path == "/secrets" || strings.HasPrefix(path, "/secrets/") ||
		path == "/keys" || strings.HasPrefix(path, "/keys/") ||
		path == "/certificates" || strings.HasPrefix(path, "/certificates/") ||
		path == "/deletedsecrets" || strings.HasPrefix(path, "/deletedsecrets/") {
		return true
	}
	return path == "/keyvault" || strings.HasPrefix(path, "/keyvault/")
}

// StartAMQP starts the plaintext AMQP 1.0 listener and the TLS AMQPS listener
// (standard Service Bus port 5671) in the background.
func (s *Server) StartAMQP(ctx context.Context) error {
	sbBackend := amqp.NewServiceBusBackend(s.store)
	ehBackend := amqp.NewEventHubsBackend(s.store, s.authn, s.authz)
	backend := amqp.NewMultiplexBackend(sbBackend, ehBackend)
	core := amqp.NewServer(amqp.Config{Backend: backend})
	if addr := strings.TrimSpace(s.cfg.AMQPListenAddr); addr != "" && !s.cfgDisabledAMQP(addr) {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("amqp listen %s: %w", addr, err)
		}
		go func() { _ = core.Serve(ctx, ln) }()
	}
	if addr := strings.TrimSpace(s.cfg.AMQPSListenAddr); addr != "" && !s.cfgDisabledAMQP(addr) {
		extra := append(tlsutil.HostnamesFromPublicURL(s.cfg.PublicURL), "*.servicebus.windows.net")
		paths, err := tlsutil.EnsureListenCert(s.secretsDir(), time.Time{}, extra...)
		if err != nil {
			return fmt.Errorf("amqps cert: %w", err)
		}
		tlsCfg, err := tlsutil.LoadTLSConfig(paths)
		if err != nil {
			return fmt.Errorf("amqps tls: %w", err)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("amqps listen %s: %w", addr, err)
		}
		go func() { _ = core.Serve(ctx, tls.NewListener(ln, tlsCfg)) }()
	}
	return nil
}

func (s *Server) cfgDisabledAMQP(addr string) bool {
	switch strings.ToLower(strings.TrimSpace(addr)) {
	case "off", "disabled", "none", "-":
		return true
	default:
		return false
	}
}

// ListenAndServeContext serves until ctx is cancelled, then drains with a timeout.
func (s *Server) ListenAndServeContext(ctx context.Context) error {
	handler := s.Handler()
	certFile := strings.TrimSpace(s.cfg.TLSCertFile)
	keyFile := strings.TrimSpace(s.cfg.TLSKeyFile)
	if s.cfg.TLSAuto && (certFile == "" || keyFile == "") {
		extra := tlsutil.HostnamesFromPublicURL(s.cfg.PublicURL)
		paths, err := tlsutil.EnsureListenCert(s.secretsDir(), time.Time{}, extra...)
		if err != nil {
			return fmt.Errorf("tls auto cert: %w", err)
		}
		certFile, keyFile = paths.ServerCert, paths.ServerKey
		if pc, err := tlsutil.OpenPublishedCerts(paths); err == nil {
			s.published = pc
		}
	}
	useTLS := certFile != "" && keyFile != ""
	main := &http.Server{
		Addr:              s.cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 2)
	go func() {
		var err error
		if useTLS && s.published != nil {
			var ln net.Listener
			ln, err = net.Listen("tcp", s.cfg.ListenAddr)
			if err == nil {
				ln = tls.NewListener(ln, &tls.Config{
					MinVersion:     tls.VersionTLS12,
					GetCertificate: s.published.GetCertificate,
				})
				err = main.Serve(ln)
			}
		} else if useTLS {
			err = main.ListenAndServeTLS(certFile, keyFile)
		} else {
			err = main.ListenAndServe()
		}
		errCh <- err
	}()

	var cloud *http.Server
	if s.cfg.CloudHosts {
		secretsDir := s.secretsDir()
		paths, err := tlsutil.EnsureServerCert(secretsDir, time.Time{})
		if err != nil {
			return fmt.Errorf("cloud-hosts cert: %w", err)
		}
		tlsCfg, err := tlsutil.LoadTLSConfig(paths)
		if err != nil {
			return err
		}
		tlsCfg.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			if hello != nil && hello.ServerName != "" && !tlsutil.AllowedCloudHost(hello.ServerName) {
				return nil, fmt.Errorf("cloud-hosts: SNI %q not allowed", hello.ServerName)
			}
			return nil, nil
		}
		cloudHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !tlsutil.AllowedCloudHost(r.Host) {
				azerrors.WriteARM(w, http.StatusBadRequest, "InvalidHost", "Host is not an allowed AzureCloud lab hostname")
				return
			}
			handler.ServeHTTP(w, r)
		})
		cloud = &http.Server{
			Addr:              s.cfg.CloudHostsListen,
			Handler:           cloudHandler,
			TLSConfig:         tlsCfg,
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			errCh <- cloud.ListenAndServeTLS(paths.ServerCert, paths.ServerKey)
		}()
	}

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		_ = main.Shutdown(shutdownCtx)
		if cloud != nil {
			_ = cloud.Shutdown(shutdownCtx)
		}
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}
