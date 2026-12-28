package authn

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// ErrUnauthenticated is returned when credentials are missing or invalid.
var ErrUnauthenticated = errors.New("unauthenticated")

// Principal is an authenticated caller.
type Principal struct {
	ID        string
	IsRoot    bool
	Audiences []string
	Issuer    string
}

// TokenLookup resolves a registered access token hash to a principal id.
type TokenLookup interface {
	LookupAccessToken(tokenHash string, now time.Time) (principalID string, ok bool, err error)
}

// Authenticator validates Authorization: Bearer tokens.
type Authenticator struct {
	RootClientID    string
	RootAccessToken string
	Tokens          TokenLookup
	JWT             JWTVerifier
	Now             func() time.Time
}

var oauthTokenPath = regexp.MustCompile(`(?i)^/[^/]+/oauth2/(v2\.0/)?token$`)
var oauthDeviceCodePath = regexp.MustCompile(`(?i)^/[^/]+/oauth2/(v2\.0/)?devicecode$`)
var oidcDiscoveryPath = regexp.MustCompile(`(?i)^/[^/]+(/v2\.0)?/\.well-known/openid-configuration$`)
var jwksPath = regexp.MustCompile(`(?i)^/[^/]+/discovery(/v2\.0)?/keys$`)
var instanceDiscoveryPath = regexp.MustCompile(`(?i)^/[^/]+/discovery/instance$`)

// AuthenticateRequest extracts and validates the Bearer token from r.
func (a *Authenticator) AuthenticateRequest(r *http.Request) (Principal, error) {
	raw := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(raw, prefix) {
		return Principal{}, ErrUnauthenticated
	}
	token := strings.TrimSpace(strings.TrimPrefix(raw, prefix))
	if token == "" {
		return Principal{}, ErrUnauthenticated
	}
	return a.AuthenticateToken(token)
}

// HashToken returns the hex-encoded SHA-256 digest of token.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// IsPublicPath reports whether path skips authentication.
// Product and strip ops health trios are both listed so the inactive set can
// 404 from the mux without a Bearer challenge. Server.New registers only one.
func IsPublicPath(path string) bool {
	switch path {
	case "/_noctaxris-az/health", "/_noctaxris-az/ready", "/_noctaxris-az/version",
		"/_noctaxris-az/ca.pem",
		"/_lab/health", "/_lab/ready", "/_lab/version",
		"/_lab/ca.pem",
		"/metadata/identity/oauth2/token",
		"/metadata/endpoints",
		"/device":
		return true
	default:
		lower := strings.ToLower(path)
		if strings.HasPrefix(lower, "/_noctaxris-az/oidc-lab") || strings.HasPrefix(lower, "/_lab/oidc-lab") {
			return true
		}
		return oauthTokenPath.MatchString(path) ||
			oauthDeviceCodePath.MatchString(path) ||
			oidcDiscoveryPath.MatchString(path) ||
			jwksPath.MatchString(path) ||
			instanceDiscoveryPath.MatchString(path)
	}
}

// IsRegistryDataPath reports Registry V2 and ACR oauth2 token routes that issue
// their own 401 WWW-Authenticate challenge instead of the ARM envelope.
func IsRegistryDataPath(path string) bool {
	if path == "/oauth2/token" || path == "/oauth2/exchange" {
		return true
	}
	if path == "/acr/v1" || strings.HasPrefix(path, "/acr/v1/") {
		return true
	}
	return path == "/v2" || strings.HasPrefix(path, "/v2/")
}
