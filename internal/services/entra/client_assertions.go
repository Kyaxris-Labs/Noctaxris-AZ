package entra

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"sync"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
)

const clientAssertionClockSkew = 5 * time.Minute

func validateClientAssertionTimes(claims map[string]any, now time.Time) string {
	skew := int64(clientAssertionClockSkew / time.Second)
	nowUnix := now.Unix()
	if _, ok := claims["exp"]; ok {
		exp, ok := authn.ClaimUnix(claims, "exp")
		if !ok {
			return "client_assertion exp is invalid"
		}
		if nowUnix > exp {
			return "client_assertion is expired"
		}
	}
	if _, ok := claims["nbf"]; ok {
		nbf, ok := authn.ClaimUnix(claims, "nbf")
		if !ok {
			return "client_assertion nbf is invalid"
		}
		if nbf > nowUnix+skew {
			return "client_assertion nbf is in the future"
		}
	}
	if _, ok := claims["iat"]; ok {
		iat, ok := authn.ClaimUnix(claims, "iat")
		if !ok {
			return "client_assertion iat is invalid"
		}
		if iat > nowUnix+skew {
			return "client_assertion iat is in the future"
		}
		if exp, expOK := authn.ClaimUnix(claims, "exp"); expOK && exp <= iat {
			return "client_assertion iat must precede exp"
		}
	}
	return ""
}

func decodeX5tS256(raw string) ([]byte, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, false
	}
	for _, encoding := range []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	} {
		if decoded, err := encoding.DecodeString(raw); err == nil && len(decoded) == sha256.Size {
			return decoded, true
		}
	}
	if len(raw) == sha256.Size*2 {
		if decoded, err := hex.DecodeString(raw); err == nil && len(decoded) == sha256.Size {
			return decoded, true
		}
	}
	return nil, false
}

// parseRegisteredKeyCredential parses a registered PEM and returns its RSA
// public key plus every SHA-256 thumbprint representation accepted for
// x5t#S256: certificate DER and SubjectPublicKeyInfo DER.
func parseRegisteredKeyCredential(raw []byte) (*rsa.PublicKey, map[string]struct{}, bool) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, nil, false
	}
	thumbprints := map[string]struct{}{}
	addDigest := func(der []byte) {
		sum := sha256.Sum256(der)
		thumbprints[string(sum[:])] = struct{}{}
	}
	if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
		pub, ok := cert.PublicKey.(*rsa.PublicKey)
		if !ok {
			return nil, nil, false
		}
		addDigest(cert.Raw)
		addDigest(cert.RawSubjectPublicKeyInfo)
		return pub, thumbprints, true
	}
	var pub *rsa.PublicKey
	if parsed, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
		if rsaPub, ok := parsed.(*rsa.PublicKey); ok {
			pub = rsaPub
		}
	}
	if pub == nil {
		if key, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
			pub = key
		}
	}
	if pub == nil {
		if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			pub = &key.PublicKey
		}
	}
	if pub == nil {
		if parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if key, ok := parsed.(*rsa.PrivateKey); ok {
				pub = &key.PublicKey
			}
		}
	}
	if pub == nil {
		return nil, nil, false
	}
	if spki, err := x509.MarshalPKIXPublicKey(pub); err == nil {
		addDigest(spki)
	}
	if block.Type == "PUBLIC KEY" || block.Type == "RSA PUBLIC KEY" {
		addDigest(block.Bytes)
	}
	return pub, thumbprints, true
}

func (s *Service) clientAssertionKeyPEMs(objID, appID, clientID string) ([]string, error) {
	seen := map[string]struct{}{}
	var pems []string
	add := func(id string) error {
		id = strings.TrimSpace(id)
		if id == "" {
			return nil
		}
		if _, ok := seen[id]; ok {
			return nil
		}
		seen[id] = struct{}{}
		list, err := s.Store.ListKeyPEMs(id)
		if err != nil {
			return err
		}
		pems = append(pems, list...)
		return nil
	}
	if err := add(objID); err != nil {
		return nil, err
	}
	if sp, ok, err := s.Store.GetServicePrincipal(appID); err != nil {
		return nil, err
	} else if ok {
		if err := add(sp.ID); err != nil {
			return nil, err
		}
	}
	if sp, ok, err := s.Store.GetServicePrincipal(clientID); err != nil {
		return nil, err
	} else if ok {
		if err := add(sp.ID); err != nil {
			return nil, err
		}
	}
	return pems, nil
}

type assertionReplayStore struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

var assertionReplayStores sync.Map // map[*Service]*assertionReplayStore

func (s *Service) replayStore() *assertionReplayStore {
	if existing, ok := assertionReplayStores.Load(s); ok {
		return existing.(*assertionReplayStore)
	}
	created := &assertionReplayStore{seen: map[string]time.Time{}}
	actual, _ := assertionReplayStores.LoadOrStore(s, created)
	return actual.(*assertionReplayStore)
}

// consumePrivateKeyAssertion records a successfully verified private_key_jwt
// assertion and reports false when that assertion was already used.
func (s *Service) consumePrivateKeyAssertion(clientID, assertion string, claims map[string]any, now time.Time) bool {
	if s == nil {
		return true
	}
	var key string
	if jti := authn.ClaimString(claims, "jti"); jti != "" {
		key = "jti:" + strings.ToLower(strings.TrimSpace(clientID)) + ":" + jti
	} else {
		sum := sha256.Sum256([]byte(assertion))
		key = "sha256:" + hex.EncodeToString(sum[:])
	}
	ttl := time.Hour
	if exp, ok := authn.ClaimUnix(claims, "exp"); ok {
		if remaining := time.Unix(exp, 0).Sub(now); remaining > 0 && remaining < 24*time.Hour {
			ttl = remaining + time.Minute
		}
	}
	store := s.replayStore()
	store.mu.Lock()
	defer store.mu.Unlock()
	for candidate, expiresAt := range store.seen {
		if !now.Before(expiresAt) {
			delete(store.seen, candidate)
		}
	}
	if expiresAt, ok := store.seen[key]; ok && now.Before(expiresAt) {
		return false
	}
	store.seen[key] = now.Add(ttl)
	return true
}
