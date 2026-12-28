package authn

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

// StorageSASOutcome classifies a Storage SAS verification attempt so handlers
// can distinguish an invalid/tampered signature from a valid SAS whose sp
// permissions do not allow the requested operation.
type StorageSASOutcome int

const (
	// StorageSASValid means signature, expiry, protocol, scope, and permissions all pass.
	StorageSASValid StorageSASOutcome = iota
	// StorageSASAuthenticationFailed means malformed, tampered, expired, wrong protocol, or wrong scope.
	StorageSASAuthenticationFailed
	// StorageSASPermissionMismatch means the SAS signature/scope/expiry are valid but sp does not allow the operation.
	StorageSASPermissionMismatch
)

// VerifyStorageSASOutcome verifies a standard Azure Storage service SAS or
// account SAS and distinguishes authentication failures from permission
// mismatches. Signature and scope/expiry checks run before the sp permission
// check so tampered SAS values remain AuthenticationFailed.
func VerifyStorageSASOutcome(accountKey string, r *http.Request, now time.Time) StorageSASOutcome {
	if accountKey == "" || r == nil || r.URL == nil {
		return StorageSASAuthenticationFailed
	}
	service, account, ok := storageServiceAccount(r.URL.Path)
	if !ok {
		return StorageSASAuthenticationFailed
	}
	q := r.URL.Query()
	sig := strings.TrimSpace(q.Get("sig"))
	if sig == "" {
		return StorageSASAuthenticationFailed
	}
	se := strings.TrimSpace(q.Get("se"))
	if se == "" {
		return StorageSASAuthenticationFailed
	}
	expiry, ok := ParseSASExpiry(se)
	if !ok {
		return StorageSASAuthenticationFailed
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if !now.Before(expiry) {
		return StorageSASAuthenticationFailed
	}
	if st := strings.TrimSpace(q.Get("st")); st != "" {
		start, ok := ParseSASExpiry(st)
		if !ok || now.Before(start) {
			return StorageSASAuthenticationFailed
		}
	}
	if !sasProtocolAllowed(q.Get("spr"), r.TLS != nil) {
		return StorageSASAuthenticationFailed
	}
	if isAccountSAS(q) {
		return verifyStorageAccountSASOutcome(accountKey, service, account, r, q, sig)
	}
	return verifyStorageServiceSASOutcome(accountKey, service, account, r, q, sig)
}

func verifyStorageAccountSASOutcome(accountKey, service, account string, r *http.Request, q url.Values, sig string) StorageSASOutcome {
	requiredService := map[string]string{"blob": "b", "queue": "q", "table": "t"}[service]
	if requiredService == "" || !strings.Contains(q.Get("ss"), requiredService) {
		return StorageSASAuthenticationFailed
	}
	class, perms, ok := accountSASRequirement(service, r, q)
	if !ok {
		return StorageSASAuthenticationFailed
	}
	if !strings.Contains(q.Get("srt"), class) {
		return StorageSASAuthenticationFailed
	}
	verified := false
	for _, sts := range accountSASStringToSigns(account, q) {
		if VerifyStorageSharedKey(accountKey, sts, sig) {
			verified = true
			break
		}
	}
	if !verified {
		return StorageSASAuthenticationFailed
	}
	sp := q.Get("sp")
	for _, p := range perms {
		if strings.ContainsRune(sp, p) {
			return StorageSASValid
		}
	}
	return StorageSASPermissionMismatch
}

func verifyStorageServiceSASOutcome(accountKey, service, account string, r *http.Request, q url.Values, sig string) StorageSASOutcome {
	sv := strings.TrimSpace(q.Get("sv"))
	if sv == "" || !sasVersionAtLeast(sv, "2015-04-05") {
		return StorageSASAuthenticationFailed
	}
	canonical, ok := sasServiceCanonicalResource(r, service, account, q)
	if !ok {
		return StorageSASAuthenticationFailed
	}
	sts := serviceSASStringToSignWithVersion(service, q, canonical, sv)
	if sts == "" {
		return StorageSASAuthenticationFailed
	}
	if !VerifyStorageSharedKey(accountKey, sts, sig) {
		return StorageSASAuthenticationFailed
	}
	if !SASPermitsRequest(q.Get("sp"), r) {
		return StorageSASPermissionMismatch
	}
	return StorageSASValid
}
