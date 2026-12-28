package authn

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ServiceBusSAS is the parsed form of a SharedAccessSignature token used by
// Azure Service Bus AMQP clients. Azure signs the URL-encoded resource URI
// while older lab clients signed the raw URI; verification accepts both.
type ServiceBusSAS struct {
	Raw         string
	KeyName     string
	ResourceURI string
	Signature   string
	Expiry      string
	ExpiryUnix  int64
	// Permissions mirrors the optional "sp" claim. Azure Service Bus normally
	// carries rights on the authorization rule named by skn; when sp is present
	// it further restricts the rights granted by that rule.
	Permissions []string
}

// SignServiceBusSAS builds a lab SharedAccessSignature token for AMQP theatre.
// stringToSign is the URL-encoded resource URI + "\n" + expiryUnix,
// HMAC-SHA256 with the key bytes (matching the Azure SDK behaviour).
func SignServiceBusSAS(accountKey, keyName, resourceURI string, expiry time.Time) string {
	keyName = strings.TrimSpace(keyName)
	if keyName == "" {
		keyName = "RootManageSharedAccessKey"
	}
	resourceURI = strings.TrimSpace(resourceURI)
	if accountKey == "" || resourceURI == "" || expiry.IsZero() {
		return ""
	}
	se := strconv.FormatInt(expiry.UTC().Unix(), 10)
	sig := signServiceBusSAS(accountKey, url.QueryEscape(resourceURI), se)
	v := url.Values{}
	v.Set("sr", resourceURI)
	v.Set("sig", sig)
	v.Set("se", se)
	v.Set("skn", keyName)
	return "SharedAccessSignature " + v.Encode()
}

// ParseServiceBusSAS parses a SharedAccessSignature token. It does not verify
// the signature or expiry.
func ParseServiceBusSAS(token string) (ServiceBusSAS, bool) {
	raw := strings.TrimSpace(token)
	if raw == "" {
		return ServiceBusSAS{}, false
	}
	lower := strings.ToLower(raw)
	body := raw
	if strings.HasPrefix(lower, "sharedaccesssignature ") {
		body = strings.TrimSpace(raw[len("SharedAccessSignature "):])
	} else {
		return ServiceBusSAS{}, false
	}
	vals, err := url.ParseQuery(body)
	if err != nil {
		return ServiceBusSAS{}, false
	}
	sr := strings.TrimSpace(vals.Get("sr"))
	sig := strings.TrimSpace(vals.Get("sig"))
	se := strings.TrimSpace(vals.Get("se"))
	if sr == "" || sig == "" || se == "" {
		return ServiceBusSAS{}, false
	}
	exp, err := strconv.ParseInt(se, 10, 64)
	if err != nil {
		return ServiceBusSAS{}, false
	}
	out := ServiceBusSAS{
		Raw:         raw,
		KeyName:     strings.TrimSpace(vals.Get("skn")),
		ResourceURI: sr,
		Signature:   sig,
		Expiry:      se,
		ExpiryUnix:  exp,
	}
	if sp := strings.TrimSpace(vals.Get("sp")); sp != "" {
		for _, part := range strings.FieldsFunc(sp, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
			if part != "" {
				out.Permissions = append(out.Permissions, part)
			}
		}
	}
	return out, true
}

// VerifyServiceBusSASKey verifies the parsed token signature and expiry
// against one authorization-rule key.
func VerifyServiceBusSASKey(key string, token ServiceBusSAS, now time.Time) bool {
	key = strings.TrimSpace(key)
	if key == "" || token.Signature == "" || token.ResourceURI == "" || token.Expiry == "" {
		return false
	}
	now = normalizeSASNow(now)
	if !now.Before(time.Unix(token.ExpiryUnix, 0).UTC()) {
		return false
	}
	candidates := []string{
		signServiceBusSAS(key, url.QueryEscape(token.ResourceURI), token.Expiry),
		signServiceBusSAS(key, token.ResourceURI, token.Expiry),
	}
	for _, want := range candidates {
		if hmac.Equal([]byte(want), []byte(token.Signature)) {
			return true
		}
	}
	return false
}

// VerifyServiceBusSAS verifies a SharedAccessSignature token against the namespace key.
// resourceURI, when non-empty, must match the signed sr.
func VerifyServiceBusSAS(accountKey, token string, resourceURI string, now time.Time) bool {
	accountKey = strings.TrimSpace(accountKey)
	parsed, ok := ParseServiceBusSAS(token)
	if !ok {
		return false
	}
	if resourceURI != "" && !strings.EqualFold(strings.TrimRight(parsed.ResourceURI, "/"), strings.TrimRight(resourceURI, "/")) {
		return false
	}
	return VerifyServiceBusSASKey(accountKey, parsed, now)
}

func normalizeSASNow(now time.Time) time.Time {
	if now.IsZero() {
		return time.Now().UTC()
	}
	return now.UTC()
}

func signServiceBusSAS(accountKey, encodedResourceURI, se string) string {
	sts := encodedResourceURI + "\n" + se
	mac := hmac.New(sha256.New, []byte(accountKey))
	_, _ = mac.Write([]byte(sts))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
