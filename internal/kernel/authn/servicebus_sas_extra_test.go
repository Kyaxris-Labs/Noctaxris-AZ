package authn_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
)

func TestServiceBusSASPythonSDKSignatureAndClaims(t *testing.T) {
	key := "lab-namespace-key"
	sr := "sb://ns1.servicebus.windows.net/orders"
	exp := time.Now().UTC().Add(time.Hour).Unix()
	se := strconv.FormatInt(exp, 10)
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(url.QueryEscape(sr) + "\n" + se))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	vals := url.Values{}
	vals.Set("sr", sr)
	vals.Set("sig", sig)
	vals.Set("se", se)
	vals.Set("skn", "orders-listener")
	vals.Set("sp", "Listen,Send")
	tok := "SharedAccessSignature " + vals.Encode()

	parsed, ok := authn.ParseServiceBusSAS(tok)
	if !ok {
		t.Fatal("parse sdk token")
	}
	if parsed.KeyName != "orders-listener" || parsed.ResourceURI != sr || parsed.Expiry != se || parsed.ExpiryUnix != exp {
		t.Fatalf("parsed %+v", parsed)
	}
	if len(parsed.Permissions) != 2 || parsed.Permissions[0] != "Listen" || parsed.Permissions[1] != "Send" {
		t.Fatalf("permissions %#v", parsed.Permissions)
	}
	if !authn.VerifyServiceBusSAS(key, tok, sr, time.Now().UTC()) {
		t.Fatal("encoded sdk signature rejected")
	}
	if !authn.VerifyServiceBusSASKey(key, parsed, time.Now().UTC()) {
		t.Fatal("VerifyServiceBusSASKey rejected")
	}
	if authn.VerifyServiceBusSAS("wrong", tok, sr, time.Now().UTC()) {
		t.Fatal("wrong key accepted")
	}
	if authn.VerifyServiceBusSAS(key, tok, "sb://ns1.servicebus.windows.net/other", time.Now().UTC()) {
		t.Fatal("wrong resource accepted")
	}
	if authn.VerifyServiceBusSASKey(key, parsed, time.Unix(exp+1, 0)) {
		t.Fatal("expired token accepted")
	}
	if authn.VerifyServiceBusSASKey("", parsed, time.Now().UTC()) {
		t.Fatal("empty key accepted")
	}
	if authn.VerifyServiceBusSASKey(key, authn.ServiceBusSAS{}, time.Now().UTC()) {
		t.Fatal("empty claims accepted")
	}
	if _, ok := authn.ParseServiceBusSAS(""); ok {
		t.Fatal("empty token parsed")
	}
	if _, ok := authn.ParseServiceBusSAS("Bearer abc"); ok {
		t.Fatal("bearer token parsed")
	}
	if _, ok := authn.ParseServiceBusSAS("SharedAccessSignature sr=x"); ok {
		t.Fatal("incomplete token parsed")
	}
	if _, ok := authn.ParseServiceBusSAS("SharedAccessSignature sr=x&sig=y&se=notanumber"); ok {
		t.Fatal("non-numeric se parsed")
	}
	// Raw (legacy lab) signature is still accepted.
	rawTok := "SharedAccessSignature " + url.Values{
		"sr":  {sr},
		"se":  {se},
		"skn": {"RootManageSharedAccessKey"},
		"sig": {func() string {
			m := hmac.New(sha256.New, []byte(key))
			_, _ = m.Write([]byte(sr + "\n" + se))
			return base64.StdEncoding.EncodeToString(m.Sum(nil))
		}()},
	}.Encode()
	if !authn.VerifyServiceBusSAS(key, rawTok, "", time.Now().UTC()) {
		t.Fatal("legacy raw signature rejected")
	}
}
