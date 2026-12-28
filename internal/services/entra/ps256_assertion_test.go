package entra_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/url"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	jose "github.com/go-jose/go-jose/v4"
)

func signPS256Assertion(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.JSONWebKey{Key: key, KeyID: "kid1", Algorithm: string(jose.PS256), Use: "sig"}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.PS256, Key: &jwk}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func TestPrivateKeyJWTAcceptsPS256ClientAssertion(t *testing.T) {
	st := openStore(t)
	_, mux := newEntraMux(t, st)

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
	const appObj = "55555555-5555-5555-5555-555555555555"
	const appID = "66666666-6666-6666-6666-666666666666"
	if _, err := st.AddKeyCredential(appObj, "application", pubPEM, "Verify", "AsymmetricX509Cert"); err != nil {
		t.Fatal(err)
	}
	tokenURL := "http://127.0.0.1:4599/" + config.DefaultTenantID + "/oauth2/v2.0/token"
	assertion := signPS256Assertion(t, key, map[string]any{
		"iss": appID,
		"sub": appID,
		"aud": tokenURL,
		"nbf": float64(1),
		"exp": float64(4102444800),
	})
	form := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {appID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
		"scope":                 {"https://graph.microsoft.com/.default"},
	}.Encode()
	rec := tokenPOST(t, mux, "/"+config.DefaultTenantID+"/oauth2/v2.0/token", form)
	if rec.Code != http.StatusOK {
		t.Fatalf("PS256 client assertion status=%d body=%s", rec.Code, rec.Body.String())
	}

	// A PS256 assertion signed by an unregistered key is still rejected.
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	wrong := signPS256Assertion(t, other, map[string]any{
		"iss": appID, "sub": appID, "aud": tokenURL, "nbf": float64(1), "exp": float64(4102444800),
	})
	badForm := url.Values{
		"grant_type":            {"client_credentials"},
		"client_id":             {appID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {wrong},
		"scope":                 {"https://graph.microsoft.com/.default"},
	}.Encode()
	bad := tokenPOST(t, mux, "/"+config.DefaultTenantID+"/oauth2/v2.0/token", badForm)
	if bad.Code == http.StatusOK {
		t.Fatalf("unregistered PS256 key minted token: %d %s", bad.Code, bad.Body.String())
	}
}
