package entra_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
)

func TestEveryAccessTokenPathUsesOneCanonicalEntraIssuer(t *testing.T) {
	st := openStore(t)
	svc := &entra.Service{
		Store:             st,
		TenantID:          config.DefaultTenantID,
		PublicBase:        "http://127.0.0.1:4599",
		FollowRequestHost: true,
	}
	want := "https://login.microsoftonline.com/" + config.DefaultTenantID + "/v2.0"

	live, _, err := svc.MintAccessToken("sp-lab-1", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	identity, _, err := svc.MintAccessTokenForIdentity("sp-lab-1", "app-lab-1", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	imds, _, err := svc.MintAccessTokenForIdentityFromRequest("sp-lab-1", "app-lab-1", authn.AudienceARM,
		httptest.NewRequest(http.MethodGet, "https://203.0.113.10:59991/", nil))
	if err != nil {
		t.Fatal(err)
	}
	seeded, _, err := svc.MintAccessTokenForProvisioning("sp-lab-1", authn.AudienceARM)
	if err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{
		"live": live, "identity": identity, "imds": imds, "provisioning": seeded,
	} {
		_, claims, err := authn.DecodeJWTUnverified(token)
		if err != nil {
			t.Fatalf("%s token decode: %v", name, err)
		}
		if got := authn.ClaimString(claims, "iss"); got != want {
			t.Fatalf("%s issuer=%q want %q", name, got, want)
		}
	}

	mux := http.NewServeMux()
	svc.Mount(mux)
	disc := getJSON(t, mux, "/"+config.DefaultTenantID+"/v2.0/.well-known/openid-configuration", publishedHost, true)
	if disc["issuer"] != want {
		t.Fatalf("discovery issuer=%v want %q", disc["issuer"], want)
	}
	jwks := getJSON(t, mux, "/"+config.DefaultTenantID+"/discovery/v2.0/keys", publishedHost, true)
	keys, _ := jwks["keys"].([]any)
	if len(keys) != 1 {
		t.Fatalf("jwks=%#v", jwks)
	}
	if issuer, _ := keys[0].(map[string]any)["issuer"].(string); issuer != want {
		t.Fatalf("jwks issuer=%q want %q", issuer, want)
	}
}

func TestPinnedPublicURLKeepsOneIssuerAcrossMintPaths(t *testing.T) {
	st := openStore(t)
	svc := &entra.Service{
		Store:      st,
		TenantID:   config.DefaultTenantID,
		PublicBase: "https://lab.example:8443",
	}
	want := "https://lab.example:8443/" + config.DefaultTenantID + "/v2.0"
	for name, mint := range map[string]func() (string, int, error){
		"live": func() (string, int, error) {
			return svc.MintAccessToken("sp-lab-1", authn.AudienceARM)
		},
		"provisioning": func() (string, int, error) {
			return svc.MintAccessTokenForProvisioning("sp-lab-1", authn.AudienceARM)
		},
	} {
		token, _, err := mint()
		if err != nil {
			t.Fatal(err)
		}
		_, claims, err := authn.DecodeJWTUnverified(token)
		if err != nil {
			t.Fatal(err)
		}
		if got := authn.ClaimString(claims, "iss"); got != want {
			t.Fatalf("%s issuer=%q want %q", name, got, want)
		}
	}
}
