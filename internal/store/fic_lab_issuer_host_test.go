package store_test

import "testing"

func TestMatchFICLabIssuerRequiresHost(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	appObj := "55555555-5555-5555-5555-555555555555"
	aud := "api://AzureADTokenExchange"
	sub := "repo:org/published"
	con := "https://ci.northbeam.dev/_lab/oidc-lab"
	if _, err := st.CreateFIC(appObj, "ci", con, sub, []string{aud}, ""); err != nil {
		t.Fatal(err)
	}
	if f, ok, err := st.MatchFIC(con, aud, map[string]any{"sub": sub}, appObj); err != nil || !ok || f.Name != "ci" {
		t.Fatalf("exact issuer: ok=%v err=%v %#v", ok, err, f)
	}

	for _, spoof := range []string{
		"http://127.0.0.1:4599/_lab/oidc-lab",
		"https://127.0.0.1:4599/_lab/oidc-lab",
		"https://localhost:4599/_lab/oidc-lab",
		"https://ci.northbeam.dev:4599/_lab/oidc-lab",
		"https://evil.invalid/_lab/oidc-lab",
		"http://ci.northbeam.dev/_lab/oidc-lab",
		"https://ci.northbeam.dev/_noctaxris-az/oidc-lab",
	} {
		if f, ok, err := st.MatchFIC(spoof, aud, map[string]any{"sub": sub}, appObj); err != nil || ok {
			t.Fatalf("spoofed issuer %q matched: ok=%v err=%v %#v", spoof, ok, err, f)
		}
	}

	if _, err := st.CreateFIC(appObj, "loop", "http://127.0.0.1:4599/_noctaxris-az/oidc-lab", "repo:org/loop", []string{aud}, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.MatchFIC("http://203.0.113.10:59991/_noctaxris-az/oidc-lab", aud, map[string]any{"sub": "repo:org/loop"}, appObj); err != nil || ok {
		t.Fatalf("alternate host matched loop credential: ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.MatchFIC("http://127.0.0.1:4599/_noctaxris-az/oidc-lab", aud, map[string]any{"sub": "repo:org/loop"}, appObj); err != nil || !ok {
		t.Fatalf("exact loop credential: ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.MatchFIC("http://203.0.113.10:59991/_lab/oidc-lab", aud, map[string]any{"sub": sub}, appObj); err != nil || ok {
		t.Fatalf("other lab path matched: ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.MatchFIC("https://token.actions.githubusercontent.com", aud, map[string]any{"sub": sub}, appObj); err != nil || ok {
		t.Fatalf("unrelated issuer matched: ok=%v err=%v", ok, err)
	}
}

func TestMatchFICStillExactForOtherIssuers(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	appObj := "55555555-5555-5555-5555-555555555555"
	issuer := "https://token.actions.githubusercontent.com"
	if _, err := st.CreateFIC(appObj, "gha", issuer, "repo:acme/app", []string{"api://AzureADTokenExchange"}, ""); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.FindFIC(issuer, "repo:acme/app", "api://AzureADTokenExchange"); err != nil || !ok {
		t.Fatalf("exact issuer: ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.FindFIC(issuer+"/", "repo:acme/app", "api://AzureADTokenExchange"); err != nil || ok {
		t.Fatalf("trailing slash on unrelated issuer: ok=%v err=%v", ok, err)
	}
}
