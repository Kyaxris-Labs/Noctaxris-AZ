package acr_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestACRV1MetadataShapesAndAdminPasswordGrant(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	h := v2Handler(t, st)
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	armPath := "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/"
	putRegistry := func(name string, admin bool) {
		t.Helper()
		body := `{"location":"eastus","sku":{"name":"Basic"},"properties":{"adminUserEnabled":` + map[bool]string{true: "true", false: "false"}[admin] + `}}`
		req, _ := http.NewRequest(http.MethodPut, srv.URL+armPath+name, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok")
		req.Header.Set("Content-Type", "application/json")
		res := mustDo(t, req)
		res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("put registry %s status=%d", name, res.StatusCode)
		}
	}
	putRegistry("demo", true)
	putRegistry("closed", false)

	// Seed one image with a config blob so architecture/os derive from it.
	configBlob := []byte(`{"architecture":"arm64","os":"linux"}`)
	cfgSum := sha256.Sum256(configBlob)
	cfgDigest := "sha256:" + hex.EncodeToString(cfgSum[:])
	if err := st.PutACRBlob(cfgDigest, configBlob, "application/vnd.oci.image.config.v1+json"); err != nil {
		t.Fatal(err)
	}
	manifest := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"` + cfgDigest + `","size":38},"layers":[]}`)
	manSum := sha256.Sum256(manifest)
	manDigest := "sha256:" + hex.EncodeToString(manSum[:])
	repoKey := "demo\x00firmware"
	if err := st.PutACRManifest(repoKey, "7.2.1", manDigest, manifest, "application/vnd.oci.image.manifest.v1+json"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutACRManifest(repoKey, manDigest, manDigest, manifest, "application/vnd.oci.image.manifest.v1+json"); err != nil {
		t.Fatal(err)
	}

	getJSON := func(path, bearer, host string) (int, map[string]any) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Host = host
		req.Header.Set("Authorization", "Bearer "+bearer)
		res := mustDo(t, req)
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		return res.StatusCode, doc
	}

	// Tag metadata is wrapped under "tag" for Azure CLI result_index="tag".
	code, doc := getJSON("/acr/v1/firmware/_tags/7.2.1", "tok", "demo.azurecr.io")
	if code != http.StatusOK {
		t.Fatalf("tag metadata status=%d doc=%#v", code, doc)
	}
	tag, ok := doc["tag"].(map[string]any)
	if !ok {
		t.Fatalf("tag metadata missing nested tag: %#v", doc)
	}
	if tag["name"] != "7.2.1" || tag["digest"] != manDigest || tag["createdTime"] == "" || tag["lastUpdateTime"] == "" {
		t.Fatalf("tag metadata=%#v", tag)
	}
	if _, ok := tag["changeableAttributes"].(map[string]any); !ok {
		t.Fatalf("tag changeableAttributes=%#v", tag)
	}
	if doc["registry"] != "demo.azurecr.io" || doc["imageName"] != "firmware" {
		t.Fatalf("tag wrapper=%#v", doc)
	}

	// Tag list stays flattened under "tags".
	code, doc = getJSON("/acr/v1/firmware/_tags", "tok", "demo.azurecr.io")
	if code != http.StatusOK {
		t.Fatalf("tag list status=%d doc=%#v", code, doc)
	}
	tags, _ := doc["tags"].([]any)
	if len(tags) != 1 {
		t.Fatalf("tag list=%#v", doc)
	}

	// Manifest metadata includes nested "manifest" and standard fields.
	for _, ref := range []string{"7.2.1", manDigest} {
		code, doc = getJSON("/acr/v1/firmware/_manifests/"+url.PathEscape(ref), "tok", "demo.azurecr.io")
		if code != http.StatusOK {
			t.Fatalf("manifest metadata %s status=%d doc=%#v", ref, code, doc)
		}
		man, ok := doc["manifest"].(map[string]any)
		if !ok {
			t.Fatalf("manifest metadata %s missing nested manifest: %#v", ref, doc)
		}
		if man["digest"] != manDigest || man["architecture"] != "arm64" || man["os"] != "linux" ||
			man["mediaType"] != "application/vnd.oci.image.manifest.v1+json" ||
			man["configMediaType"] != "application/vnd.oci.image.config.v1+json" ||
			man["imageSize"] == nil || man["createdTime"] == "" || man["lastUpdateTime"] == "" {
			t.Fatalf("manifest metadata %s=%#v", ref, man)
		}
		mtags, _ := man["tags"].([]any)
		if len(mtags) != 1 || mtags[0] != "7.2.1" {
			t.Fatalf("manifest metadata tags %s=%#v", ref, man["tags"])
		}
		if _, ok := man["changeableAttributes"].(map[string]any); !ok {
			t.Fatalf("manifest changeableAttributes=%#v", man)
		}
	}

	// List metadata remains a "manifests" array with standard fields.
	code, doc = getJSON("/acr/v1/firmware/_manifests", "tok", "demo.azurecr.io")
	if code != http.StatusOK {
		t.Fatalf("manifest list status=%d doc=%#v", code, doc)
	}
	manifests, _ := doc["manifests"].([]any)
	if len(manifests) != 1 {
		t.Fatalf("manifest list=%#v", doc)
	}
	m0, _ := manifests[0].(map[string]any)
	if m0["architecture"] != "arm64" || m0["os"] != "linux" || m0["configMediaType"] == "" {
		t.Fatalf("manifest list item=%#v", m0)
	}

	// ARM listCredentials and password-form OAuth token use the same admin password.
	credReq, _ := http.NewRequest(http.MethodPost, srv.URL+armPath+"demo/listCredentials", nil)
	credReq.Header.Set("Authorization", "Bearer tok")
	credRes := mustDo(t, credReq)
	credRaw, _ := io.ReadAll(credRes.Body)
	credRes.Body.Close()
	if credRes.StatusCode != http.StatusOK {
		t.Fatalf("listCredentials status=%d body=%s", credRes.StatusCode, credRaw)
	}
	var creds struct {
		Username  string `json:"username"`
		Passwords []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"passwords"`
	}
	if err := json.Unmarshal(credRaw, &creds); err != nil {
		t.Fatal(err)
	}
	if creds.Username != "demo" || len(creds.Passwords) != 2 || creds.Passwords[0].Value == "" {
		t.Fatalf("credentials=%#v", creds)
	}

	postForm := func(path, body, host string) (int, map[string]any, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
		req.Host = host
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res := mustDo(t, req)
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		var doc map[string]any
		_ = json.Unmarshal(raw, &doc)
		return res.StatusCode, doc, string(raw)
	}
	form := url.Values{
		"grant_type": {"password"},
		"service":    {"containerregistry.azure.net"},
		"scope":      {"repository:firmware:pull"},
		"username":   {"demo"},
		"password":   {creds.Passwords[0].Value},
	}.Encode()
	code, doc, raw := postForm("/oauth2/token", form, "demo.azurecr.io")
	if code != http.StatusOK {
		t.Fatalf("password grant status=%d body=%s", code, raw)
	}
	tok, _ := doc["access_token"].(string)
	if tok == "" {
		t.Fatalf("password grant missing access_token: %s", raw)
	}
	code, _ = getJSON("/v2/", tok, "demo.azurecr.io")
	if code != http.StatusOK {
		t.Fatalf("v2 with password-granted token status=%d", code)
	}
	code, doc = getJSON("/acr/v1/firmware/_manifests/7.2.1", tok, "demo.azurecr.io")
	if code != http.StatusOK {
		t.Fatalf("metadata with password-granted token status=%d body=%#v", code, doc)
	}

	// Wrong password and disabled admin registry fail closed.
	badForm := url.Values{
		"grant_type": {"password"},
		"service":    {"containerregistry.azure.net"},
		"scope":      {"repository:firmware:pull"},
		"username":   {"demo"},
		"password":   {"wrong"},
	}.Encode()
	if code, _, raw := postForm("/oauth2/token", badForm, "demo.azurecr.io"); code == http.StatusOK || strings.Contains(raw, "access_token") {
		t.Fatalf("wrong admin password minted token: %d %s", code, raw)
	}
	disabledReq, _ := http.NewRequest(http.MethodPost, srv.URL+armPath+"closed/listCredentials", nil)
	disabledReq.Header.Set("Authorization", "Bearer tok")
	disabledRes := mustDo(t, disabledReq)
	disabledRes.Body.Close()
	if disabledRes.StatusCode == http.StatusOK {
		t.Fatal("listCredentials must fail when admin user is disabled")
	}
	disabledForm := url.Values{
		"grant_type": {"password"},
		"service":    {"containerregistry.azure.net"},
		"scope":      {"repository:firmware:pull"},
		"username":   {"closed"},
		"password":   {creds.Passwords[0].Value},
	}.Encode()
	if code, _, raw := postForm("/oauth2/token", disabledForm, "closed.azurecr.io"); code == http.StatusOK || strings.Contains(raw, "access_token") {
		t.Fatalf("disabled registry password grant minted token: %d %s", code, raw)
	}
}
