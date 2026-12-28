package acr_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
)

func srvHost(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

func TestV2DiscoveryReferrersDeleteAndBlobIsolation(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	h := v2Handler(t, st)
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	seedV2Image(t, srv.URL)

	// Repository tags/list and both catalog shapes.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/hello/tags/list", nil)
	req.Header.Set("Authorization", "Bearer tok")
	res := mustDo(t, req)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("tags/list %d", res.StatusCode)
	}
	var tags struct {
		Name string   `json:"name"`
		Tags []string `json:"tags"`
	}
	_ = json.NewDecoder(res.Body).Decode(&tags)
	res.Body.Close()
	if tags.Name != "hello" || len(tags.Tags) != 1 || tags.Tags[0] != "latest" {
		t.Fatalf("tags %+v", tags)
	}
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/v2/_catalog", nil)
	req.Header.Set("Authorization", "Bearer tok")
	res = mustDo(t, req)
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"hello"`) {
		t.Fatalf("catalog %d %s", res.StatusCode, raw)
	}
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/acr/v1/_catalog", nil)
	req.Header.Set("Authorization", "Bearer tok")
	res = mustDo(t, req)
	raw, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"repositories"`) {
		t.Fatalf("acr catalog %d %s", res.StatusCode, raw)
	}

	// Upload a blob and manifest into hello; blob must not resolve under another repo.
	blob := []byte("isolated-layer")
	sum := sha256.Sum256(blob)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	post, _ := http.NewRequest(http.MethodPost, srv.URL+"/v2/hello/blobs/uploads/", nil)
	post.Header.Set("Authorization", "Bearer tok")
	pr := mustDo(t, post)
	loc := pr.Header.Get("Location")
	pr.Body.Close()
	put, _ := http.NewRequest(http.MethodPut, srv.URL+loc+"?digest="+digest, strings.NewReader(string(blob)))
	put.Header.Set("Authorization", "Bearer tok")
	ur := mustDo(t, put)
	ur.Body.Close()
	if ur.StatusCode != http.StatusCreated {
		t.Fatalf("upload %d", ur.StatusCode)
	}
	man := []byte(`{"schemaVersion":2,"layers":[{"digest":"` + digest + `"}]}`)
	putMan, _ := http.NewRequest(http.MethodPut, srv.URL+"/v2/hello/manifests/v1", strings.NewReader(string(man)))
	putMan.Header.Set("Authorization", "Bearer tok")
	putMan.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	mr := mustDo(t, putMan)
	mr.Body.Close()
	if mr.StatusCode != http.StatusCreated {
		t.Fatalf("put manifest %d", mr.StatusCode)
	}
	// Referrer manifest pointing at the first.
	manDigest := sha256.Sum256(man)
	ref := []byte(`{"schemaVersion":2,"artifactType":"application/vnd.test.sig","subject":{"digest":"sha256:` + hex.EncodeToString(manDigest[:]) + `"}}`)
	putRef, _ := http.NewRequest(http.MethodPut, srv.URL+"/v2/hello/manifests/sig", strings.NewReader(string(ref)))
	putRef.Header.Set("Authorization", "Bearer tok")
	putRef.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	rr := mustDo(t, putRef)
	rr.Body.Close()
	if rr.StatusCode != http.StatusCreated {
		t.Fatalf("put referrer %d", rr.StatusCode)
	}
	refReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/hello/referrers/sha256:"+hex.EncodeToString(manDigest[:]), nil)
	refReq.Header.Set("Authorization", "Bearer tok")
	refRes := mustDo(t, refReq)
	refRaw, _ := io.ReadAll(refRes.Body)
	refRes.Body.Close()
	if refRes.StatusCode != http.StatusOK || !strings.Contains(string(refRaw), "application/vnd.test.sig") {
		t.Fatalf("referrers %d %s", refRes.StatusCode, refRaw)
	}

	// Blob is scoped to the repository.
	okBlob, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/hello/blobs/"+digest, nil)
	okBlob.Header.Set("Authorization", "Bearer tok")
	obr := mustDo(t, okBlob)
	obr.Body.Close()
	if obr.StatusCode != http.StatusOK {
		t.Fatalf("in-repo blob %d", obr.StatusCode)
	}
	cross, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/other/blobs/"+digest, nil)
	cross.Header.Set("Authorization", "Bearer tok")
	cr := mustDo(t, cross)
	crRaw, _ := io.ReadAll(cr.Body)
	cr.Body.Close()
	if cr.StatusCode != http.StatusNotFound || !strings.Contains(string(crRaw), "BLOB_UNKNOWN") {
		t.Fatalf("cross-repo blob %d %s", cr.StatusCode, crRaw)
	}

	// Chunked upload (POST, PATCH, PUT).
	chunk := []byte("chunked-data")
	chunkDigest := sha256.Sum256(chunk)
	cd := "sha256:" + hex.EncodeToString(chunkDigest[:])
	p1, _ := http.NewRequest(http.MethodPost, srv.URL+"/v2/hello/blobs/uploads/", nil)
	p1.Header.Set("Authorization", "Bearer tok")
	pr1 := mustDo(t, p1)
	loc = pr1.Header.Get("Location")
	pr1.Body.Close()
	patched, _ := http.NewRequest(http.MethodPatch, srv.URL+loc, strings.NewReader("chunked-"))
	patched.Header.Set("Authorization", "Bearer tok")
	patched.Header.Set("Content-Type", "application/octet-stream")
	pr2 := mustDo(t, patched)
	pr2.Body.Close()
	if pr2.StatusCode != http.StatusAccepted {
		t.Fatalf("patch upload %d", pr2.StatusCode)
	}
	finish, _ := http.NewRequest(http.MethodPut, srv.URL+loc+"?digest="+cd, strings.NewReader("data"))
	finish.Header.Set("Authorization", "Bearer tok")
	pr3 := mustDo(t, finish)
	pr3.Body.Close()
	if pr3.StatusCode != http.StatusCreated {
		t.Fatalf("finish chunked upload %d", pr3.StatusCode)
	}

	// Manifest HEAD and DELETE by digest.
	head, _ := http.NewRequest(http.MethodHead, srv.URL+"/v2/hello/manifests/sha256:"+hex.EncodeToString(manDigest[:]), nil)
	head.Header.Set("Authorization", "Bearer tok")
	hr := mustDo(t, head)
	hr.Body.Close()
	if hr.StatusCode != http.StatusOK {
		t.Fatalf("head manifest %d", hr.StatusCode)
	}
	del, _ := http.NewRequest(http.MethodDelete, srv.URL+"/v2/hello/manifests/sha256:"+hex.EncodeToString(manDigest[:]), nil)
	del.Header.Set("Authorization", "Bearer tok")
	dr := mustDo(t, del)
	dr.Body.Close()
	if dr.StatusCode != http.StatusAccepted {
		t.Fatalf("delete manifest %d", dr.StatusCode)
	}
	gone, _ := http.NewRequest(http.MethodGet, srv.URL+"/v2/hello/manifests/sha256:"+hex.EncodeToString(manDigest[:]), nil)
	gone.Header.Set("Authorization", "Bearer tok")
	gr := mustDo(t, gone)
	gr.Body.Close()
	if gr.StatusCode != http.StatusNotFound {
		t.Fatalf("deleted manifest %d", gr.StatusCode)
	}
}

func TestV2OAuthExchangeRespectsAcrPullScopes(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if err := st.PutAccessToken(authn.HashToken("pull-token"), "puller", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-pull", Scope: "/subscriptions/sub", RoleDefinitionID: authz.RoleAcrPull, PrincipalID: "puller",
	}); err != nil {
		t.Fatal(err)
	}
	h := v2Handler(t, st)
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := srvHost(t, srv)

	form := url.Values{"grant_type": {"access_token"}, "service": {host}, "access_token": {"pull-token"}}.Encode()
	ex, _ := http.NewRequest(http.MethodPost, srv.URL+"/oauth2/exchange", strings.NewReader(form))
	ex.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	exRes := mustDo(t, ex)
	exRaw, _ := io.ReadAll(exRes.Body)
	exRes.Body.Close()
	if exRes.StatusCode != http.StatusOK {
		t.Fatalf("exchange %d %s", exRes.StatusCode, exRaw)
	}
	var exBody struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(exRaw, &exBody); err != nil || exBody.RefreshToken == "" {
		t.Fatalf("exchange body %s", exRaw)
	}

	token := func(scope string) (int, string) {
		body := url.Values{
			"grant_type": {"refresh_token"}, "service": {host}, "scope": {scope}, "refresh_token": {exBody.RefreshToken},
		}.Encode()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/oauth2/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res := mustDo(t, req)
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res.StatusCode, string(raw)
	}
	if code, raw := token("repository:hello:pull"); code != http.StatusOK {
		t.Fatalf("pull token %d %s", code, raw)
	}
	if code, raw := token("repository:hello:push"); code != http.StatusForbidden {
		t.Fatalf("push token %d %s", code, raw)
	}
	if code, raw := token("registry:catalog:*"); code != http.StatusForbidden {
		t.Fatalf("catalog token %d %s", code, raw)
	}

	// A pull-scoped token cannot push even when the principal has a push role.
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-owner", Scope: "/subscriptions/sub", RoleDefinitionID: authz.RoleOwner, PrincipalID: "puller",
	}); err != nil {
		t.Fatal(err)
	}
	code, raw := token("repository:hello:pull")
	if code != http.StatusOK {
		t.Fatalf("pull token2 %d %s", code, raw)
	}
	var tokBody struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal([]byte(raw), &tokBody)
	put, _ := http.NewRequest(http.MethodPut, srv.URL+"/v2/hello/manifests/evil", strings.NewReader(`{"schemaVersion":2}`))
	put.Header.Set("Authorization", "Bearer "+tokBody.AccessToken)
	put.Header.Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
	pr := mustDo(t, put)
	pr.Body.Close()
	if pr.StatusCode != http.StatusForbidden {
		t.Fatalf("pull token push %d", pr.StatusCode)
	}
}

func TestV2CatalogListerRoleGrantsCatalogOnly(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if err := st.PutAccessToken(authn.HashToken("catalog-token"), "lister", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-catalog", Scope: "/subscriptions/sub", RoleDefinitionID: authz.RoleContainerRegistryRepositoryCatalogLister, PrincipalID: "lister",
	}); err != nil {
		t.Fatal(err)
	}
	h := v2Handler(t, st)
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := srvHost(t, srv)

	form := url.Values{"grant_type": {"access_token"}, "service": {host}, "access_token": {"catalog-token"}}.Encode()
	ex, _ := http.NewRequest(http.MethodPost, srv.URL+"/oauth2/exchange", strings.NewReader(form))
	ex.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	exRes := mustDo(t, ex)
	var exBody struct {
		RefreshToken string `json:"refresh_token"`
	}
	_ = json.NewDecoder(exRes.Body).Decode(&exBody)
	exRes.Body.Close()
	if exRes.StatusCode != http.StatusOK || exBody.RefreshToken == "" {
		t.Fatalf("exchange %d", exRes.StatusCode)
	}
	token := func(scope string) int {
		body := url.Values{"grant_type": {"refresh_token"}, "service": {host}, "scope": {scope}, "refresh_token": {exBody.RefreshToken}}.Encode()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/oauth2/token", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res := mustDo(t, req)
		res.Body.Close()
		return res.StatusCode
	}
	if code := token("registry:catalog:*"); code != http.StatusOK {
		t.Fatalf("catalog token %d", code)
	}
	if code := token("repository:hello:pull"); code != http.StatusForbidden {
		t.Fatalf("pull token %d", code)
	}
}

func TestV2RegistryHostPingAndCatalogAuthorization(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	for _, name := range []string{"ironvale", "ironvaleinternal"} {
		if err := st.UpsertProviderResource("Microsoft.ContainerRegistry/registries", "victim", "rg", name, "westeurope", `{"loginServer":"`+name+`.azurecr.io"}`); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PutAccessToken(authn.HashToken("suite-token"), "suite-user", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-release", Scope: "/subscriptions/victim/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/ironvale",
		RoleDefinitionID: authz.RoleAcrPull, PrincipalID: "suite-user",
	}); err != nil {
		t.Fatal(err)
	}
	h := v2Handler(t, st)
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ping := func(host, path string) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Host = host
		req.Header.Set("Authorization", "Bearer suite-token")
		res := mustDo(t, req)
		raw, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res.StatusCode, string(raw)
	}
	if code, raw := ping("ironvale.azurecr.io", "/v2/"); code != http.StatusOK {
		t.Fatalf("release ping %d %s", code, raw)
	}
	if code, raw := ping("ironvaleinternal.azurecr.io", "/v2/"); code != http.StatusForbidden || !strings.Contains(raw, "DENIED") {
		t.Fatalf("staging ping %d %s", code, raw)
	}
	if code, raw := ping("", "/v2/"); code != http.StatusForbidden {
		t.Fatalf("hostless ping %d %s", code, raw)
	}
	if code, raw := ping("ironvale.azurecr.io", "/v2/_catalog"); code != http.StatusForbidden || !strings.Contains(raw, "DENIED") {
		t.Fatalf("acr-pull-only catalog %d %s", code, raw)
	}
}

func TestARMRegistryResponseHasLoginServerAndSku(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	h := v2Handler(t, st)
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	body := `{"location":"eastus","sku":{"name":"Basic","tier":"Basic"},"properties":{"adminUserEnabled":false}}`
	req, _ := http.NewRequest(http.MethodPut, srv.URL+"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.ContainerRegistry/registries/demo", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Content-Type", "application/json")
	res := mustDo(t, req)
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("put %d %s", res.StatusCode, raw)
	}
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	props, _ := doc["properties"].(map[string]any)
	if props["loginServer"] != "demo.azurecr.io" || props["provisioningState"] != "Succeeded" {
		t.Fatalf("registry props %#v", props)
	}
	sku, _ := doc["sku"].(map[string]any)
	if sku["name"] != "Basic" {
		t.Fatalf("sku %#v", sku)
	}
	_ = base64.StdEncoding
}
