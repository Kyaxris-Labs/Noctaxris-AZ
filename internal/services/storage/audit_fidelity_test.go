package storage_test

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/storage"
)

func newStorageTestServer(t *testing.T, storeHandler *storage.Handler) (*storage.Handler, *httptest.Server) {
	t.Helper()
	mux := http.NewServeMux()
	storeHandler.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return storeHandler, srv
}

func storageDo(t *testing.T, method, url string, body string, headers map[string]string, sign func(*http.Request)) (*http.Response, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("x-ms-version", "2023-11-03")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if sign != nil {
		sign(req)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, b
}

func TestStorageTimestampsEncryptionAndServiceEndpoint(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	key, err := st.UpsertStorageAccount("sub", "rg", "acct1", "eastus", "127.0.0.1:4599")
	if err != nil {
		t.Fatal(err)
	}
	h := &storage.Handler{
		Store:      st,
		Auth:       &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token"},
		ListenAddr: "127.0.0.1:4599",
	}
	_, srv := newStorageTestServer(t, h)
	sign := func(r *http.Request) { signSharedKey(r, "acct1", key) }

	res, _ := storageDo(t, http.MethodPut, srv.URL+"/blob/acct1/c1", "", nil, sign)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("put container %d", res.StatusCode)
	}
	res, _ = storageDo(t, http.MethodPut, srv.URL+"/blob/acct1/c1/a.txt", "hello-stable", map[string]string{"Content-Type": "text/plain"}, sign)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("put blob %d", res.StatusCode)
	}
	putLM := res.Header.Get("Last-Modified")
	putETag := res.Header.Get("ETag")
	if putLM == "" || putETag == "" || res.Header.Get("x-ms-request-server-encrypted") != "true" {
		t.Fatalf("put headers lm=%q etag=%q enc=%q", putLM, putETag, res.Header.Get("x-ms-request-server-encrypted"))
	}
	rec, ok, err := st.GetBlobRecord("acct1", "c1", "a.txt")
	if err != nil || !ok || rec.CreatedAt == "" || rec.UpdatedAt == "" {
		t.Fatalf("stored blob timestamps: %#v ok=%v err=%v", rec, ok, err)
	}
	if got := storageHTTPTimeForTest(rec.UpdatedAt); got != putLM {
		t.Fatalf("stored updated %q != put Last-Modified %q", got, putLM)
	}

	res, body := storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1/a.txt", "", nil, sign)
	if res.StatusCode != http.StatusOK || string(body) != "hello-stable" {
		t.Fatalf("get blob %d %q", res.StatusCode, body)
	}
	if res.Header.Get("Last-Modified") != putLM || res.Header.Get("ETag") != putETag {
		t.Fatalf("get fail headers lm=%q etag=%q", res.Header.Get("Last-Modified"), res.Header.Get("ETag"))
	}
	if res.Header.Get("x-ms-server-encrypted") != "true" || res.Header.Get("x-ms-creation-time") == "" {
		t.Fatalf("get encryption/creation headers: %v", res.Header)
	}
	// Repeated HEAD returns the same stable timestamps.
	res, _ = storageDo(t, http.MethodHead, srv.URL+"/blob/acct1/c1/a.txt", "", nil, sign)
	if res.StatusCode != http.StatusOK || res.Header.Get("Last-Modified") != putLM ||
		res.Header.Get("x-ms-server-encrypted") != "true" {
		t.Fatalf("head blob %d lm=%q enc=%q", res.StatusCode, res.Header.Get("Last-Modified"), res.Header.Get("x-ms-server-encrypted"))
	}

	// Container properties and list share persisted timestamps and no internal port.
	res, _ = storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1?restype=container&comp=properties", "", nil, sign)
	containerLM := res.Header.Get("Last-Modified")
	if res.StatusCode != http.StatusOK || containerLM == "" {
		t.Fatalf("container properties %d lm=%q", res.StatusCode, containerLM)
	}
	res, _ = storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1?restype=container&comp=properties", "", nil, sign)
	if res.Header.Get("Last-Modified") != containerLM {
		t.Fatalf("container Last-Modified not stable: %q vs %q", res.Header.Get("Last-Modified"), containerLM)
	}

	res, body = storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1?restype=container&comp=list", "", nil, sign)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("list blobs %d %s", res.StatusCode, body)
	}
	for _, needle := range []string{"<Creation-Time>", "<ServerEncrypted>true</ServerEncrypted>", "<Name>a.txt</Name>"} {
		if !strings.Contains(string(body), needle) {
			t.Fatalf("blob list missing %q: %s", needle, body)
		}
	}
	if strings.Contains(string(body), "127.0.0.1:4599") {
		t.Fatalf("blob list leaked internal endpoint: %s", body)
	}
	// Forwarded origin wins for ServiceEndpoint.
	res, body = storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1?restype=container&comp=list", "",
		map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-Host": "files.example.test"}, sign)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("list forwarded %d", res.StatusCode)
	}
	if !strings.Contains(string(body), `ServiceEndpoint="https://files.example.test/"`) {
		t.Fatalf("forwarded ServiceEndpoint missing: %s", body)
	}
	if bytesContains(body, "4599") {
		t.Fatalf("forwarded list leaked internal port: %s", body)
	}

	// Container list XML uses stored timestamps.
	res, body = storageDo(t, http.MethodGet, srv.URL+"/blob/acct1?comp=list", "", nil, sign)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "<Name>c1</Name>") ||
		!strings.Contains(string(body), "<Last-Modified>") || strings.Contains(string(body), "127.0.0.1:4599") {
		t.Fatalf("container list %d %s", res.StatusCode, body)
	}

	// Queue metadata timestamps are persisted too.
	res, _ = storageDo(t, http.MethodPut, srv.URL+"/queue/acct1/q1", "", nil, sign)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("put queue %d", res.StatusCode)
	}
	queueLM := res.Header.Get("Last-Modified")
	res, _ = storageDo(t, http.MethodGet, srv.URL+"/queue/acct1/q1?restype=queue&comp=metadata", "", nil, sign)
	if res.StatusCode != http.StatusOK || res.Header.Get("Last-Modified") != queueLM {
		t.Fatalf("queue metadata %d lm=%q want %q", res.StatusCode, res.Header.Get("Last-Modified"), queueLM)
	}
	res, body = storageDo(t, http.MethodGet, srv.URL+"/queue/acct1?comp=list", "", nil, sign)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "<Name>q1</Name>") ||
		!strings.Contains(string(body), "<Last-Modified>") {
		t.Fatalf("queue list %d %s", res.StatusCode, body)
	}
}

func bytesContains(b []byte, s string) bool { return strings.Contains(string(b), s) }

func storageHTTPTimeForTest(raw string) string {
	tm, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return raw
	}
	return tm.UTC().Truncate(time.Second).Format(http.TimeFormat)
}

func TestStorageSASPermissionMismatchMetadataTagsAndContainerSAS(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	key, err := st.UpsertStorageAccount("sub", "rg", "acct1", "eastus", "127.0.0.1:4599")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateContainer("acct1", "c1"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutBlob("acct1", "c1", "a.txt", []byte("hello"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	h := &storage.Handler{
		Store:      st,
		Auth:       &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token"},
		ListenAddr: "127.0.0.1:4599",
	}
	_, srv := newStorageTestServer(t, h)
	shared := func(r *http.Request) { signSharedKey(r, "acct1", key) }

	readSAS := func(r *http.Request) { applySAS(r, key, "r", "2099-01-01T00:00:00Z") }
	res, _ := storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1/a.txt", "", nil, readSAS)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("read SAS get %d", res.StatusCode)
	}
	res, _ = storageDo(t, http.MethodPut, srv.URL+"/blob/acct1/c1/new.txt", "x", nil, readSAS)
	if res.StatusCode != http.StatusForbidden || res.Header.Get("x-ms-error-code") != "AuthorizationPermissionMismatch" {
		t.Fatalf("read SAS put %d code=%q", res.StatusCode, res.Header.Get("x-ms-error-code"))
	}
	res, _ = storageDo(t, http.MethodDelete, srv.URL+"/blob/acct1/c1/a.txt", "", nil, readSAS)
	if res.StatusCode != http.StatusForbidden || res.Header.Get("x-ms-error-code") != "AuthorizationPermissionMismatch" {
		t.Fatalf("read SAS delete %d code=%q", res.StatusCode, res.Header.Get("x-ms-error-code"))
	}
	tampered := func(r *http.Request) {
		applySAS(r, key, "r", "2099-01-01T00:00:00Z")
		q := r.URL.Query()
		q.Set("sig", "AAAA")
		r.URL.RawQuery = q.Encode()
	}
	res, _ = storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1/a.txt", "", nil, tampered)
	if res.StatusCode != http.StatusForbidden || res.Header.Get("x-ms-error-code") != "AuthenticationFailed" {
		t.Fatalf("tampered SAS %d code=%q", res.StatusCode, res.Header.Get("x-ms-error-code"))
	}
	expired := func(r *http.Request) { applySAS(r, key, "r", "2020-01-01T00:00:00Z") }
	res, _ = storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1/a.txt", "", nil, expired)
	if res.StatusCode != http.StatusForbidden || res.Header.Get("x-ms-error-code") != "AuthenticationFailed" {
		t.Fatalf("expired SAS %d code=%q", res.StatusCode, res.Header.Get("x-ms-error-code"))
	}

	// Set metadata, read metadata-only, and verify normal GET still returns metadata.
	res, _ = storageDo(t, http.MethodPut, srv.URL+"/blob/acct1/c1/a.txt?comp=metadata", "", map[string]string{
		"x-ms-meta-owner": "alice",
		"x-ms-meta-role":  "ops",
	}, shared)
	if res.StatusCode != http.StatusOK || res.Header.Get("Last-Modified") == "" {
		t.Fatalf("set metadata %d headers=%v", res.StatusCode, res.Header)
	}
	res, body := storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1/a.txt?comp=metadata", "", nil, readSAS)
	if res.StatusCode != http.StatusOK || len(body) != 0 || res.Header.Get("x-ms-meta-owner") != "alice" {
		t.Fatalf("get metadata %d body=%q headers=%v", res.StatusCode, body, res.Header)
	}
	res, body = storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1/a.txt", "", nil, readSAS)
	if res.StatusCode != http.StatusOK || string(body) != "hello" || res.Header.Get("x-ms-meta-role") != "ops" {
		t.Fatalf("normal get with metadata %d body=%q headers=%v", res.StatusCode, body, res.Header)
	}

	// Blob tags PUT/GET.
	tagsXML := `<Tags><TagSet><Tag><Key>env</Key><Value>lab</Value></Tag><Tag><Key>tier</Key><Value>gold</Value></Tag></TagSet></Tags>`
	res, _ = storageDo(t, http.MethodPut, srv.URL+"/blob/acct1/c1/a.txt?comp=tags", tagsXML,
		map[string]string{"Content-Type": "application/xml"}, shared)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("set tags %d %s", res.StatusCode, body)
	}
	res, body = storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1/a.txt?comp=tags", "", nil, readSAS)
	if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Type"), "xml") {
		t.Fatalf("get tags %d ct=%q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	var decoded struct {
		TagSet struct {
			Tags []struct {
				Key   string `xml:"Key"`
				Value string `xml:"Value"`
			} `xml:"Tag"`
		} `xml:"TagSet"`
	}
	if err := xml.Unmarshal(body, &decoded); err != nil || len(decoded.TagSet.Tags) != 2 {
		t.Fatalf("decode tags %q err=%v", body, err)
	}

	// Container SAS list/properties with x-ms-version are standard (XML list, header properties).
	containerSAS := func(r *http.Request) { applySAS(r, key, "rl", "2099-01-01T00:00:00Z") }
	res, body = storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1?restype=container&comp=list", "", nil, containerSAS)
	if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Type"), "xml") ||
		!strings.Contains(string(body), "<EnumerationResults") || !strings.Contains(string(body), "<Name>a.txt</Name>") {
		t.Fatalf("container SAS list %d ct=%q body=%s", res.StatusCode, res.Header.Get("Content-Type"), body)
	}
	res, body = storageDo(t, http.MethodGet, srv.URL+"/blob/acct1/c1?restype=container&comp=properties", "", nil, containerSAS)
	if res.StatusCode != http.StatusOK || len(body) != 0 || strings.Contains(res.Header.Get("Content-Type"), "json") ||
		res.Header.Get("Last-Modified") == "" {
		t.Fatalf("container SAS properties %d ct=%q body=%s", res.StatusCode, res.Header.Get("Content-Type"), body)
	}
}

func TestStorageListKeysDistinctAndSecondaryKeyWorks(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	key1, err := st.UpsertStorageAccount("sub", "rg", "acct1", "eastus", "127.0.0.1:4599")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateContainer("acct1", "c1"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutBlob("acct1", "c1", "a.txt", []byte("key-test"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	_, key1b, ok, err := st.GetStorageAccountKeysIn("sub", "rg", "acct1")
	if err != nil || !ok || key1b == "" || key1b == key1 {
		t.Fatalf("distinct keys: key1=%q key2=%q ok=%v err=%v", key1, key1b, ok, err)
	}
	h := &storage.Handler{
		Store:      st,
		Auth:       &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token"},
		ListenAddr: "127.0.0.1:4599",
	}
	_, srv := newStorageTestServer(t, h)
	arm := srv.URL + "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/acct1/listKeys"
	req, _ := http.NewRequest(http.MethodPost, arm, nil)
	req.Header.Set("Authorization", "Bearer root-token")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("listKeys %d %s", res.StatusCode, b)
	}
	var body struct {
		Keys []struct {
			KeyName string `json:"keyName"`
			Value   string `json:"value"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Keys) != 2 || body.Keys[0].KeyName != "key1" || body.Keys[1].KeyName != "key2" ||
		body.Keys[0].Value == "" || body.Keys[1].Value == "" || body.Keys[0].Value == body.Keys[1].Value ||
		body.Keys[0].Value != key1 || body.Keys[1].Value != key1b {
		t.Fatalf("listKeys body %#v", body)
	}
	// key2 works for Shared Key and SAS verification.
	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/blob/acct1/c1/a.txt", nil)
	signSharedKey(req2, "acct1", body.Keys[1].Value)
	res2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res2.Body)
	res2.Body.Close()
	if res2.StatusCode != http.StatusOK || string(b) != "key-test" {
		t.Fatalf("key2 shared key GET %d %q", res2.StatusCode, b)
	}
	req3, _ := http.NewRequest(http.MethodGet, srv.URL+"/blob/acct1/c1/a.txt", nil)
	applySAS(req3, body.Keys[1].Value, "r", "2099-01-01T00:00:00Z")
	res3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	b, _ = io.ReadAll(res3.Body)
	res3.Body.Close()
	if res3.StatusCode != http.StatusOK || string(b) != "key-test" {
		t.Fatalf("key2 SAS GET %d %q", res3.StatusCode, b)
	}
	updatedKey1, err := st.UpsertStorageAccount("sub", "rg", "acct1", "westus", "127.0.0.1:4599")
	if err != nil || updatedKey1 != key1 {
		t.Fatalf("upsert changed primary: %q %v", updatedKey1, err)
	}
	_, key2After, _, err := st.GetStorageAccountKeysIn("sub", "rg", "acct1")
	if err != nil || key2After != key1b {
		t.Fatalf("upsert changed secondary: %q %v", key2After, err)
	}
}
