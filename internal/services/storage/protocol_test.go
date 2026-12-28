package storage_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/storage"
)

func TestStandardBlobProtocolHeadersXMLAndRanges(t *testing.T) {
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
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	do := func(method, path, body string, sign func(*http.Request)) *http.Response {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("x-ms-version", "2023-11-03")
		if body != "" {
			req.Header.Set("Content-Type", "text/plain")
		}
		if sign != nil {
			sign(req)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	sign := func(r *http.Request) { signSharedKey(r, "acct1", key) }

	res := do(http.MethodPut, "/blob/acct1/c1", "", sign)
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create container %d", res.StatusCode)
	}
	res = do(http.MethodPut, "/blob/acct1/c1/hello.txt", "hello-world", sign)
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("put blob %d", res.StatusCode)
	}
	if res.Header.Get("ETag") == "" || res.Header.Get("Last-Modified") == "" || res.Header.Get("x-ms-request-id") == "" {
		t.Fatalf("put headers etag=%q lm=%q rid=%q", res.Header.Get("ETag"), res.Header.Get("Last-Modified"), res.Header.Get("x-ms-request-id"))
	}

	// GET blob headers and body.
	res = do(http.MethodGet, "/blob/acct1/c1/hello.txt", "", sign)
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "hello-world" {
		t.Fatalf("get blob %d %q", res.StatusCode, body)
	}
	for _, hdr := range []string{"ETag", "Last-Modified", "x-ms-request-id"} {
		if res.Header.Get(hdr) == "" {
			t.Fatalf("missing %s", hdr)
		}
	}
	if res.Header.Get("Content-Length") != "11" || res.Header.Get("Content-Type") != "text/plain" ||
		res.Header.Get("x-ms-blob-type") != "BlockBlob" {
		t.Fatalf("get headers cl=%q ct=%q type=%q", res.Header.Get("Content-Length"), res.Header.Get("Content-Type"), res.Header.Get("x-ms-blob-type"))
	}

	// HEAD blob returns headers without body.
	res = do(http.MethodHead, "/blob/acct1/c1/hello.txt", "", sign)
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || len(body) != 0 || res.Header.Get("Content-Length") != "11" {
		t.Fatalf("head blob %d body=%q cl=%q", res.StatusCode, body, res.Header.Get("Content-Length"))
	}

	// Range request.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/blob/acct1/c1/hello.txt", nil)
	req.Header.Set("x-ms-version", "2023-11-03")
	req.Header.Set("x-ms-range", "bytes=0-4")
	sign(req)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusPartialContent || string(body) != "hello" ||
		res.Header.Get("Content-Range") != "bytes 0-4/11" {
		t.Fatalf("range %d body=%q cr=%q", res.StatusCode, body, res.Header.Get("Content-Range"))
	}

	// Invalid range returns 416 XML error.
	req, _ = http.NewRequest(http.MethodGet, srv.URL+"/blob/acct1/c1/hello.txt", nil)
	req.Header.Set("x-ms-version", "2023-11-03")
	req.Header.Set("x-ms-range", "bytes=99-100")
	sign(req)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusRequestedRangeNotSatisfiable || !strings.Contains(string(body), "<Code>InvalidRange</Code>") {
		t.Fatalf("invalid range %d %s", res.StatusCode, body)
	}

	// List blobs XML carries the real stored Content-Length and blob properties.
	res = do(http.MethodGet, "/blob/acct1/c1?restype=container&comp=list", "", sign)
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(res.Header.Get("Content-Type"), "application/xml") ||
		res.Header.Get("x-ms-request-id") == "" {
		t.Fatalf("list blobs %d %q ct=%q", res.StatusCode, body, res.Header.Get("Content-Type"))
	}
	for _, needle := range []string{"<EnumerationResults", "<Name>hello.txt</Name>", "<Content-Length>11</Content-Length>", "<Etag>", "<Last-Modified>", "<BlobType>BlockBlob</BlobType>"} {
		if !strings.Contains(string(body), needle) {
			t.Fatalf("list blobs XML missing %q: %s", needle, body)
		}
	}

	// List containers XML.
	res = do(http.MethodGet, "/blob/acct1?comp=list", "", sign)
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(body), "<EnumerationResults") ||
		!strings.Contains(string(body), "<Name>c1</Name>") || !strings.Contains(string(body), "<Etag>") {
		t.Fatalf("list containers %d %s", res.StatusCode, body)
	}

	// Missing blob returns Azure XML error for x-ms-version clients.
	res = do(http.MethodGet, "/blob/acct1/c1/missing.txt", "", sign)
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusNotFound || res.Header.Get("x-ms-error-code") != "BlobNotFound" ||
		!strings.Contains(string(body), "<Error>") || !strings.Contains(string(body), "<Code>BlobNotFound</Code>") {
		t.Fatalf("missing blob %d %q header=%q", res.StatusCode, body, res.Header.Get("x-ms-error-code"))
	}
}

func TestStandardQueueXMLProtocolSASAndPathStyleAccount(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	key, err := st.UpsertStorageAccount("sub", "rg", "acctq", "eastus", "127.0.0.1:4599")
	if err != nil {
		t.Fatal(err)
	}
	h := &storage.Handler{
		Store:      st,
		Auth:       &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token"},
		ListenAddr: "127.0.0.1:4599",
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	do := func(method, path, body, ctype string, sign func(*http.Request)) *http.Response {
		t.Helper()
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequest(method, srv.URL+path, rdr)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("x-ms-version", "2023-11-03")
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		if sign != nil {
			sign(req)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	sign := func(r *http.Request) { signSharedKey(r, "acctq", key) }

	res := do(http.MethodPut, "/queue/acctq/q1?restype=queue", "", "", sign)
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create queue %d", res.StatusCode)
	}
	xmlBody := `<QueueMessage><MessageText>xml-hello</MessageText></QueueMessage>`
	res = do(http.MethodPost, "/queue/acctq/q1/messages", xmlBody, "application/xml", sign)
	putBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusCreated || !strings.Contains(res.Header.Get("Content-Type"), "application/xml") ||
		!strings.Contains(string(putBody), "<QueueMessagesList>") || !strings.Contains(string(putBody), "<MessageId>") ||
		!strings.Contains(string(putBody), "<PopReceipt>") {
		t.Fatalf("put message %d %s", res.StatusCode, putBody)
	}

	res = do(http.MethodGet, "/queue/acctq/q1/messages?peekonly=true&numofmessages=5", "", "", sign)
	peekBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(peekBody), "<MessageText>xml-hello</MessageText>") ||
		strings.Contains(string(peekBody), "<PopReceipt>") {
		t.Fatalf("peek message %d %s", res.StatusCode, peekBody)
	}

	res = do(http.MethodGet, "/queue/acctq/q1/messages?numofmessages=5", "", "", sign)
	getBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(getBody), "<PopReceipt>") ||
		!strings.Contains(string(getBody), "<MessageText>xml-hello</MessageText>") {
		t.Fatalf("get messages %d %s", res.StatusCode, getBody)
	}
	// Empty peek on a standard client is 200 with an empty XML list.
	res = do(http.MethodGet, "/queue/acctq/q1/messages?peekonly=true", "", "", sign)
	emptyBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(emptyBody), "<QueueMessagesList>") {
		t.Fatalf("empty peek %d %s", res.StatusCode, emptyBody)
	}

	res = do(http.MethodGet, "/queue/acctq/q1?restype=queue&comp=metadata", "", "", sign)
	metaBody, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || len(metaBody) != 0 || res.Header.Get("x-ms-approximate-messages-count") != "0" ||
		res.Header.Get("x-ms-queue-name") != "q1" {
		t.Fatalf("metadata %d body=%q headers=%v", res.StatusCode, metaBody, res.Header)
	}

	// Queue service SAS sp=rap on standard /messages routes.
	sasSign := func(r *http.Request) { applySAS(r, key, "rap", "2099-01-01T00:00:00Z") }
	res = do(http.MethodPost, "/queue/acctq/q1/messages", `<QueueMessage><MessageText>sas-hello</MessageText></QueueMessage>`,
		"application/xml", sasSign)
	res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("SAS put message %d", res.StatusCode)
	}
	res = do(http.MethodGet, "/queue/acctq/q1/messages?peekonly=true&numofmessages=5", "", "", sasSign)
	peekBody, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(peekBody), "sas-hello") {
		t.Fatalf("SAS peek %d %s", res.StatusCode, peekBody)
	}

	// Path-style SDK quirk: account derived from endpoint path signs as
	// "queue/acctq" while the route account remains acctq.
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/queue/acctq/q1/messages?peekonly=true", nil)
	req.Header.Set("x-ms-version", "2023-11-03")
	sts := authn.StorageStringToSignWithAccount(req, "queue/acctq")
	rawKey, _ := base64.StdEncoding.DecodeString(key)
	sig := hmacSHA256B64Bytes(rawKey, sts)
	req.Header.Set("Authorization", "SharedKey queue/acctq:"+sig)
	res, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	peekBody, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.Contains(string(peekBody), "sas-hello") {
		t.Fatalf("path-style account signature %d %s", res.StatusCode, peekBody)
	}
}

func hmacSHA256B64Bytes(key []byte, text string) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(text))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
