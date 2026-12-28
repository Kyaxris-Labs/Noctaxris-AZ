package storage_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/storage"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

type queueMessageResponse struct {
	MessageText string `json:"MessageText"`
	Messages    []struct {
		MessageText string `json:"MessageText"`
	} `json:"Messages"`
}

func (q queueMessageResponse) texts() []string {
	out := make([]string, 0, len(q.Messages))
	for _, m := range q.Messages {
		out = append(out, m.MessageText)
	}
	return out
}

func setupQueueTestServer(t *testing.T) (*store.Store, *httptest.Server, string) {
	t.Helper()
	st := openStore(t)
	t.Cleanup(func() { st.Close() })
	key, err := st.UpsertStorageAccount("sub", "rg", "acctq", "eastus", "127.0.0.1:4599")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateQueue("acctq", "jobs"); err != nil {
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
	t.Cleanup(srv.Close)
	return st, srv, key
}

func doQueueRequest(t *testing.T, method, url, body string, sign func(*http.Request)) (int, http.Header, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if sign != nil {
		sign(req)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, res.Header, raw
}

func sharedKeySigner(account, key string) func(*http.Request) {
	return func(r *http.Request) { signSharedKey(r, account, key) }
}

func decodeQueueResponse(t *testing.T, raw []byte) queueMessageResponse {
	t.Helper()
	var out queueMessageResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode queue response %q: %v", raw, err)
	}
	return out
}

func assertQueueTexts(t *testing.T, got queueMessageResponse, want ...string) {
	t.Helper()
	texts := got.texts()
	if len(want) == 0 {
		if len(texts) != 0 {
			t.Fatalf("messages = %v, want none", texts)
		}
		return
	}
	if got.MessageText != want[0] {
		t.Fatalf("MessageText = %q, want %q (all=%v)", got.MessageText, want[0], texts)
	}
	if len(texts) != len(want) {
		t.Fatalf("Messages = %v, want %v", texts, want)
	}
	for i := range want {
		if texts[i] != want[i] {
			t.Fatalf("Messages = %v, want %v", texts, want)
		}
	}
}

func TestQueuePeekMultiMessageMetadataAndReceive(t *testing.T) {
	st, srv, key := setupQueueTestServer(t)
	sign := sharedKeySigner("acctq", key)
	base := srv.URL + "/queue/acctq/jobs"

	getMeta := func(query string) (int, http.Header, int, string) {
		t.Helper()
		code, hdr, raw := doQueueRequest(t, http.MethodGet, base+query, "", sign)
		var meta struct {
			ApproximateMessagesCount int    `json:"approximateMessagesCount"`
			Queue                    string `json:"queue"`
		}
		if code == http.StatusOK {
			if err := json.Unmarshal(raw, &meta); err != nil {
				t.Fatalf("decode metadata %q: %v", raw, err)
			}
		}
		return code, hdr, meta.ApproximateMessagesCount, meta.Queue
	}

	// Empty queue: peek 204, metadata 200 with zero visible count.
	if code, _, _ := doQueueRequest(t, http.MethodGet, base+"?peekonly=true", "", sign); code != http.StatusNoContent {
		t.Fatalf("empty peekonly=%d want 204", code)
	}
	if code, _, _ := doQueueRequest(t, http.MethodGet, base+"?comp=peek", "", sign); code != http.StatusNoContent {
		t.Fatalf("empty comp=peek=%d want 204", code)
	}
	code, hdr, count, queueName := getMeta("?comp=metadata&restype=queue")
	if code != http.StatusOK || count != 0 || queueName != "jobs" || hdr.Get("x-ms-approximate-messages-count") != "0" {
		t.Fatalf("empty metadata code=%d count=%d queue=%q header=%q", code, count, queueName, hdr.Get("x-ms-approximate-messages-count"))
	}

	for i := 1; i <= 4; i++ {
		body := fmt.Sprintf(`{"MessageText":"m%d"}`, i)
		code, _, raw := doQueueRequest(t, http.MethodPost, base, body, sign)
		if code != http.StatusCreated {
			t.Fatalf("post m%d code=%d body=%s", i, code, raw)
		}
	}

	// Metadata reports visible count without consuming; comp is case-insensitive.
	code, hdr, count, queueName = getMeta("?comp=Metadata")
	if code != http.StatusOK || count != 4 || queueName != "jobs" || hdr.Get("x-ms-approximate-messages-count") != "4" {
		t.Fatalf("metadata code=%d count=%d queue=%q header=%q", code, count, queueName, hdr.Get("x-ms-approximate-messages-count"))
	}
	if hdr.Get("x-ms-queue-name") != "jobs" {
		t.Fatalf("x-ms-queue-name=%q", hdr.Get("x-ms-queue-name"))
	}

	// Peek numofmessages returns multiple visible messages without consuming.
	code, _, raw := doQueueRequest(t, http.MethodGet, base+"?peekonly=true&numofmessages=2", "", sign)
	if code != http.StatusOK {
		t.Fatalf("peek n=2 code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "m1", "m2")
	if _, _, count, _ = getMeta("?comp=metadata"); count != 4 {
		t.Fatalf("peek must not consume, count=%d", count)
	}

	// comp=peek accepts peek numofmessages too.
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?comp=peek&numofmessages=10", "", sign)
	if code != http.StatusOK {
		t.Fatalf("comp=peek code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "m1", "m2", "m3", "m4")

	// Invalid numofmessages is 400 InvalidInput for peek and consume.
	for _, query := range []string{
		"?peekonly=true&numofmessages=0",
		"?peekonly=true&numofmessages=-1",
		"?peekonly=true&numofmessages=nope",
		"?numofmessages=0",
		"?numofmessages=nope",
	} {
		code, _, raw = doQueueRequest(t, http.MethodGet, base+query, "", sign)
		if code != http.StatusBadRequest || !strings.Contains(string(raw), "InvalidInput") {
			t.Fatalf("%s code=%d body=%s, want 400 InvalidInput", query, code, raw)
		}
	}

	// Receive with visibilitytimeout hides the consumed messages.
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?numofmessages=2&visibilitytimeout=30", "", sign)
	if code != http.StatusOK {
		t.Fatalf("receive n=2 code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "m1", "m2")
	if _, _, count, _ = getMeta("?comp=metadata"); count != 2 {
		t.Fatalf("hidden messages must not count, count=%d", count)
	}

	// Peek returns only currently visible messages (hidden m1/m2 excluded).
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?peekonly=true&numofmessages=10", "", sign)
	if code != http.StatusOK {
		t.Fatalf("peek visible code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "m3", "m4")

	// Receive consumes only visible messages, skipping hidden ones.
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?numofmessages=10", "", sign)
	if code != http.StatusOK {
		t.Fatalf("receive visible code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "m3", "m4")
	if _, _, count, _ = getMeta("?comp=metadata"); count != 0 {
		t.Fatalf("consumed messages still counted: %d", count)
	}
	if code, _, _ := doQueueRequest(t, http.MethodGet, base+"?peekonly=true", "", sign); code != http.StatusNoContent {
		t.Fatalf("peek after consume=%d want 204", code)
	}
	// Store-level helpers agree with the HTTP view.
	visible, err := st.PeekN("acctq", "jobs", 32)
	if err != nil || len(visible) != 0 {
		t.Fatalf("PeekN after consume = %v, %v", visible, err)
	}
	if n, err := st.CountVisibleQueueMessages("acctq", "jobs"); err != nil || n != 0 {
		t.Fatalf("CountVisibleQueueMessages after consume = %d, %v", n, err)
	}
}

func TestQueuePeekCapAndReceiveDefaultSingle(t *testing.T) {
	st, srv, key := setupQueueTestServer(t)
	sign := sharedKeySigner("acctq", key)
	base := srv.URL + "/queue/acctq/jobs"
	for i := 1; i <= 35; i++ {
		if err := st.Enqueue("acctq", "jobs", fmt.Sprintf("msg-%02d", i)); err != nil {
			t.Fatal(err)
		}
	}

	// numofmessages is capped at 32.
	code, _, raw := doQueueRequest(t, http.MethodGet, base+"?peekonly=true&numofmessages=99", "", sign)
	if code != http.StatusOK {
		t.Fatalf("peek cap code=%d body=%s", code, raw)
	}
	resp := decodeQueueResponse(t, raw)
	if len(resp.Messages) != 32 || resp.MessageText != "msg-01" || resp.texts()[31] != "msg-32" {
		t.Fatalf("peek cap len=%d first=%q last=%q", len(resp.Messages), resp.MessageText, resp.texts()[len(resp.texts())-1])
	}

	// Plain receive without peek consumes exactly one message by default.
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?numofmessages=1", "", sign)
	if code != http.StatusOK {
		t.Fatalf("receive default code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "msg-01")
	code, hdr, raw := doQueueRequest(t, http.MethodGet, base+"?comp=metadata", "", sign)
	if code != http.StatusOK || hdr.Get("x-ms-approximate-messages-count") != "34" {
		t.Fatalf("metadata after single receive code=%d header=%q body=%s", code, hdr.Get("x-ms-approximate-messages-count"), raw)
	}

	// Multiple receive consumes in order and returns MessageText plus Messages.
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?numofmessages=3", "", sign)
	if code != http.StatusOK {
		t.Fatalf("receive n=3 code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "msg-02", "msg-03", "msg-04")

	// Peek default returns one message without consuming it.
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?comp=peek", "", sign)
	if code != http.StatusOK {
		t.Fatalf("peek default code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "msg-05")
}

func TestQueueVisibilityTimeoutExpiryWithPeekAndMetadata(t *testing.T) {
	st, srv, key := setupQueueTestServer(t)
	sign := sharedKeySigner("acctq", key)
	base := srv.URL + "/queue/acctq/jobs"
	for _, m := range []string{"first", "second"} {
		if err := st.Enqueue("acctq", "jobs", m); err != nil {
			t.Fatal(err)
		}
	}

	code, _, raw := doQueueRequest(t, http.MethodGet, base+"?visibilitytimeout=1", "", sign)
	if code != http.StatusOK {
		t.Fatalf("receive hidden code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "first")

	// Hidden message is excluded from count and peek while invisible.
	code, hdr, _ := doQueueRequest(t, http.MethodGet, base+"?comp=metadata", "", sign)
	if code != http.StatusOK || hdr.Get("x-ms-approximate-messages-count") != "1" {
		t.Fatalf("metadata while hidden code=%d header=%q", code, hdr.Get("x-ms-approximate-messages-count"))
	}
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?peekonly=true&numofmessages=5", "", sign)
	if code != http.StatusOK {
		t.Fatalf("peek while hidden code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "second")

	// After the visibility timeout elapses the hidden message is visible again.
	time.Sleep(1200 * time.Millisecond)
	code, hdr, _ = doQueueRequest(t, http.MethodGet, base+"?comp=metadata", "", sign)
	if code != http.StatusOK || hdr.Get("x-ms-approximate-messages-count") != "2" {
		t.Fatalf("metadata after expiry code=%d header=%q", code, hdr.Get("x-ms-approximate-messages-count"))
	}
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?peekonly=true&numofmessages=5", "", sign)
	if code != http.StatusOK {
		t.Fatalf("peek after expiry code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "first", "second")
}

func TestQueueSASPerOperationHTTP(t *testing.T) {
	st, srv, key := setupQueueTestServer(t)
	base := srv.URL + "/queue/acctq/jobs"
	for _, m := range []string{"m1", "m2", "m3"} {
		if err := st.Enqueue("acctq", "jobs", m); err != nil {
			t.Fatal(err)
		}
	}
	sasSigner := func(sp string) func(*http.Request) {
		return func(r *http.Request) {
			applySAS(r, key, sp, "2099-01-01T00:00:00Z")
		}
	}

	// sp=r allows metadata and peek, but not plain receive or add.
	code, hdr, raw := doQueueRequest(t, http.MethodGet, base+"?comp=metadata", "", sasSigner("r"))
	if code != http.StatusOK || hdr.Get("x-ms-approximate-messages-count") != "3" {
		t.Fatalf("r metadata code=%d header=%q body=%s", code, hdr.Get("x-ms-approximate-messages-count"), raw)
	}
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?peekonly=true&numofmessages=2", "", sasSigner("r"))
	if code != http.StatusOK {
		t.Fatalf("r peekonly code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "m1", "m2")
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?comp=peek", "", sasSigner("r"))
	if code != http.StatusOK {
		t.Fatalf("r comp=peek code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "m1")
	if code, _, raw := doQueueRequest(t, http.MethodGet, base+"/messages", "", sasSigner("r")); code != http.StatusForbidden {
		t.Fatalf("r plain receive code=%d body=%s, want 403", code, raw)
	}
	if code, _, raw := doQueueRequest(t, http.MethodPost, base, `{"MessageText":"nope"}`, sasSigner("r")); code != http.StatusForbidden {
		t.Fatalf("r add code=%d body=%s, want 403", code, raw)
	}
	if code, _, raw := doQueueRequest(t, http.MethodPut, base, "", sasSigner("r")); code != http.StatusForbidden {
		t.Fatalf("r create queue code=%d body=%s, want 403", code, raw)
	}

	// sp=p allows plain receive, but not peek, metadata, or add.
	for _, query := range []string{"/messages?peekonly=true", "?comp=peek", "?comp=metadata"} {
		if code, _, raw := doQueueRequest(t, http.MethodGet, base+query, "", sasSigner("p")); code != http.StatusForbidden {
			t.Fatalf("p %s code=%d body=%s, want 403", query, code, raw)
		}
	}
	if code, _, raw := doQueueRequest(t, http.MethodPost, base, `{"MessageText":"nope"}`, sasSigner("p")); code != http.StatusForbidden {
		t.Fatalf("p add code=%d body=%s, want 403", code, raw)
	}
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?numofmessages=1", "", sasSigner("p"))
	if code != http.StatusOK {
		t.Fatalf("p receive code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "m1")

	// sp=a allows add only.
	code, _, raw = doQueueRequest(t, http.MethodPost, base, `{"MessageText":"m4"}`, sasSigner("a"))
	if code != http.StatusCreated {
		t.Fatalf("a add code=%d body=%s", code, raw)
	}
	for _, query := range []string{"", "?peekonly=true", "?comp=metadata"} {
		if code, _, raw := doQueueRequest(t, http.MethodGet, base+query, "", sasSigner("a")); code != http.StatusForbidden {
			t.Fatalf("a GET %q code=%d body=%s, want 403", query, code, raw)
		}
	}

	// sp=rap combines peek and receive.
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?comp=peek&numofmessages=5", "", sasSigner("rap"))
	if code != http.StatusOK {
		t.Fatalf("rap peek code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "m2", "m3", "m4")
	code, _, raw = doQueueRequest(t, http.MethodGet, base+"?numofmessages=1", "", sasSigner("rap"))
	if code != http.StatusOK {
		t.Fatalf("rap receive code=%d body=%s", code, raw)
	}
	assertQueueTexts(t, decodeQueueResponse(t, raw), "m2")
}
