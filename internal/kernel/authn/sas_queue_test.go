package authn_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
)

func TestQueueSASPermissionsPerOperation(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	key := base64.StdEncoding.EncodeToString([]byte("queue-sas-key"))
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(method, pathQuery, sp string) *http.Request {
		t.Helper()
		u := pathQuery
		if strings.Contains(u, "?") {
			u += "&"
		} else {
			u += "?"
		}
		u += "sp=" + sp + "&se=2026-06-02T00:00:00Z&sv=2022-11-02"
		if strings.HasPrefix(pathQuery, "/blob/") {
			pathPart := strings.Split(pathQuery, "?")[0]
			if len(strings.Split(pathPart, "/")) >= 5 {
				u += "&sr=b"
			} else {
				u += "&sr=c"
			}
		}
		req := httptest.NewRequest(method, u, nil)
		q := req.URL.Query()
		mac := hmac.New(sha256.New, raw)
		_, _ = mac.Write([]byte(authn.StorageSASStringToSign(req)))
		q.Set("sig", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		req.URL.RawQuery = q.Encode()
		return req
	}

	cases := []struct {
		sp        string
		method    string
		pathQuery string
		want      bool
	}{
		// Queue reads: peek and metadata need r; plain GET consumes and needs p.
		{"r", http.MethodGet, "/queue/acct/q?peekonly=true", true},
		{"r", http.MethodGet, "/queue/acct/q?peekonly=TRUE", true},
		{"r", http.MethodGet, "/queue/acct/q?comp=peek", true},
		{"r", http.MethodGet, "/queue/acct/q?comp=Peek", true},
		{"r", http.MethodGet, "/queue/acct/q?comp=metadata", true},
		{"r", http.MethodGet, "/queue/acct/q?comp=Metadata", true},
		{"r", http.MethodGet, "/queue/acct/q", true},
		{"r", http.MethodGet, "/queue/acct/q/messages", false},
		{"r", http.MethodPost, "/queue/acct/q", false},
		{"p", http.MethodGet, "/queue/acct/q", false},
		{"p", http.MethodGet, "/queue/acct/q?visibilitytimeout=30", true},
		{"p", http.MethodGet, "/queue/acct/q/messages", true},
		{"p", http.MethodGet, "/queue/acct/q/messages?peekonly=false", true},
		{"p", http.MethodGet, "/queue/acct/q/messages?peekonly=true", false},
		{"p", http.MethodGet, "/queue/acct/q?comp=peek", false},
		{"p", http.MethodGet, "/queue/acct/q?comp=metadata", false},
		{"p", http.MethodPost, "/queue/acct/q", false},
		{"a", http.MethodPost, "/queue/acct/q", true},
		{"a", http.MethodGet, "/queue/acct/q", false},
		{"rap", http.MethodGet, "/queue/acct/q?peekonly=true", true},
		{"rap", http.MethodGet, "/queue/acct/q?comp=metadata", true},
		{"rap", http.MethodGet, "/queue/acct/q/messages", true},
		{"rap", http.MethodPost, "/queue/acct/q", true},
		{"c", http.MethodPut, "/queue/acct/q", true},
		{"w", http.MethodPut, "/queue/acct/q", true},
		{"r", http.MethodPut, "/queue/acct/q", false},
		{"u", http.MethodPut, "/queue/acct/q/messages/1", true},
		{"p", http.MethodPut, "/queue/acct/q/messages/1", false},
		{"p", http.MethodDelete, "/queue/acct/q/messages/1", true},
		{"d", http.MethodDelete, "/queue/acct/q", true},
		// Blob and table SAS behavior is unchanged.
		{"r", http.MethodGet, "/blob/acct/c/b", true},
		{"r", http.MethodGet, "/blob/acct/c", false},
		{"l", http.MethodGet, "/blob/acct/c", true},
		{"p", http.MethodGet, "/blob/acct/c/b", false},
		{"w", http.MethodPut, "/blob/acct/c/b", true},
		{"r", http.MethodPut, "/blob/acct/c/b", false},
		{"c", http.MethodPut, "/table/acct/tbl", true},
		{"a", http.MethodPost, "/table/acct/tbl", true},
		{"r", http.MethodGet, "/table/acct/tbl/x/y", true},
		{"p", http.MethodGet, "/table/acct/tbl/x/y", false},
	}
	for _, tc := range cases {
		req := sign(tc.method, tc.pathQuery, tc.sp)
		if got := authn.SASPermitsRequest(tc.sp, req); got != tc.want {
			t.Fatalf("SASPermitsRequest(%q, %s %s) = %v, want %v", tc.sp, tc.method, tc.pathQuery, got, tc.want)
		}
		if got := authn.VerifyStorageSAS(key, req, now); got != tc.want {
			t.Fatalf("VerifyStorageSAS sp=%q %s %s = %v, want %v", tc.sp, tc.method, tc.pathQuery, got, tc.want)
		}
	}
}
