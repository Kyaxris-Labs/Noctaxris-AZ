package storage

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/azerrors"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func newStorageRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-0000-0000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return hex.EncodeToString(b[0:4]) + "-" + hex.EncodeToString(b[4:6]) + "-" +
		hex.EncodeToString(b[6:8]) + "-" + hex.EncodeToString(b[8:10]) + "-" +
		hex.EncodeToString(b[10:16])
}

func (h *Handler) withStorageHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if w.Header().Get("x-ms-request-id") == "" {
			id := strings.TrimSpace(r.Header.Get("X-Request-Id"))
			if id == "" {
				id = newStorageRequestID()
			}
			w.Header().Set("x-ms-request-id", id)
		}
		if v := strings.TrimSpace(r.Header.Get("x-ms-version")); v != "" {
			w.Header().Set("x-ms-version", v)
		}
		if cid := strings.TrimSpace(r.Header.Get("x-ms-client-request-id")); cid != "" {
			w.Header().Set("x-ms-client-request-id", cid)
		}
		next(w, r)
	}
}

func standardStorageClient(r *http.Request) bool {
	if r == nil {
		return false
	}
	return strings.TrimSpace(r.Header.Get("x-ms-version")) != ""
}

func storageWantsXMLError(r *http.Request) bool {
	if standardStorageClient(r) {
		return true
	}
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(accept, "application/xml") || strings.Contains(accept, "text/xml")
}

type storageXMLError struct {
	XMLName xml.Name `xml:"Error"`
	Code    string   `xml:"Code"`
	Message string   `xml:"Message"`
}

func storageError(w http.ResponseWriter, r *http.Request, status int, code, message string) {
	w.Header().Set("x-ms-error-code", code)
	if storageWantsXMLError(r) {
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(xml.Header))
		_ = xml.NewEncoder(w).Encode(storageXMLError{Code: code, Message: message})
		return
	}
	azerrors.StorageError(w, status, code, message)
}

func writeStorageXML(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(xml.Header))
	enc := xml.NewEncoder(w)
	enc.Indent("", "  ")
	_ = enc.Encode(v)
}

func writeStorageXMLBytes(w http.ResponseWriter, code int, v any) []byte {
	var buf bytes.Buffer
	_, _ = buf.WriteString(xml.Header)
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	_ = enc.Encode(v)
	body := buf.Bytes()
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(code)
	_, _ = w.Write(body)
	return body
}

func storageTimeNow() string {
	return time.Now().UTC().Truncate(time.Second).Format(http.TimeFormat)
}

// storageHTTPTime converts a persisted RFC3339 storage timestamp to the HTTP
// date format used in Last-Modified and XML list responses.
func storageHTTPTime(raw string) string {
	raw = strings.TrimSpace(raw)
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339, http.TimeFormat} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC().Truncate(time.Second).Format(http.TimeFormat)
		}
	}
	return time.Unix(0, 0).UTC().Format(http.TimeFormat)
}

func storageETagFor(parts ...[]byte) string {
	h := sha256.New()
	for _, part := range parts {
		_, _ = h.Write(part)
	}
	sum := h.Sum(nil)
	return `"0x` + hex.EncodeToString(sum[:8]) + `"`
}

func storageETagForString(parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	sum := h.Sum(nil)
	return `"0x` + hex.EncodeToString(sum[:8]) + `"`
}

func parseByteRange(header string, size int64) (start, end int64, ok, invalid bool) {
	spec := strings.TrimSpace(header)
	if spec == "" {
		return 0, 0, false, false
	}
	if !strings.HasPrefix(strings.ToLower(spec), "bytes=") {
		return 0, 0, false, true
	}
	spec = strings.TrimSpace(spec[6:])
	if strings.Contains(spec, ",") {
		return 0, 0, false, true
	}
	a, b, found := strings.Cut(spec, "-")
	if !found {
		return 0, 0, false, true
	}
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	if size <= 0 {
		return 0, 0, false, true
	}
	if a == "" {
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n <= 0 {
			return 0, 0, false, true
		}
		if n > size {
			n = size
		}
		return size - n, size - 1, true, false
	}
	start, err := strconv.ParseInt(a, 10, 64)
	if err != nil || start < 0 || start >= size {
		return 0, 0, false, true
	}
	if b == "" {
		return start, size - 1, true, false
	}
	end, err = strconv.ParseInt(b, 10, 64)
	if err != nil || end < start {
		return 0, 0, false, true
	}
	if end >= size {
		end = size - 1
	}
	return start, end, true, false
}

func enqueueMessageText(r *http.Request, raw []byte) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", errors.New("message body is required")
	}
	if trimmed[0] == '<' {
		var env struct {
			XMLName     xml.Name `xml:"QueueMessage"`
			MessageText string   `xml:"MessageText"`
		}
		if err := xml.Unmarshal(trimmed, &env); err != nil {
			return "", errors.New("message XML is not valid")
		}
		if strings.TrimSpace(env.MessageText) == "" {
			return "", errors.New("MessageText is required")
		}
		return env.MessageText, nil
	}
	var envelope struct {
		MessageText string `json:"MessageText"`
	}
	if trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &envelope); err != nil || envelope.MessageText == "" {
			return "", errors.New("MessageText is required")
		}
		return envelope.MessageText, nil
	}
	return strings.TrimSpace(string(raw)), nil
}

func readBoundedBody(r *http.Request, limit int64) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r.Body, limit))
}

func queueTimes(insertedAt string) (inserted, expires, visible time.Time) {
	if t, err := time.Parse(time.RFC3339, insertedAt); err == nil {
		inserted = t.UTC()
	} else {
		inserted = time.Now().UTC()
	}
	return inserted, inserted.Add(7 * 24 * time.Hour), inserted
}

func queuePopReceipt(m store.QueueMessage) string {
	return "AgAAAA==" + strconv.FormatInt(m.ID, 10) + "=="
}
