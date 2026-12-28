package authn

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ParseSharedKeyAuthorization parses Authorization: SharedKey account:signature.
func ParseSharedKeyAuthorization(header string) (account, signature string, ok bool) {
	const prefix = "SharedKey "
	if !strings.HasPrefix(header, prefix) {
		return "", "", false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(header, prefix))
	i := strings.IndexByte(rest, ':')
	if i <= 0 {
		return "", "", false
	}
	return rest[:i], rest[i+1:], true
}

// VerifyStorageSharedKey verifies an Azure Storage HMAC-SHA256 signature.
// The account key is base64-decoded when it decodes cleanly, else used raw.
func VerifyStorageSharedKey(accountKey, stringToSign, providedSig string) bool {
	if stringToSign == "" || providedSig == "" || accountKey == "" {
		return false
	}
	key := decodeAccountKey(accountKey)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(stringToSign))
	want := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(want), []byte(providedSig))
}

func decodeAccountKey(accountKey string) []byte {
	key, err := base64.StdEncoding.DecodeString(accountKey)
	if err != nil {
		return []byte(accountKey)
	}
	return key
}

// storageServiceAccount extracts the lab route service and account from a path
// such as /blob/{account}/{container}/{blob}. Host-style requests are rewritten
// onto this same path shape by the hostroute middleware before handlers run.
func storageServiceAccount(path string) (service, account string, ok bool) {
	trimmed := strings.TrimPrefix(path, "/")
	if trimmed == "" {
		return "", "", false
	}
	parts := strings.SplitN(trimmed, "/", 3)
	if len(parts) < 2 {
		return "", "", false
	}
	service = strings.ToLower(parts[0])
	switch service {
	case "blob", "queue", "table":
	default:
		return "", "", false
	}
	account = parts[1]
	if account == "" {
		return "", "", false
	}
	return service, account, true
}

// StorageStringToSign builds the official Azure Storage Shared Key string-to-sign
// for the request's service (blob, queue, or table) and path account.
func StorageStringToSign(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	service, account, ok := storageServiceAccount(r.URL.Path)
	if !ok {
		return ""
	}
	return storageSharedKeyStringToSign(r, service, account)
}

// StorageStringToSignWithAccount builds the Shared Key string-to-sign using the
// supplied signed account name. Path-style endpoints can make SDK clients that
// derive the account from the endpoint path sign with "/service/account"; the
// handler still bounds that value to the route account before calling this.
func StorageStringToSignWithAccount(r *http.Request, signedAccount string) string {
	if r == nil || r.URL == nil || signedAccount == "" {
		return ""
	}
	service, _, ok := storageServiceAccount(r.URL.Path)
	if !ok {
		return ""
	}
	return storageSharedKeyStringToSign(r, service, signedAccount)
}

func storageSharedKeyStringToSign(r *http.Request, service, account string) string {
	if service == "table" {
		return storageTableSharedKeyStringToSign(r, service, account)
	}
	return storageBlobQueueSharedKeyStringToSign(r, service, account)
}

func storageBlobQueueSharedKeyStringToSign(r *http.Request, service, account string) string {
	verb := strings.ToUpper(r.Method)
	header := func(name string) string {
		return strings.TrimSpace(r.Header.Get(name))
	}
	contentLength := ""
	if r.ContentLength > 0 {
		contentLength = strconv.FormatInt(r.ContentLength, 10)
	} else if cl := header("Content-Length"); cl != "" && cl != "0" {
		contentLength = cl
	}
	date := ""
	if header("x-ms-date") == "" {
		date = header("Date")
	}
	standard := []string{
		verb,
		header("Content-Encoding"),
		header("Content-Language"),
		contentLength,
		header("Content-MD5"),
		header("Content-Type"),
		date,
		header("If-Modified-Since"),
		header("If-Match"),
		header("If-None-Match"),
		header("If-Unmodified-Since"),
		header("Range"),
	}
	canonicalHeaders := canonicalizeStorageMSHeaders(r)
	canonicalResource := storageCanonicalizedResource(r, service, account, false) + storageCanonicalizedQuery(r.URL.RawQuery)
	return strings.Join(standard, "\n") + "\n" + canonicalHeaders + canonicalResource
}

func storageTableSharedKeyStringToSign(r *http.Request, service, account string) string {
	verb := strings.ToUpper(r.Method)
	header := func(name string) string {
		return strings.TrimSpace(r.Header.Get(name))
	}
	date := header("x-ms-date")
	if date == "" {
		date = header("Date")
	}
	canonicalResource := storageCanonicalizedResource(r, service, account, false)
	if comp := r.URL.Query().Get("comp"); comp != "" {
		canonicalResource += "?comp=" + comp
	}
	return strings.Join([]string{
		verb,
		header("Content-MD5"),
		header("Content-Type"),
		date,
		canonicalResource,
	}, "\n")
}

// canonicalizeStorageMSHeaders builds the x-ms-* header block, sorted by
// lowercased header name, with linear whitespace collapsed to single spaces.
func canonicalizeStorageMSHeaders(r *http.Request) string {
	if r == nil {
		return ""
	}
	type kv struct{ k, v string }
	var ms []kv
	for k, vals := range r.Header {
		lk := strings.ToLower(strings.TrimSpace(k))
		if !strings.HasPrefix(lk, "x-ms-") {
			continue
		}
		value := strings.Join(vals, ",")
		value = collapseLinearWhitespace(value)
		ms = append(ms, kv{k: lk, v: value})
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i].k < ms[j].k })
	var b strings.Builder
	for _, h := range ms {
		b.WriteString(h.k)
		b.WriteByte(':')
		b.WriteString(h.v)
		b.WriteByte('\n')
	}
	return b.String()
}

func collapseLinearWhitespace(s string) string {
	fields := strings.Fields(s)
	return strings.Join(fields, " ")
}

// storageCanonicalizedResource builds "/" + account + resource path for Shared
// Key or service SAS. For Shared Key (escaped=true) the path is encoded as sent
// in the request URI; for SAS (escaped=false) it is the URL-decoded path.
func storageCanonicalizedResource(r *http.Request, service, account string, escaped bool) string {
	p := r.URL.Path
	if escaped {
		p = r.URL.EscapedPath()
	}
	if p == "" {
		p = "/"
	}
	if cloudStorageHostMatches(r.Host, service, account) {
		prefix := "/" + service + "/" + account
		switch {
		case p == prefix:
			p = "/"
		case strings.HasPrefix(p, prefix+"/"):
			p = strings.TrimPrefix(p, prefix)
		}
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return "/" + account + p
}

func cloudStorageHostMatches(host, service, account string) bool {
	h := strings.TrimSpace(strings.ToLower(host))
	if h == "" {
		return false
	}
	if hn, _, err := net.SplitHostPort(h); err == nil {
		h = hn
	}
	return h == account+"."+service+".core.windows.net"
}

// storageCanonicalizedQuery canonicalizes query parameters for Shared Key
// CanonicalizedResource: names lowercased, sorted, URL-decoded values, with
// repeated values sorted and comma-joined.
func storageCanonicalizedQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	type pair struct{ k, v string }
	var pairs []pair
	for _, part := range strings.Split(rawQuery, "&") {
		if part == "" {
			continue
		}
		rawKey, rawVal, _ := strings.Cut(part, "=")
		key, err := url.PathUnescape(rawKey)
		if err != nil {
			key = rawKey
		}
		val, err := url.PathUnescape(rawVal)
		if err != nil {
			val = rawVal
		}
		pairs = append(pairs, pair{k: strings.ToLower(key), v: val})
	}
	if len(pairs) == 0 {
		return ""
	}
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].k == pairs[j].k {
			return pairs[i].v < pairs[j].v
		}
		return pairs[i].k < pairs[j].k
	})
	var b strings.Builder
	for i := 0; i < len(pairs); {
		k := pairs[i].k
		vals := []string{pairs[i].v}
		j := i + 1
		for j < len(pairs) && pairs[j].k == k {
			vals = append(vals, pairs[j].v)
			j++
		}
		b.WriteByte('\n')
		b.WriteString(k)
		b.WriteByte(':')
		b.WriteString(strings.Join(vals, ","))
		i = j
	}
	return b.String()
}

// HasSAS reports whether the request carries a SAS signature query parameter.
// Presence is not authorization; call VerifyStorageSAS against the account key.
func HasSAS(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	q := r.URL.Query()
	return strings.TrimSpace(q.Get("sig")) != ""
}

// StorageSASStringToSign builds the standard service SAS string-to-sign for the
// request's service and query parameters (used by tests and tooling helpers).
func StorageSASStringToSign(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	service, account, ok := storageServiceAccount(r.URL.Path)
	if !ok {
		return ""
	}
	q := r.URL.Query()
	if q.Get("sv") == "" {
		q.Set("sv", "2020-12-06")
	}
	canonical, ok := sasServiceCanonicalResource(r, service, account, q)
	if !ok {
		return ""
	}
	return serviceSASStringToSign(service, q, canonical)
}

// ParseSASExpiry parses Azure Storage SAS se/st timestamps. Unix-only values are rejected.
func ParseSASExpiry(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05Z",
		"2006-01-02T15:04:05",
		"2006-01-02T15:04Z",
		"2006-01-02T15:04",
		"2006-01-02",
	}
	for _, layout := range layouts {
		t, err := time.Parse(layout, s)
		if err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// SASPermits reports whether signed permissions sp allow method on path.
func SASPermits(sp, method, path string) bool {
	sp = strings.ToLower(strings.TrimSpace(sp))
	if sp == "" {
		return false
	}
	method = strings.ToUpper(method)
	path = strings.Trim(path, "/")
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		return false
	}
	svc := strings.ToLower(parts[0])
	depth := len(parts)
	has := func(letters string) bool {
		for _, c := range letters {
			if strings.ContainsRune(sp, c) {
				return true
			}
		}
		return false
	}
	switch svc {
	case "blob":
		switch method {
		case http.MethodGet, http.MethodHead:
			if depth <= 3 {
				return has("l")
			}
			return has("r")
		case http.MethodPut:
			if depth <= 3 {
				return has("cw")
			}
			return has("wca")
		case http.MethodDelete:
			return has("d")
		case http.MethodPost:
			return has("aw")
		default:
			return false
		}
	case "queue":
		switch method {
		case http.MethodGet, http.MethodHead:
			// Plain GET consumes and requires p. Use SASPermitsRequest for
			// query-aware peek/metadata checks (which require r).
			return has("p")
		case http.MethodPut:
			return has("cw")
		case http.MethodPost:
			return has("a")
		case http.MethodDelete:
			return has("d")
		default:
			return false
		}
	case "table":
		seg := ""
		if len(parts) >= 3 {
			seg = parts[2]
		}
		lowerSeg := strings.ToLower(seg)
		// Standard OData table management paths (/Tables, /Tables('name')).
		if lowerSeg == "tables" || strings.HasPrefix(lowerSeg, "tables(") {
			switch method {
			case http.MethodGet, http.MethodHead:
				return has("l")
			case http.MethodPost, http.MethodPut:
				return has("c")
			case http.MethodDelete:
				return has("d")
			default:
				return false
			}
		}
		// Standard OData entity paths (/<table>(...)) carry the entity keys in
		// the table segment, so depth-based table create detection does not apply.
		if strings.Contains(seg, "(") && !strings.HasSuffix(lowerSeg, "()") {
			switch method {
			case http.MethodGet, http.MethodHead:
				return has("r")
			case http.MethodPut, http.MethodPatch, "MERGE":
				return has("u")
			case http.MethodDelete:
				return has("d")
			case http.MethodPost:
				return has("a")
			default:
				return false
			}
		}
		if strings.HasSuffix(lowerSeg, "()") {
			if method == http.MethodGet || method == http.MethodHead {
				return has("r")
			}
		}
		switch method {
		case http.MethodGet, http.MethodHead:
			if depth <= 2 {
				return has("l")
			}
			return has("r")
		case http.MethodPut, http.MethodPatch:
			if depth <= 3 {
				// Create Table requires account/service SAS Create (c), not Add/Write.
				return has("c")
			}
			return has("u")
		case "MERGE":
			return has("u")
		case http.MethodPost:
			return has("a")
		case http.MethodDelete:
			return has("d")
		default:
			return false
		}
	default:
		return false
	}
}

// SASPermitsRequest reports whether signed permissions sp allow a request,
// including queue operation queries: peek (peekonly=true or comp=peek) and
// queue metadata/properties require r; plain GET consumes and requires p.
// Other services defer to SASPermits.
func SASPermitsRequest(sp string, r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	path := r.URL.Path
	parts := strings.Split(strings.Trim(path, "/"), "/")
	method := strings.ToUpper(r.Method)
	if len(parts) >= 2 && strings.EqualFold(parts[0], "queue") {
		sp = strings.ToLower(strings.TrimSpace(sp))
		if sp == "" {
			return false
		}
		has := func(letters string) bool {
			for _, c := range letters {
				if strings.ContainsRune(sp, c) {
					return true
				}
			}
			return false
		}
		isMessagesPath := len(parts) >= 4 && strings.EqualFold(parts[3], "messages")
		hasMessageID := isMessagesPath && len(parts) == 5
		q := r.URL.Query()
		comp := strings.ToLower(strings.TrimSpace(q.Get("comp")))
		restype := strings.ToLower(strings.TrimSpace(q.Get("restype")))
		peek := strings.EqualFold(strings.TrimSpace(q.Get("peekonly")), "true") || comp == "peek"
		switch method {
		case http.MethodGet, http.MethodHead:
			if hasMessageID {
				return false
			}
			if isMessagesPath {
				if peek || comp == "metadata" || restype == "queue" {
					return has("r")
				}
				return has("p")
			}
			hasMessageQuery := strings.TrimSpace(q.Get("numofmessages")) != "" ||
				strings.TrimSpace(q.Get("visibilitytimeout")) != ""
			if peek || comp == "metadata" || restype == "queue" || !hasMessageQuery {
				return has("r")
			}
			return has("p")
		case http.MethodPut:
			if isMessagesPath {
				return has("u")
			}
			return has("cw")
		case http.MethodDelete:
			if isMessagesPath {
				return has("p") || has("d")
			}
			return has("d")
		case http.MethodPost:
			return has("a")
		}
		return SASPermits(sp, method, path)
	}
	return SASPermits(sp, method, path)
}

// VerifyStorageSAS verifies a standard Azure Storage service SAS or account SAS
// for blob, queue, or table. It checks expiry (se/st), signed protocol when
// present, resource scope/path binding (sr for blob), permissions (sp), and the
// HMAC-SHA256 signature over the official string-to-sign.
func VerifyStorageSAS(accountKey string, r *http.Request, now time.Time) bool {
	if accountKey == "" || r == nil || r.URL == nil {
		return false
	}
	service, account, ok := storageServiceAccount(r.URL.Path)
	if !ok {
		return false
	}
	q := r.URL.Query()
	sig := strings.TrimSpace(q.Get("sig"))
	if sig == "" {
		return false
	}
	se := strings.TrimSpace(q.Get("se"))
	if se == "" {
		return false
	}
	expiry, ok := ParseSASExpiry(se)
	if !ok {
		return false
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if !now.Before(expiry) {
		return false
	}
	if st := strings.TrimSpace(q.Get("st")); st != "" {
		start, ok := ParseSASExpiry(st)
		if !ok || now.Before(start) {
			return false
		}
	}
	if !sasProtocolAllowed(q.Get("spr"), r.TLS != nil) {
		return false
	}

	if isAccountSAS(q) {
		return verifyStorageAccountSAS(accountKey, service, account, r, q, sig)
	}
	return verifyStorageServiceSAS(accountKey, service, account, r, q, sig)
}

func isAccountSAS(q url.Values) bool {
	return strings.TrimSpace(q.Get("ss")) != "" || strings.TrimSpace(q.Get("srt")) != ""
}

func sasProtocolAllowed(spr string, tls bool) bool {
	spr = strings.ToLower(strings.TrimSpace(spr))
	if spr == "" {
		return true
	}
	parts := strings.Split(spr, ",")
	allowHTTP, allowHTTPS := false, false
	for _, p := range parts {
		switch strings.TrimSpace(p) {
		case "http":
			allowHTTP = true
		case "https":
			allowHTTPS = true
		default:
			return false
		}
	}
	if tls {
		return allowHTTPS
	}
	return allowHTTP
}

func verifyStorageAccountSAS(accountKey, service, account string, r *http.Request, q url.Values, sig string) bool {
	requiredService := map[string]string{"blob": "b", "queue": "q", "table": "t"}[service]
	if requiredService == "" || !strings.Contains(q.Get("ss"), requiredService) {
		return false
	}
	class, perms, ok := accountSASRequirement(service, r, q)
	if !ok {
		return false
	}
	if !strings.Contains(q.Get("srt"), class) {
		return false
	}
	sp := q.Get("sp")
	permitted := false
	for _, p := range perms {
		if strings.ContainsRune(sp, p) {
			permitted = true
			break
		}
	}
	if !permitted {
		return false
	}
	for _, sts := range accountSASStringToSigns(account, q) {
		if VerifyStorageSharedKey(accountKey, sts, sig) {
			return true
		}
	}
	return false
}

func accountSASStringToSigns(account string, q url.Values) []string {
	fields := []string{
		account,
		q.Get("sp"),
		q.Get("ss"),
		q.Get("srt"),
		q.Get("st"),
		q.Get("se"),
		q.Get("sip"),
		q.Get("spr"),
		q.Get("sv"),
	}
	// Version 2020-12-06 and later adds signed encryption scope; blob/queue
	// SDKs also emit the trailing empty/scoped line for earlier versions.
	withScope := strings.Join(append(append([]string{}, fields...), q.Get("ses")), "\n") + "\n"
	withoutScope := strings.Join(fields, "\n") + "\n"
	if sasVersionAtLeast(q.Get("sv"), "2020-12-06") {
		return []string{withScope, withoutScope}
	}
	return []string{withoutScope, withScope}
}

func accountSASRequirement(service string, r *http.Request, q url.Values) (class string, perms string, ok bool) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	// parts[0]=service, parts[1]=account, rest=resource segments
	rest := parts[2:]
	method := strings.ToUpper(r.Method)
	comp := strings.ToLower(strings.TrimSpace(q.Get("comp")))
	restype := strings.ToLower(strings.TrimSpace(q.Get("restype")))
	switch service {
	case "blob":
		if len(rest) == 0 {
			if method == http.MethodGet || method == http.MethodHead {
				return "s", "l", true
			}
			return "", "", false
		}
		if len(rest) == 1 {
			if method == http.MethodPut {
				return "c", "cw", true
			}
			if method == http.MethodDelete {
				return "c", "d", true
			}
			if method == http.MethodGet || method == http.MethodHead {
				if comp == "list" || restype == "" {
					return "c", "l", true
				}
				return "c", "r", true
			}
			return "c", "w", true
		}
		switch method {
		case http.MethodGet, http.MethodHead:
			return "o", "r", true
		case http.MethodDelete:
			return "o", "d", true
		case http.MethodPut, http.MethodPost:
			return "o", "cw", true
		default:
			return "o", "r", true
		}
	case "queue":
		if len(rest) == 0 {
			if method == http.MethodGet || method == http.MethodHead {
				return "s", "l", true
			}
			return "", "", false
		}
		onMessages := len(rest) >= 2 && strings.EqualFold(rest[1], "messages")
		if method == http.MethodPut {
			if onMessages {
				return "o", "u", true
			}
			return "c", "cw", true
		}
		if method == http.MethodDelete {
			if onMessages || len(rest) >= 2 {
				return "o", "p", true
			}
			return "c", "d", true
		}
		if method == http.MethodPost {
			return "o", "a", true
		}
		if method == http.MethodGet || method == http.MethodHead {
			if restype == "queue" || comp == "metadata" {
				return "c", "r", true
			}
			if strings.EqualFold(q.Get("peekonly"), "true") || comp == "peek" {
				return "o", "r", true
			}
			return "o", "p", true
		}
		return "o", "r", true
	case "table":
		if len(rest) == 0 {
			if method == http.MethodGet || method == http.MethodHead {
				return "c", "l", true
			}
			return "", "", false
		}
		first := rest[0]
		lowerFirst := strings.ToLower(first)
		// Standard OData table list/create/delete paths.
		if lowerFirst == "tables" || strings.HasPrefix(lowerFirst, "tables(") {
			switch method {
			case http.MethodGet, http.MethodHead:
				return "c", "l", true
			case http.MethodDelete:
				return "c", "d", true
			default:
				return "c", "cw", true
			}
		}
		// Standard OData entity/query path carries keys in the table segment.
		if len(rest) == 1 && strings.Contains(first, "(") {
			switch method {
			case http.MethodPost:
				return "o", "a", true
			case http.MethodPut, http.MethodPatch, "MERGE":
				return "o", "u", true
			case http.MethodDelete:
				return "o", "d", true
			default:
				return "o", "r", true
			}
		}
		if len(rest) == 1 {
			switch method {
			case http.MethodPut:
				return "c", "cw", true
			case http.MethodDelete:
				return "c", "d", true
			case http.MethodPost:
				return "o", "a", true
			case http.MethodGet, http.MethodHead:
				if r.URL.Query().Get("comp") == "list" {
					return "c", "l", true
				}
				return "o", "r", true
			default:
				return "o", "r", true
			}
		}
		switch method {
		case http.MethodPost:
			return "o", "a", true
		case http.MethodPut, http.MethodPatch, "MERGE":
			return "o", "u", true
		case http.MethodDelete:
			return "o", "d", true
		default:
			return "o", "r", true
		}
	}
	return "", "", false
}

func verifyStorageServiceSAS(accountKey, service, account string, r *http.Request, q url.Values, sig string) bool {
	sv := strings.TrimSpace(q.Get("sv"))
	if sv == "" || !sasVersionAtLeast(sv, "2015-04-05") {
		return false
	}
	canonical, ok := sasServiceCanonicalResource(r, service, account, q)
	if !ok {
		return false
	}
	if !SASPermitsRequest(q.Get("sp"), r) {
		return false
	}
	sts := serviceSASStringToSignWithVersion(service, q, canonical, sv)
	if sts == "" {
		return false
	}
	return VerifyStorageSharedKey(accountKey, sts, sig)
}

func sasServiceCanonicalResource(r *http.Request, service, account string, q url.Values) (string, bool) {
	rest := strings.TrimPrefix(r.URL.Path, "/"+service+"/"+account)
	if rest != "" && !strings.HasPrefix(rest, "/") {
		return "", false
	}
	rest = strings.TrimPrefix(rest, "/")
	segments := splitNonEmptySegments(rest)
	if len(segments) == 0 {
		return "", false
	}
	prefix := "/" + service
	if sv := strings.TrimSpace(q.Get("sv")); sv != "" && !sasVersionAtLeast(sv, "2015-02-21") {
		prefix = ""
	}
	switch service {
	case "blob":
		sr := strings.ToLower(strings.TrimSpace(q.Get("sr")))
		switch sr {
		case "b", "bs", "bv":
			if len(segments) < 2 {
				return "", false
			}
			return prefix + "/" + account + "/" + strings.Join(segments, "/"), true
		case "c":
			return prefix + "/" + account + "/" + segments[0], true
		default:
			// Directory SAS (sr=d) is not modeled by this emulator.
			return "", false
		}
	case "queue":
		// Queue service SAS is scoped to the queue root; standard message
		// operations append /messages[/messageId] beneath that queue path.
		if len(segments) >= 2 {
			allowed := strings.EqualFold(segments[1], "messages") && len(segments) <= 3
			if !allowed {
				return "", false
			}
		}
		return prefix + "/" + account + "/" + segments[0], true
	case "table":
		first := segments[0]
		lowerFirst := strings.ToLower(first)
		if lowerFirst == "tables" || strings.HasPrefix(lowerFirst, "tables(") {
			return "", false
		}
		tableName := first
		if i := strings.IndexByte(tableName, '('); i > 0 {
			tableName = tableName[:i]
		}
		if tn := strings.TrimSpace(q.Get("tn")); tn != "" && !strings.EqualFold(tn, tableName) {
			return "", false
		}
		return prefix + "/" + account + "/" + strings.ToLower(tableName), true
	}
	return "", false
}

func splitNonEmptySegments(p string) []string {
	if p == "" {
		return nil
	}
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func serviceSASStringToSign(service string, q url.Values, canonical string) string {
	return serviceSASStringToSignWithVersion(service, q, canonical, q.Get("sv"))
}

func serviceSASStringToSignWithVersion(service string, q url.Values, canonical, sv string) string {
	switch service {
	case "blob":
		base := []string{
			q.Get("sp"),
			q.Get("st"),
			q.Get("se"),
			canonical,
			q.Get("si"),
			q.Get("sip"),
			q.Get("spr"),
			q.Get("sv"),
		}
		switch {
		case sasVersionAtLeast(sv, "2020-12-06"):
			fields := append(append([]string{}, base...),
				q.Get("sr"),
				q.Get("snapshot"),
				q.Get("ses"),
				q.Get("rscc"),
				q.Get("rscd"),
				q.Get("rsce"),
				q.Get("rscl"),
				q.Get("rsct"),
			)
			return strings.Join(fields, "\n")
		case sasVersionAtLeast(sv, "2018-11-09"):
			fields := append(append([]string{}, base...),
				q.Get("sr"),
				q.Get("snapshot"),
				q.Get("rscc"),
				q.Get("rscd"),
				q.Get("rsce"),
				q.Get("rscl"),
				q.Get("rsct"),
			)
			return strings.Join(fields, "\n")
		default:
			fields := append(append([]string{}, base...),
				q.Get("rscc"),
				q.Get("rscd"),
				q.Get("rsce"),
				q.Get("rscl"),
				q.Get("rsct"),
			)
			return strings.Join(fields, "\n")
		}
	case "queue":
		fields := []string{
			q.Get("sp"),
			q.Get("st"),
			q.Get("se"),
			canonical,
			q.Get("si"),
			q.Get("sip"),
			q.Get("spr"),
			q.Get("sv"),
		}
		if !sasVersionAtLeast(sv, "2015-04-05") {
			fields = fields[:len(fields)-1]
		}
		return strings.Join(fields, "\n")
	case "table":
		fields := []string{
			q.Get("sp"),
			q.Get("st"),
			q.Get("se"),
			canonical,
			q.Get("si"),
			q.Get("sip"),
			q.Get("spr"),
			q.Get("sv"),
			q.Get("spk"),
			q.Get("srk"),
			q.Get("epk"),
			q.Get("erk"),
		}
		if !sasVersionAtLeast(sv, "2015-04-05") {
			// Earlier table SAS formats have no sip/spr and order ranges right
			// after sv.
			fields = []string{
				q.Get("sp"),
				q.Get("st"),
				q.Get("se"),
				canonical,
				q.Get("si"),
				q.Get("sv"),
				q.Get("spk"),
				q.Get("srk"),
				q.Get("epk"),
				q.Get("erk"),
			}
		}
		return strings.Join(fields, "\n")
	}
	return ""
}

// CosmosAuthorizationHeaderValue decodes the URL-encoded Cosmos DB
// Authorization header used by official SDKs while leaving literal plus signs
// intact when a raw header is supplied.
func CosmosAuthorizationHeaderValue(header string) string {
	header = strings.TrimSpace(header)
	if !strings.Contains(header, "%") {
		return header
	}
	if decoded, err := url.PathUnescape(header); err == nil {
		return decoded
	}
	return header
}

// ParseCosmosAuthorization parses a raw or percent-encoded Cosmos DB
// Authorization header (type=master|aad&ver=1.0&sig=...) and returns the token
// type and signature/token value.
func ParseCosmosAuthorization(header string) (tokenType, signature string, ok bool) {
	decoded := CosmosAuthorizationHeaderValue(header)
	var typeVal, verVal, sig string
	for _, part := range strings.Split(decoded, "&") {
		k, v, found := strings.Cut(part, "=")
		if !found {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "type":
			typeVal = strings.TrimSpace(v)
		case "ver":
			verVal = strings.TrimSpace(v)
		case "sig":
			sig = strings.TrimSpace(v)
		}
	}
	typeVal = strings.ToLower(typeVal)
	if (typeVal != "master" && typeVal != "aad") || sig == "" {
		return "", "", false
	}
	if verVal != "" && verVal != "1.0" {
		return "", "", false
	}
	return typeVal, sig, true
}

// ParseCosmosMasterAuthorization extracts the master-key signature from
// Authorization: type=master&ver=1.0&sig=... (raw or percent-encoded).
func ParseCosmosMasterAuthorization(header string) (signature string, ok bool) {
	typ, sig, ok := ParseCosmosAuthorization(header)
	if !ok || typ != "master" {
		return "", false
	}
	return sig, true
}

// LooksLikeCosmosMasterAuthorization reports whether a raw or percent-encoded
// Cosmos master-key Authorization header is present for middleware bypass.
func LooksLikeCosmosMasterAuthorization(header string) bool {
	typ, _, ok := ParseCosmosAuthorization(header)
	return ok && typ == "master"
}

// LooksLikeCosmosDataPlaneAuthorization reports whether a Cosmos master-key or
// AAD data-plane Authorization header is present for middleware bypass.
func LooksLikeCosmosDataPlaneAuthorization(header string) bool {
	_, _, ok := ParseCosmosAuthorization(header)
	return ok
}

// sasVersionAtLeast compares Azure Storage API date versions (YYYY-MM-DD).
func sasVersionAtLeast(v, min string) bool {
	v = strings.TrimSpace(v)
	if len(v) < 10 || len(min) < 10 {
		return false
	}
	return v[:10] >= min[:10]
}
