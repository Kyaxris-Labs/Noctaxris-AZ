package amqp

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

// EHStore is the subset of the SQLite store used by the Event Hubs backend.
type EHStore interface {
	ListEventHubsNamespaceNames() ([]string, error)
	ListEventHubsNamespaces(subID, rg string) ([]store.EventHubsNamespaceRow, error)
	ListEventHubsNamespacesByName(name string) ([]store.EventHubsNamespaceRow, error)

	GetEventHubInfo(namespace, hub string) (store.EventHubInfo, bool, error)
	EventHubConsumerGroupExists(namespace, hub, name string) (bool, error)

	ListEHNamespaceAuthRules(namespace string) ([]store.EHAuthRule, error)
	GetEHNamespaceAuthRule(namespace, name string) (store.EHAuthRule, bool, error)
	GetEHHubAuthRule(namespace, hub, name string) (store.EHAuthRule, bool, error)

	EnqueueEventHubRaw(namespace, hub string, opts store.EventHubEnqueueOptions) (store.EventHubEnqueued, error)
	EventHubMessageCount(namespace, hub string) (int, error)
	ListEventHubStoredMessages(namespace, hub, partition string, afterSeq int64, limit int) ([]store.EventHubStoredMessage, error)
	EventHubPartitionStats(namespace, hub, partition string) (store.EventHubPartitionStats, error)
	EventHubMaxSequence(namespace, hub, partition string) (int64, error)
	EventHubStartCursorForTime(namespace, hub, partition string, tMs int64, inclusive bool) (int64, error)
}

// EventHubsBackend implements the AMQP Backend interface for Event Hubs.
type EventHubsBackend struct {
	Store EHStore
	Auth  *authn.Authenticator
	Authz *authz.Evaluator
	Now   func() time.Time
}

// NewEventHubsBackend builds an Event Hubs backend over the store.
func NewEventHubsBackend(st EHStore, auth *authn.Authenticator, az *authz.Evaluator) *EventHubsBackend {
	return &EventHubsBackend{Store: st, Auth: auth, Authz: az}
}

// PushEnabled asks the AMQP core to poll receiver link credit so newly stored
// events are delivered without waiting for another Flow frame.
func (b *EventHubsBackend) PushEnabled() bool { return true }

func (b *EventHubsBackend) now() time.Time {
	if b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}

const (
	ehActionSend    = "Microsoft.EventHub/namespaces/eventhubs/send/action"
	ehActionReceive = "Microsoft.EventHub/namespaces/eventhubs/receive/action"
)

type ehAuthEntry struct {
	Namespace     string
	Hub           string
	ConsumerGroup string // optional restriction from token scope / audience
	RuleName      string
	Principal     authn.Principal
	IsAAD         bool
	Expiry        time.Time
	CanSend       bool
	CanListen     bool
	CanManage     bool
}

type ehConnState struct {
	entries      []*ehAuthEntry
	legacyTokens []string
	namespace    string
}

func ehState(conn *Conn) *ehConnState {
	if st, ok := conn.Auth.(*ehConnState); ok && st != nil {
		return st
	}
	st := &ehConnState{}
	conn.Auth = st
	return st
}

type ehLinkMeta struct {
	Kind          string // producer, consumer
	Namespace     string // namespace name
	NamespaceKey  string // ARM resource key used for hubs/messages
	Hub           string
	Partition     string // producer fixed partition or consumer partition
	ConsumerGroup string
	StartCursor   int64
	Cursor        int64
}

func ehLinkMetaFrom(link *Link) *ehLinkMeta {
	if link != nil && link.Binding != nil {
		if m, ok := link.Binding.Meta.(*ehLinkMeta); ok && m != nil {
			return m
		}
	}
	return &ehLinkMeta{}
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

type ehAddress struct {
	Kind             string // cbs, management, entity
	Host             string
	Hub              string
	Partition        string
	HasPartition     bool
	ConsumerGroup    string
	HasConsumerGroup bool
	Address          string
}

func splitPathSegments(path string) []string {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil
	}
	parts := strings.Split(path, "/")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseEHTokenScopePath parses a hub or hub/consumergroups/<cg> resource path.
func parseEHTokenScopePath(path string) (hub, cg string, ok bool) {
	segs := splitPathSegments(path)
	if len(segs) == 0 {
		return "", "", false
	}
	hub = segs[0]
	switch len(segs) {
	case 1:
		return hub, "", true
	case 3, 5:
		if !strings.EqualFold(segs[1], "consumergroups") {
			return "", "", false
		}
		if len(segs) == 5 && !strings.EqualFold(segs[3], "partitions") {
			return "", "", false
		}
		return hub, segs[2], true
	default:
		return "", "", false
	}
}

func parseEHAddress(raw string) ehAddress {
	addr := strings.TrimSpace(raw)
	out := ehAddress{Address: addr}
	if addr == "" {
		return out
	}
	lower := strings.ToLower(strings.Trim(addr, "/"))
	if lower == "$cbs" || strings.HasSuffix(lower, "/$cbs") {
		out.Kind = "cbs"
		return out
	}
	if lower == "$management" || strings.HasSuffix(lower, "/$management") {
		out.Kind = "management"
		return out
	}
	host, path := parseURIHostPath(addr)
	out.Host = host
	path = strings.Trim(path, "/")
	lowerPath := strings.ToLower(path)
	if lowerPath == "$cbs" || strings.HasSuffix(lowerPath, "/$cbs") {
		out.Kind = "cbs"
		return out
	}
	if lowerPath == "$management" || strings.HasSuffix(lowerPath, "/$management") {
		out.Kind = "management"
		return out
	}
	segs := splitPathSegments(path)
	if len(segs) == 0 {
		return out
	}
	out.Kind = "entity"
	out.Hub = segs[0]
	switch {
	case len(segs) == 1:
		return out
	case len(segs) == 3 && strings.EqualFold(segs[1], "partitions"):
		out.Partition = segs[2]
		out.HasPartition = true
		return out
	case len(segs) == 5 && strings.EqualFold(segs[1], "consumergroups") && strings.EqualFold(segs[3], "partitions"):
		out.ConsumerGroup = segs[2]
		out.HasConsumerGroup = true
		out.Partition = segs[4]
		out.HasPartition = true
		return out
	default:
		out.Kind = ""
		return out
	}
}

// looksLikeEventHubsAddress reports whether an attach address has Event Hubs
// consumer/partition path markers.
func looksLikeEventHubsAddress(raw string) bool {
	_, path := parseURIHostPath(strings.TrimSpace(raw))
	segs := splitPathSegments(path)
	for i := 1; i < len(segs); i++ {
		if strings.EqualFold(segs[i], "consumergroups") || strings.EqualFold(segs[i], "partitions") {
			return true
		}
	}
	return false
}

func ehAddressBaseHub(raw string) string {
	addr := parseEHAddress(raw)
	if addr.Kind == "entity" && addr.Hub != "" {
		return addr.Hub
	}
	_, path := parseURIHostPath(strings.TrimSpace(raw))
	segs := splitPathSegments(path)
	if len(segs) > 0 {
		return segs[0]
	}
	return strings.TrimSpace(raw)
}

func selectorFilterString(filters Map) (string, bool, error) {
	if len(filters) == 0 {
		return "", false, nil
	}
	for _, entry := range filters {
		key := strings.ToLower(keyText(entry.Key))
		if !strings.Contains(key, "selector-filter") {
			continue
		}
		v := entry.Value
		if d, ok := v.(Described); ok {
			v = d.Value
		}
		switch t := v.(type) {
		case string:
			return t, true, nil
		case []byte:
			return string(t), true, nil
		case Symbol:
			return string(t), true, nil
		default:
			return "", false, fmt.Errorf("unsupported selector filter value")
		}
	}
	return "", false, nil
}

func parseEHStartCursor(st EHStore, nsKey, hub, partition, selector string) (int64, error) {
	s := strings.TrimSpace(selector)
	if s == "" {
		return -1, nil
	}
	annotation := ""
	switch {
	case strings.Contains(s, "x-opt-offset"):
		annotation = "offset"
	case strings.Contains(s, "x-opt-sequence-number"):
		annotation = "sequence"
	case strings.Contains(s, "x-opt-enqueued-time"):
		annotation = "time"
	default:
		return 0, fmt.Errorf("unsupported Event Hubs selector %q", selector)
	}
	inclusive := strings.Contains(s, ">=")
	if !strings.Contains(s, ">") {
		return 0, fmt.Errorf("unsupported Event Hubs selector %q", selector)
	}
	quote := byte('\'')
	if !strings.Contains(s, "'") && strings.Contains(s, "\"") {
		quote = '"'
	}
	first := strings.IndexByte(s, quote)
	last := strings.LastIndexByte(s, quote)
	if first < 0 || last <= first {
		return 0, fmt.Errorf("invalid Event Hubs selector %q", selector)
	}
	value := strings.TrimSpace(s[first+1 : last])
	if value == "@latest" {
		return st.EventHubMaxSequence(nsKey, hub, partition)
	}
	if value == "@earliest" || value == "@start" {
		return -1, nil
	}
	if annotation == "time" {
		ms, err := strconv.ParseInt(value, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid enqueued-time selector value %q", value)
		}
		return st.EventHubStartCursorForTime(nsKey, hub, partition, ms, inclusive)
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		// Event Hubs -1 is a sentinel for the beginning of the stream.
		if strings.Contains(value, "-1") {
			return -1, nil
		}
		return 0, fmt.Errorf("invalid selector offset/sequence value %q", value)
	}
	if n <= -1 {
		// "-1" means the start of the stream even with the > operator.
		return -1, nil
	}
	if inclusive {
		return n - 1, nil
	}
	return n, nil
}

// ---------------------------------------------------------------------------
// Open / legacy auth
// ---------------------------------------------------------------------------

// Open records legacy SAS tokens or connection-string key material supplied in
// Open connection properties. Standard SDK clients authenticate via CBS.
func (b *EventHubsBackend) Open(conn *Conn, props Map) {
	if len(props) == 0 {
		return
	}
	st := ehState(conn)
	for _, entry := range props {
		key := strings.ToLower(keyText(entry.Key))
		val := asString(entry.Value)
		switch key {
		case "sharedaccesssignature", "sas-token", "sastoken":
			if strings.TrimSpace(val) != "" {
				st.legacyTokens = append(st.legacyTokens, strings.TrimSpace(val))
			}
		case "connection-string":
			if tok := tokenFromConnectionString(val); tok != "" {
				st.legacyTokens = append(st.legacyTokens, tok)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Authorization helpers
// ---------------------------------------------------------------------------

func pruneEHAuthEntries(entries []*ehAuthEntry, now time.Time) []*ehAuthEntry {
	out := entries[:0]
	for _, e := range entries {
		if e != nil && now.Before(e.Expiry) {
			out = append(out, e)
		}
	}
	return out
}

func ehNamespaceLocalAuthDisabled(row store.EventHubsNamespaceRow) bool {
	return store.EventHubsLocalAuthDisabled(row.PropertiesJSON)
}

func ehNamespaceCandidates(st EHStore, conn *Conn, hostHints ...string) ([]store.EventHubsNamespaceRow, bool, error) {
	allRows, err := st.ListEventHubsNamespaces("", "")
	if err != nil {
		return nil, false, err
	}
	known := make(map[string]store.EventHubsNamespaceRow, len(allRows))
	for _, row := range allRows {
		key := strings.ToLower(row.Name)
		if _, exists := known[key]; !exists {
			known[key] = row
		}
	}
	var out []store.EventHubsNamespaceRow
	seen := map[string]bool{}
	explicitUnknown := false
	addRow := func(row store.EventHubsNamespaceRow, explicit bool) {
		key := strings.ToLower(row.SubscriptionID) + "/" + strings.ToLower(row.ResourceGroup) + "/" + strings.ToLower(row.Name)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, row)
	}
	addName := func(name string, explicit bool) bool {
		if name == "" {
			return false
		}
		row, ok := known[strings.ToLower(name)]
		if !ok {
			return explicit
		}
		addRow(row, explicit)
		return false
	}
	hints := make([]string, 0, len(hostHints)+2)
	if conn != nil && conn.Hostname != "" {
		hints = append(hints, conn.Hostname)
	}
	hints = append(hints, hostHints...)
	knownNames := make(map[string]string, len(allRows))
	for _, row := range allRows {
		knownNames[strings.ToLower(row.Name)] = row.Name
	}
	for _, h := range hints {
		if strings.TrimSpace(h) == "" {
			continue
		}
		// parseURIHostPath strips scheme/port for URLs; bare host hints keep port removal.
		hostHost, _ := parseURIHostPath(h)
		if hostHost == "" {
			hostHost = h
		}
		hostHost = hostWithoutPort(hostHost)
		if hostHost == "" || hostHost == "localhost" || isIPHost(hostHost) {
			continue
		}
		label := hostHost
		if i := strings.IndexByte(hostHost, '.'); i > 0 {
			label = hostHost[:i]
		}
		if label == "www" || label == "" {
			continue
		}
		if addName(label, true) {
			explicitUnknown = true
		}
	}
	if explicitUnknown && len(out) == 0 {
		return nil, true, nil
	}
	// Include authenticated namespaces when they were not named by host.
	if conn != nil {
		if st, ok := conn.Auth.(*ehConnState); ok && st != nil {
			for _, e := range st.entries {
				if e != nil && e.Namespace != "" {
					addName(e.Namespace, false)
				}
			}
		}
	}
	if len(out) == 0 {
		for _, row := range allRows {
			addRow(row, false)
		}
	}
	return out, explicitUnknown && len(out) == 0, nil
}

func isIPHost(h string) bool {
	if h == "" {
		return false
	}
	if strings.Contains(h, ":") && !strings.Contains(h, "[") {
		// crude IPv6 check; hostWithoutPort already strips bracketed forms
		return strings.Contains(h, ":")
	}
	parts := strings.Split(h, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

func (b *EventHubsBackend) namespaceRowByName(name string) (store.EventHubsNamespaceRow, bool, error) {
	rows, err := b.Store.ListEventHubsNamespacesByName(name)
	if err != nil || len(rows) == 0 {
		return store.EventHubsNamespaceRow{}, false, err
	}
	return rows[0], true, nil
}

// authorize evaluates the connection auth entries for an Event Hubs namespace/hub operation.
func (b *EventHubsBackend) authorize(conn *Conn, ns, hub, cg, right string) bool {
	b.materializeLegacyTokens(conn)
	st := ehState(conn)
	now := b.now()
	st.entries = pruneEHAuthEntries(st.entries, now)
	for _, e := range st.entries {
		if e == nil || !now.Before(e.Expiry) {
			continue
		}
		if e.Hub != "" && !strings.EqualFold(e.Hub, hub) {
			continue
		}
		if e.ConsumerGroup != "" && right == "listen" && !strings.EqualFold(e.ConsumerGroup, cg) {
			continue
		}
		if e.IsAAD {
			if !e.Principal.AllowsEventHubs() {
				continue
			}
			if b.aadAuthorized(e.Principal, ns, hub, right) {
				return true
			}
			continue
		}
		if !strings.EqualFold(e.Namespace, ns) {
			continue
		}
		if row, ok, err := b.namespaceRowByName(ns); err != nil || !ok || ehNamespaceLocalAuthDisabled(row) {
			continue
		}
		if !e.CanSend && !e.CanListen && !e.CanManage {
			continue
		}
		switch right {
		case "send":
			if e.CanSend {
				return true
			}
		case "listen":
			if e.CanListen {
				return true
			}
		case "manage", "read":
			if e.CanManage || e.CanSend || e.CanListen {
				return true
			}
		}
	}
	return false
}

func (b *EventHubsBackend) aadAuthorized(p authn.Principal, ns, hub, right string) bool {
	rows, err := b.Store.ListEventHubsNamespacesByName(ns)
	if err != nil || len(rows) == 0 {
		return false
	}
	for _, row := range rows {
		scope := store.EventHubNamespaceKey(row.SubscriptionID, row.ResourceGroup, row.Name)
		if p.IsRoot {
			return true
		}
		if b.Authz == nil {
			return false
		}
		if strings.TrimSpace(hub) != "" {
			scope += "/eventhubs/" + strings.TrimSpace(hub)
		}
		switch right {
		case "send":
			if ok, err := b.Authz.Evaluate(p.ID, p.IsRoot, ehActionSend, scope); err == nil && ok {
				return true
			}
		case "listen":
			if ok, err := b.Authz.Evaluate(p.ID, p.IsRoot, ehActionReceive, scope); err == nil && ok {
				return true
			}
		case "manage", "read":
			if ok, err := b.Authz.Evaluate(p.ID, p.IsRoot, ehActionSend, scope); err == nil && ok {
				return true
			}
			if ok, err := b.Authz.Evaluate(p.ID, p.IsRoot, ehActionReceive, scope); err == nil && ok {
				return true
			}
		}
	}
	return false
}

func (b *EventHubsBackend) materializeLegacyTokens(conn *Conn) {
	st := ehState(conn)
	if len(st.legacyTokens) == 0 {
		return
	}
	for _, tok := range st.legacyTokens {
		if entry, _ := b.verifyEHSASToken(conn, tok, "", false); entry != nil {
			st.entries = append(st.entries, entry)
			if st.namespace == "" {
				st.namespace = entry.Namespace
			}
		}
	}
	st.legacyTokens = nil
	st.entries = pruneEHAuthEntries(st.entries, b.now())
}

// ---------------------------------------------------------------------------
// CBS PutToken
// ---------------------------------------------------------------------------

// PutToken validates a CBS put-token request for Event Hubs.
func (b *EventHubsBackend) PutToken(conn *Conn, req TokenRequest) TokenResult {
	rawToken := strings.TrimSpace(req.Token)
	if rawToken == "" {
		return TokenResult{StatusCode: 401, Description: "CBS Put token failed: token is empty."}
	}
	tokenType := strings.ToLower(strings.TrimSpace(req.TokenType))
	isSAS := strings.HasPrefix(strings.ToLower(rawToken), "sharedaccesssignature ")
	if !isSAS {
		isJWT := tokenType == "jwt" || strings.Contains(tokenType, "jwt") || strings.Count(rawToken, ".") == 2
		if isJWT {
			return b.putAADToken(conn, rawToken, req.Audience)
		}
		if tokenType != "" && !strings.Contains(tokenType, "sastoken") {
			return TokenResult{StatusCode: 401, Description: fmt.Sprintf("CBS Put token failed: unsupported token type %q.", req.TokenType)}
		}
	}
	entry, reason := b.verifyEHSASToken(conn, rawToken, req.Audience, true)
	if entry == nil {
		return TokenResult{StatusCode: 401, Description: "CBS Put token failed: " + reason}
	}
	st := ehState(conn)
	st.entries = pruneEHAuthEntries(st.entries, b.now())
	st.entries = append(st.entries, entry)
	st.namespace = entry.Namespace
	return TokenResult{StatusCode: 200}
}

func (b *EventHubsBackend) putAADToken(conn *Conn, token, audience string) TokenResult {
	if b.Auth == nil {
		return TokenResult{StatusCode: 401, Description: "CBS Put token failed: token validation is not configured."}
	}
	p, err := b.Auth.AuthenticateToken(token)
	if err != nil {
		return TokenResult{StatusCode: 401, Description: "CBS Put token failed: invalid JWT token."}
	}
	if !p.AllowsEventHubs() {
		return TokenResult{StatusCode: 401, Description: "CBS Put token failed: token audience must be https://eventhubs.azure.net."}
	}
	audHost, audPath := parseURIHostPath(audience)
	if strings.TrimSpace(audience) == "" {
		return TokenResult{StatusCode: 401, Description: "CBS Put token failed: token audience is empty."}
	}
	hub, cg, ok := parseEHTokenScopePath(audPath)
	if !ok || hub == "" {
		return TokenResult{StatusCode: 401, Description: "CBS Put token failed: token audience does not name an Event Hub entity."}
	}
	exp := b.now().Add(time.Hour)
	if claims := decodeTokenClaims(token); claims != nil {
		if se, ok := authn.ClaimUnix(claims, "exp"); ok && se > 0 {
			exp = time.Unix(se, 0).UTC()
		}
	}
	if !b.now().Before(exp) {
		return TokenResult{StatusCode: 401, Description: "CBS Put token failed: token has expired."}
	}
	_ = audHost
	entry := &ehAuthEntry{
		Hub:           hub,
		ConsumerGroup: cg,
		Principal:     p,
		IsAAD:         true,
		Expiry:        exp,
	}
	st := ehState(conn)
	st.entries = pruneEHAuthEntries(st.entries, b.now())
	st.entries = append(st.entries, entry)
	return TokenResult{StatusCode: 200}
}

func decodeTokenClaims(token string) map[string]any {
	if strings.Count(token, ".") != 2 {
		return nil
	}
	_, claims, err := authn.DecodeJWTUnverified(token)
	if err != nil {
		return nil
	}
	return claims
}

func (b *EventHubsBackend) verifyEHSASToken(conn *Conn, tokenStr, audience string, enforceAudience bool) (*ehAuthEntry, string) {
	parsed, ok := authn.ParseServiceBusSAS(tokenStr)
	if !ok {
		return nil, "malformed SharedAccessSignature token."
	}
	if strings.TrimSpace(parsed.KeyName) == "" {
		return nil, "missing skn (authorization rule name) claim."
	}
	if !b.now().Before(time.Unix(parsed.ExpiryUnix, 0).UTC()) {
		return nil, "token has expired."
	}
	tokenHost, tokenRawPath := parseURIHostPath(parsed.ResourceURI)
	hub, cg, ok := parseEHTokenScopePath(tokenRawPath)
	if !ok || hub == "" {
		return nil, "token scope does not name an Event Hub entity."
	}
	audHost := ""
	if enforceAudience {
		if strings.TrimSpace(audience) == "" {
			return nil, "token scope does not match an empty audience."
		}
		var audPath string
		audHost, audPath = parseURIHostPath(audience)
		audHub, audCG, aok := parseEHTokenScopePath(audPath)
		if !aok || !strings.EqualFold(audHub, hub) {
			return nil, "token scope does not match the requested entity."
		}
		if audCG != "" && cg != "" && !strings.EqualFold(audCG, cg) {
			return nil, "token scope does not match the requested consumer group."
		}
	}
	rows, _, err := ehNamespaceCandidates(b.Store, conn, audHost, tokenHost)
	if err != nil {
		return nil, "authorization namespace lookup failed."
	}
	now := b.now()
	sawDisabled := false
	for _, row := range rows {
		nsKey := store.EventHubNamespaceKey(row.SubscriptionID, row.ResourceGroup, row.Name)
		if _, ok, err := b.Store.GetEventHubInfo(nsKey, hub); err != nil || !ok {
			continue
		}
		if ehNamespaceLocalAuthDisabled(row) {
			sawDisabled = true
			continue
		}
		tryRule := func(rule store.EHAuthRule, found bool, err error) *ehAuthEntry {
			if err != nil || !found {
				return nil
			}
			if !authn.VerifyServiceBusSASKey(rule.Keys.PrimaryKey, parsed, now) &&
				!authn.VerifyServiceBusSASKey(rule.Keys.SecondaryKey, parsed, now) {
				return nil
			}
			return ehEntryFromRule(rule, row.Name, hub, cg, parsed)
		}
		rule, found, rerr := b.Store.GetEHHubAuthRule(row.Name, hub, parsed.KeyName)
		if entry := tryRule(rule, found, rerr); entry != nil {
			return entry, ""
		}
		rule, found, rerr = b.Store.GetEHNamespaceAuthRule(row.Name, parsed.KeyName)
		if entry := tryRule(rule, found, rerr); entry != nil {
			return entry, ""
		}
	}
	if sawDisabled {
		return nil, "local authentication is disabled for this namespace."
	}
	return nil, "signature did not match any authorization rule or the scope is not permitted."
}

func ehEntryFromRule(rule store.EHAuthRule, ns, hub, cg string, parsed authn.ServiceBusSAS) *ehAuthEntry {
	r := store.SBAuthRule{Rights: rule.Rights}
	canSend := r.HasRight("Send")
	canListen := r.HasRight("Listen")
	canManage := r.HasRight("Manage")
	if len(parsed.Permissions) > 0 {
		spAllows := func(right string) bool {
			for _, p := range parsed.Permissions {
				pl := strings.ToLower(strings.TrimSpace(p))
				if pl == "manage" || pl == strings.ToLower(right) {
					return true
				}
			}
			return false
		}
		canSend = canSend && spAllows("send")
		canListen = canListen && spAllows("listen")
		canManage = canManage && spAllows("manage")
	}
	return &ehAuthEntry{
		Namespace:     ns,
		Hub:           hub,
		ConsumerGroup: cg,
		RuleName:      rule.Name,
		Expiry:        time.Unix(parsed.ExpiryUnix, 0).UTC(),
		CanSend:       canSend,
		CanListen:     canListen,
		CanManage:     canManage,
	}
}

// ---------------------------------------------------------------------------
// Routing / Attach
// ---------------------------------------------------------------------------

// Attach authorizes a link and resolves its Event Hubs node.
func (b *EventHubsBackend) Attach(conn *Conn, req AttachRequest) (*LinkBinding, *AMQPError) {
	address := req.Address
	if strings.TrimSpace(address) == "" {
		if req.PeerRole {
			address = req.Source.Address
			if address == "" {
				address = req.Target.Address
			}
		} else {
			address = req.Target.Address
			if address == "" {
				address = req.Source.Address
			}
		}
	}
	parsed := parseEHAddress(address)
	if parsed.Kind == "cbs" {
		return &LinkBinding{Kind: "cbs", Address: "$cbs"}, nil
	}
	if parsed.Kind == "management" {
		return &LinkBinding{Kind: "management", Address: "$management"}, nil
	}
	if parsed.Kind != "entity" || parsed.Hub == "" {
		return nil, &AMQPError{Condition: "amqp:invalid-field", Description: "link address is not a valid Event Hubs node"}
	}
	if !req.PeerRole && parsed.HasConsumerGroup {
		return nil, &AMQPError{Condition: "amqp:invalid-field", Description: "sender target cannot include a consumer group."}
	}

	rows, explicitUnknown, err := ehNamespaceCandidates(b.Store, conn, parsed.Host)
	if err != nil {
		return nil, &AMQPError{Condition: "amqp:internal-error", Description: "namespace lookup failed"}
	}
	if explicitUnknown || len(rows) == 0 {
		return nil, &AMQPError{Condition: "amqp:not-found", Description: fmt.Sprintf("MessagingEntityNotFound: namespace '%s' does not exist.", parsed.Host)}
	}

	allowSend := !req.PeerRole
	allowListen := req.PeerRole
	hubFound := false
	var chosenRow store.EventHubsNamespaceRow
	var chosenMeta *ehLinkMeta
	var lastReason string
	for _, row := range rows {
		nsKey := store.EventHubNamespaceKey(row.SubscriptionID, row.ResourceGroup, row.Name)
		info, ok, err := b.Store.GetEventHubInfo(nsKey, parsed.Hub)
		if err != nil {
			return nil, &AMQPError{Condition: "amqp:internal-error", Description: err.Error()}
		}
		if !ok {
			continue
		}
		hubFound = true
		// Validate partition for both producers and consumers.
		partition := ""
		if parsed.HasPartition {
			partition = parsed.Partition
			n, perr := strconv.Atoi(partition)
			if perr != nil || n < 0 || n >= info.PartitionCount {
				return nil, &AMQPError{Condition: "com.microsoft:argument-out-of-range",
					Description: fmt.Sprintf("Partition '%s' is not valid for hub '%s'.", partition, parsed.Hub)}
			}
		}
		cg := parsed.ConsumerGroup
		if allowListen {
			if !parsed.HasConsumerGroup || cg == "" {
				return nil, &AMQPError{Condition: "amqp:invalid-field", Description: "consumer link must name a consumer group."}
			}
			if !parsed.HasPartition || partition == "" {
				return nil, &AMQPError{Condition: "amqp:invalid-field", Description: "consumer link must name a partition."}
			}
			cgExists, err := b.Store.EventHubConsumerGroupExists(nsKey, parsed.Hub, cg)
			if err != nil {
				return nil, &AMQPError{Condition: "amqp:internal-error", Description: err.Error()}
			}
			if !cgExists {
				lastReason = fmt.Sprintf("MessagingEntityNotFound: consumer group '%s' does not exist on hub '%s'.", cg, parsed.Hub)
				continue
			}
		}
		right := "listen"
		if allowSend {
			right = "send"
		}
		if !b.authorize(conn, row.Name, parsed.Hub, cg, right) {
			lastReason = "unauthorized"
			continue
		}
		meta := &ehLinkMeta{
			Namespace:    row.Name,
			NamespaceKey: nsKey,
			Hub:          parsed.Hub,
			Partition:    partition,
		}
		if allowSend {
			meta.Kind = "producer"
		} else {
			meta.Kind = "consumer"
			meta.ConsumerGroup = cg
			selector, hasSelector, ferr := selectorFilterString(req.Source.Filters)
			if ferr != nil {
				return nil, &AMQPError{Condition: "amqp:invalid-field", Description: ferr.Error()}
			}
			cursor := int64(-1)
			if hasSelector {
				cursor, ferr = parseEHStartCursor(b.Store, nsKey, parsed.Hub, partition, selector)
				if ferr != nil {
					return nil, &AMQPError{Condition: "amqp:invalid-field", Description: ferr.Error()}
				}
			}
			meta.StartCursor = cursor
			meta.Cursor = cursor
		}
		chosenRow = row
		chosenMeta = meta
		break
	}
	if chosenMeta == nil {
		if !hubFound {
			return nil, &AMQPError{Condition: "amqp:not-found",
				Description: fmt.Sprintf("MessagingEntityNotFound: hub '%s' does not exist in namespace '%s'.", parsed.Hub, parsed.Host)}
		}
		if lastReason == "unauthorized" {
			return nil, &AMQPError{Condition: "amqp:unauthorized-access", Description: "Unauthorized access. The token does not grant the required right on this entity."}
		}
		if lastReason != "" {
			return nil, &AMQPError{Condition: "amqp:not-found", Description: lastReason}
		}
		return nil, &AMQPError{Condition: "amqp:unauthorized-access", Description: "Unauthorized access. The token does not grant the required right on this entity."}
	}
	_ = chosenRow
	return &LinkBinding{
		Kind:      "entity",
		Namespace: chosenRow.Name,
		Entity:    parsed.Hub,
		Address:   address,
		Meta:      chosenMeta,
	}, nil
}

// ---------------------------------------------------------------------------
// Ingress / Egress
// ---------------------------------------------------------------------------

func messageBodyBytes(mv *MessageView) []byte {
	if mv == nil {
		return nil
	}
	if body := mv.DataBody(); len(body) > 0 {
		return body
	}
	if v := mv.ValueBody(); v != nil {
		if raw, err := json.Marshal(v); err == nil {
			return raw
		}
	}
	return []byte{}
}

// Transfer stores incoming Event Hubs events on a producer link.
func (b *EventHubsBackend) Transfer(conn *Conn, link *Link, t Transfer) (Outcome, *AMQPError) {
	meta := ehLinkMetaFrom(link)
	if meta.Kind != "producer" {
		return RejectedOutcome("amqp:not-allowed", "Transfer is only valid on a producer link.", nil), nil
	}
	if !b.authorize(conn, meta.Namespace, meta.Hub, "", "send") {
		return RejectedOutcome("amqp:unauthorized-access", "Unauthorized access. Send permission is required.", nil), nil
	}
	if t.Message == nil {
		return RejectedOutcome("amqp:decode-error", "Invalid AMQP message.", nil), nil
	}
	info, ok, err := b.Store.GetEventHubInfo(meta.NamespaceKey, meta.Hub)
	if err != nil {
		return RejectedOutcome("amqp:internal-error", err.Error(), nil), nil
	}
	if !ok {
		return RejectedOutcome("amqp:not-found", "Event Hub does not exist.", nil), nil
	}

	const batchMessageFormat uint32 = 0x80013700
	if t.MessageFormat == batchMessageFormat {
		entries := t.Message.BatchEntries()
		if len(entries) == 0 {
			return RejectedOutcome("amqp:decode-error", "Empty AMQP batch message.", nil), nil
		}
		outerKey := t.Message.PartitionKey()
		batchPartition := meta.Partition
		if batchPartition == "" && outerKey == "" {
			if count, cerr := b.Store.EventHubMessageCount(meta.NamespaceKey, meta.Hub); cerr == nil {
				batchPartition = strconv.Itoa(count % info.PartitionCount)
			}
		}
		for _, entry := range entries {
			mv, perr := ParseMessage(entry)
			if perr != nil {
				return RejectedOutcome("amqp:decode-error", "Invalid batch entry.", nil), nil
			}
			key := mv.PartitionKey()
			if key == "" {
				key = outerKey
			}
			partition := meta.Partition
			if partition == "" {
				if key == "" {
					partition = batchPartition
				}
			}
			if _, err := b.Store.EnqueueEventHubRaw(meta.NamespaceKey, meta.Hub, store.EventHubEnqueueOptions{
				Partition:    partition,
				PartitionKey: key,
				Body:         messageBodyBytes(mv),
				RawMessage:   entry,
			}); err != nil {
				return RejectedOutcome("amqp:internal-error", err.Error(), nil), nil
			}
		}
		return AcceptedOutcome(), nil
	}

	key := t.Message.PartitionKey()
	partition := meta.Partition
	if partition == "" && key == "" {
		// Leave empty for store round-robin.
		partition = ""
	}
	if _, err := b.Store.EnqueueEventHubRaw(meta.NamespaceKey, meta.Hub, store.EventHubEnqueueOptions{
		Partition:    partition,
		PartitionKey: key,
		Body:         messageBodyBytes(t.Message),
		RawMessage:   t.Raw,
	}); err != nil {
		cond := "amqp:internal-error"
		if strings.Contains(err.Error(), "out of range") {
			cond = "com.microsoft:argument-out-of-range"
		}
		return RejectedOutcome(cond, err.Error(), nil), nil
	}
	return AcceptedOutcome(), nil
}

// Pull delivers retained events from the consumer's starting cursor while
// advancing the per-link cursor. Events are never removed (non-destructive).
func (b *EventHubsBackend) Pull(conn *Conn, link *Link, max int) ([]Outbound, *AMQPError) {
	meta := ehLinkMetaFrom(link)
	if meta.Kind != "consumer" {
		return nil, nil
	}
	if !b.authorize(conn, meta.Namespace, meta.Hub, meta.ConsumerGroup, "listen") {
		return nil, &AMQPError{Condition: "amqp:unauthorized-access", Description: "Unauthorized access. Listen permission is required."}
	}
	if max <= 0 {
		return nil, nil
	}
	msgs, err := b.Store.ListEventHubStoredMessages(meta.NamespaceKey, meta.Hub, meta.Partition, meta.Cursor, max)
	if err != nil {
		return nil, &AMQPError{Condition: "amqp:internal-error", Description: err.Error()}
	}
	if len(msgs) == 0 {
		return nil, nil
	}
	stats, _ := b.Store.EventHubPartitionStats(meta.NamespaceKey, meta.Hub, meta.Partition)
	now := b.now()
	out := make([]Outbound, 0, len(msgs))
	for _, msg := range msgs {
		raw := msg.RawMessage
		if len(raw) == 0 {
			raw = newDataMessagePayload(msg.Body)
		}
		enq := msg.InsertedTime
		if enq.IsZero() {
			if t, perr := time.Parse(time.RFC3339Nano, msg.InsertedAt); perr == nil {
				enq = t.UTC()
			} else {
				enq = now
			}
		}
		payload, berr := buildDeliveryFromStored(raw, deliveryMeta{
			SequenceNumber:       msg.SequenceNumber,
			EnqueuedTime:         enq,
			Offset:               msg.Offset,
			HasLastEnqueued:      true,
			LastEnqueuedSequence: stats.LastSequenceNumber,
			LastEnqueuedOffset:   stats.LastEnqueuedOffset,
			LastEnqueuedTime:     stats.LastEnqueuedTime,
			RetrievalTime:        now,
		})
		if berr != nil {
			return out, &AMQPError{Condition: "amqp:decode-error", Description: berr.Error()}
		}
		meta.Cursor = msg.SequenceNumber
		out = append(out, Outbound{
			Payload:   payload,
			Settled:   true,
			MessageID: msg.ID,
		})
	}
	return out, nil
}

// Disposition is a no-op for Event Hubs retained streams.
func (b *EventHubsBackend) Disposition(conn *Conn, link *Link, d DeliveryDisposition) *AMQPError {
	return nil
}

// ---------------------------------------------------------------------------
// Management operations
// ---------------------------------------------------------------------------

func ehManagementAuthorize(b *EventHubsBackend, conn *Conn, hub, securityToken string) (store.EventHubsNamespaceRow, bool, bool) {
	// Returns (row, hubFound, authorized).
	rows, _, err := ehNamespaceCandidates(b.Store, conn)
	if err != nil {
		return store.EventHubsNamespaceRow{}, false, false
	}
	anyHub := false
	for _, row := range rows {
		key := store.EventHubNamespaceKey(row.SubscriptionID, row.ResourceGroup, row.Name)
		if _, ok, err := b.Store.GetEventHubInfo(key, hub); err != nil || !ok {
			continue
		}
		anyHub = true
		if b.authorize(conn, row.Name, hub, "", "manage") {
			return row, true, true
		}
	}
	if strings.TrimSpace(securityToken) != "" {
		// CloudEvent SDK management requests carry the token alongside CBS auth;
		// validate it as a fallback for connections without cached entries.
		trimmed := strings.TrimSpace(securityToken)
		isSAS := strings.HasPrefix(strings.ToLower(trimmed), "sharedaccesssignature ")
		if isSAS {
			if entry, _ := b.verifyEHSASToken(conn, trimmed, "", false); entry != nil {
				for _, row := range rows {
					if !strings.EqualFold(row.Name, entry.Namespace) {
						continue
					}
					key := store.EventHubNamespaceKey(row.SubscriptionID, row.ResourceGroup, row.Name)
					if _, ok, err := b.Store.GetEventHubInfo(key, hub); err == nil && ok && strings.EqualFold(entry.Hub, hub) {
						return row, true, true
					}
				}
			}
		} else if b.Auth != nil {
			if p, err := b.Auth.AuthenticateToken(trimmed); err == nil && p.AllowsEventHubs() {
				for _, row := range rows {
					key := store.EventHubNamespaceKey(row.SubscriptionID, row.ResourceGroup, row.Name)
					if _, ok, err := b.Store.GetEventHubInfo(key, hub); err != nil || !ok {
						continue
					}
					if b.aadAuthorized(p, row.Name, hub, "manage") {
						return row, true, true
					}
				}
			}
		}
	}
	// Check hub existence beyond the candidate rows for better error reporting.
	if !anyHub {
		all, err := b.Store.ListEventHubsNamespaces("", "")
		if err == nil {
			for _, row := range all {
				key := store.EventHubNamespaceKey(row.SubscriptionID, row.ResourceGroup, row.Name)
				if _, ok, err := b.Store.GetEventHubInfo(key, hub); err == nil && ok {
					anyHub = true
					break
				}
			}
		}
	}
	return store.EventHubsNamespaceRow{}, anyHub, false
}

// Management handles Event Hubs entity management reads (hub and partition properties).
func (b *EventHubsBackend) Management(conn *Conn, link *Link, req ManagementRequest) ManagementResult {
	opType := strings.ToLower(strings.TrimSpace(req.Type))
	if opType == "" {
		opType = strings.ToLower(strings.TrimSpace(mapString(req.Application, "type")))
	}
	operation := strings.ToLower(strings.TrimSpace(req.Operation))
	switch opType {
	case "com.microsoft:eventhub", "com.microsoft:partition":
	default:
		// Python SDK sometimes leaves type in application properties; report
		// unsupported operations as not implemented.
		if operation != "" && operation != "read" {
			return ManagementResult{StatusCode: 501, Description: fmt.Sprintf("Management operation %q is not implemented.", req.Operation), ErrorCondition: "amqp:not-implemented"}
		}
		return ManagementResult{StatusCode: 400, Description: "Missing or unsupported Event Hubs management type.", ErrorCondition: "com.microsoft:argument-error"}
	}
	hub := strings.TrimSpace(mapString(req.Application, "name"))
	if hub == "" {
		return ManagementResult{StatusCode: 400, Description: "Event Hub name is required.", ErrorCondition: "com.microsoft:argument-error"}
	}
	securityToken := mapString(req.Application, "security_token")
	row, hubFound, authorized := ehManagementAuthorize(b, conn, hub, securityToken)
	if !hubFound {
		return ManagementResult{StatusCode: 404, Description: fmt.Sprintf("Event Hub '%s' does not exist.", hub), ErrorCondition: "amqp:not-found"}
	}
	if !authorized {
		return ManagementResult{StatusCode: 401, Description: "Unauthorized access. A valid Event Hubs token with send or receive rights is required.", ErrorCondition: "amqp:unauthorized-access"}
	}
	nsKey := store.EventHubNamespaceKey(row.SubscriptionID, row.ResourceGroup, row.Name)
	info, ok, err := b.Store.GetEventHubInfo(nsKey, hub)
	if err != nil {
		return ManagementResult{StatusCode: 500, Description: err.Error(), ErrorCondition: "amqp:internal-error"}
	}
	if !ok {
		return ManagementResult{StatusCode: 404, Description: "Event Hub does not exist.", ErrorCondition: "amqp:not-found"}
	}
	created := b.now()
	if strings.TrimSpace(info.CreatedAt) != "" {
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
			if t, perr := time.Parse(layout, info.CreatedAt); perr == nil {
				created = t.UTC()
				break
			}
		}
	}
	switch opType {
	case "com.microsoft:eventhub":
		partitionIDs := make([]any, 0, info.PartitionCount)
		for i := 0; i < info.PartitionCount; i++ {
			partitionIDs = append(partitionIDs, strconv.Itoa(i))
		}
		value := Map{
			{Key: "name", Value: hub},
			{Key: "created_at", Value: created.UnixMilli()},
			{Key: "partition_ids", Value: Array(partitionIDs)},
		}
		return ManagementResult{StatusCode: 200, Value: value}
	case "com.microsoft:partition":
		partition := strings.TrimSpace(mapString(req.Application, "partition"))
		if partition == "" {
			return ManagementResult{StatusCode: 400, Description: "partition is required.", ErrorCondition: "com.microsoft:argument-error"}
		}
		n, perr := strconv.Atoi(partition)
		if perr != nil || n < 0 || n >= info.PartitionCount {
			return ManagementResult{StatusCode: 400, Description: "Invalid partition ID.", ErrorCondition: "com.microsoft:argument-out-of-range"}
		}
		stats, serr := b.Store.EventHubPartitionStats(nsKey, hub, partition)
		if serr != nil {
			return ManagementResult{StatusCode: 500, Description: serr.Error(), ErrorCondition: "amqp:internal-error"}
		}
		beginSeq := stats.BeginningSequenceNumber
		lastSeq := stats.LastSequenceNumber
		lastOffset := stats.LastEnqueuedOffset
		lastMs := int64(0)
		if stats.Empty {
			beginSeq = 0
			lastSeq = 0
			lastOffset = ""
		} else if !stats.LastEnqueuedTime.IsZero() {
			lastMs = stats.LastEnqueuedTime.UnixMilli()
		}
		value := Map{
			{Key: "name", Value: hub},
			{Key: "partition", Value: partition},
			{Key: "begin_sequence_number", Value: beginSeq},
			{Key: "last_enqueued_sequence_number", Value: lastSeq},
			{Key: "last_enqueued_offset", Value: lastOffset},
			{Key: "is_partition_empty", Value: stats.Empty},
			{Key: "last_enqueued_time_utc", Value: lastMs},
		}
		return ManagementResult{StatusCode: 200, Value: value}
	}
	return ManagementResult{StatusCode: 501, Description: "Management operation is not implemented.", ErrorCondition: "amqp:not-implemented"}
}

// Detach and Close are lifecycle hooks; no persistent state needs cleanup.
func (b *EventHubsBackend) Detach(conn *Conn, link *Link) {}

func (b *EventHubsBackend) Close(conn *Conn) {}

// HubExistsAnywhere reports whether any hub with this name exists across namespaces.
func (b *EventHubsBackend) HubExistsAnywhere(hub string) bool {
	rows, err := b.Store.ListEventHubsNamespaces("", "")
	if err != nil {
		return false
	}
	for _, row := range rows {
		key := store.EventHubNamespaceKey(row.SubscriptionID, row.ResourceGroup, row.Name)
		if _, ok, err := b.Store.GetEventHubInfo(key, hub); err == nil && ok {
			return true
		}
	}
	return false
}
