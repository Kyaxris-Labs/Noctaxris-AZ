package amqp

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

// SBStore is the subset of the SQLite store used by the Service Bus backend.
// *store.Store satisfies it (Event Hubs backends can define their own store
// interface while reusing the AMQP core).
type SBStore interface {
	ListServiceBusNamespaceNames() ([]string, error)
	GetServiceBusNamespaceByName(name string) (sub, rg, location string, ok bool, err error)
	GetServiceBusQueue(namespace, name string) (propsJSON string, ok bool, err error)
	ServiceBusQueueExists(namespace, queue string) (bool, error)

	ListSBNamespaceAuthRules(namespace string) ([]store.SBAuthRule, error)
	GetSBNamespaceAuthRule(namespace, name string) (store.SBAuthRule, bool, error)
	GetSBQueueAuthRule(namespace, queue, name string) (store.SBAuthRule, bool, error)

	EnqueueSBRaw(namespace, queue string, opts store.SBEnqueueOptions) (int64, error)
	ReceiveSBMessage(namespace, queue string, subqueue bool, sessionID string, lock bool, lockToken string, lockDuration time.Duration, maxDelivery int, now time.Time) (*store.SBStoredMessage, error)
	PeekSBMessages(namespace, queue string, subqueue bool, fromSequence int64, maxCount int, sessionID string) ([]store.SBStoredMessage, error)
	GetSBMessagesByIDs(namespace, queue string, ids []int64) ([]store.SBStoredMessage, error)
	LockSBMessageByID(namespace, queue string, id int64, lockToken string, until time.Time) (bool, error)
	DeleteSBMessageByID(namespace, queue string, id int64) (bool, error)
	AbandonSBMessageByID(namespace, queue string, id int64) error
	DeferSBMessageByID(namespace, queue string, id int64) error
	DeadLetterSBMessageByID(namespace, queue string, id int64, reason, description string) error
	FindSBMessageByLockToken(namespace, queue, lockToken string) (*store.SBStoredMessage, error)
	CompleteSBMessageByLockToken(namespace, queue, lockToken string) (bool, error)
	RenewSBMessageLockByLockToken(namespace, queue, lockToken string, until time.Time) (bool, error)
}

// ServiceBusBackend implements the AMQP Backend interface for Service Bus.
type ServiceBusBackend struct {
	Store SBStore
	// Now overrides the clock in tests when set.
	Now func() time.Time
}

// NewServiceBusBackend builds a Service Bus backend over the store.
func NewServiceBusBackend(st SBStore) *ServiceBusBackend {
	return &ServiceBusBackend{Store: st}
}

func (b *ServiceBusBackend) now() time.Time {
	if b.Now != nil {
		return b.Now().UTC()
	}
	return time.Now().UTC()
}

type sbAuthEntry struct {
	Namespace    string
	RuleName     string
	ScopePath    string // token sr path ("" = namespace, entity path otherwise)
	AudiencePath string // CBS audience path ("" = namespace / legacy)
	TokenType    string
	Expiry       time.Time
	CanSend      bool
	CanListen    bool
	CanManage    bool
}

func (e *sbAuthEntry) allows(right string) bool {
	switch strings.ToLower(right) {
	case "send":
		return e.CanSend
	case "listen":
		return e.CanListen
	case "manage":
		return e.CanManage
	default:
		return e.CanSend || e.CanListen
	}
}

type sbConnState struct {
	entries      []*sbAuthEntry
	legacyTokens []string
	namespace    string
}

func sbState(conn *Conn) *sbConnState {
	if st, ok := conn.Auth.(*sbConnState); ok && st != nil {
		return st
	}
	st := &sbConnState{}
	conn.Auth = st
	return st
}

type sbLinkMeta struct {
	Namespace    string
	Queue        string
	SubQueue     string
	MaxDelivery  int
	LockDuration time.Duration
}

func linkMeta(link *Link) sbLinkMeta {
	if link != nil && link.Binding != nil {
		if m, ok := link.Binding.Meta.(sbLinkMeta); ok {
			return m
		}
		if m, ok := link.Binding.Meta.(*sbLinkMeta); ok && m != nil {
			return *m
		}
	}
	return sbLinkMeta{MaxDelivery: 10, LockDuration: 60 * time.Second}
}

// ---------------------------------------------------------------------------
// Open / legacy auth
// ---------------------------------------------------------------------------

// Open records legacy SAS tokens or connection-string key material supplied in
// Open connection properties. Standard SDK clients authenticate via CBS.
func (b *ServiceBusBackend) Open(conn *Conn, props Map) {
	if len(props) == 0 {
		return
	}
	st := sbState(conn)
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

// tokenFromConnectionString mints a signed SAS from key material embedded in a
// legacy connection-string connection property. Only key-based connection
// strings are accepted; bare SharedAccessKey properties remain rejected.
func tokenFromConnectionString(cs string) string {
	fields := map[string]string{}
	for _, part := range strings.Split(cs, ";") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			continue
		}
		fields[strings.ToLower(strings.TrimSpace(kv[0]))] = strings.TrimSpace(kv[1])
	}
	if tok := fields["sharedaccesssignature"]; tok != "" {
		return tok
	}
	endpoint := fields["endpoint"]
	key := fields["sharedaccesskey"]
	if endpoint == "" || key == "" {
		return ""
	}
	keyName := fields["sharedaccesskeyname"]
	if keyName == "" {
		keyName = store.RootSBAuthRuleName
	}
	host := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(endpoint, "sb://"), "amqps://"), "amqp://")
	host = strings.TrimRight(host, "/")
	entity := strings.TrimPrefix(strings.TrimPrefix(fields["entitypath"], "/"), "")
	resource := "sb://" + host + "/"
	if entity != "" {
		resource += entity
	}
	return authn.SignServiceBusSAS(key, keyName, resource, time.Now().UTC().Add(time.Hour))
}

// ---------------------------------------------------------------------------
// CBS PutToken
// ---------------------------------------------------------------------------

func (b *ServiceBusBackend) PutToken(conn *Conn, req TokenRequest) TokenResult {
	tokenType := strings.ToLower(strings.TrimSpace(req.TokenType))
	token := strings.TrimSpace(req.Token)
	if token == "" {
		return TokenResult{StatusCode: 401, Description: "CBS Put token failed: token is empty.", ErrorCondition: "amqp:unauthorized-access"}
	}
	// The Python SDK labels CBS tokens "jwt" for some credential paths even
	// when the token value is a SharedAccessSignature; classify by content.
	isSAS := strings.HasPrefix(strings.ToLower(token), "sharedaccesssignature ")
	if !isSAS {
		if strings.Contains(tokenType, "jwt") || strings.Count(token, ".") == 2 {
			return TokenResult{StatusCode: 401, Description: "CBS Put token failed: JWT tokens are not enabled for this entity.", ErrorCondition: "amqp:unauthorized-access"}
		}
		if tokenType != "" && !strings.Contains(tokenType, "sastoken") {
			return TokenResult{StatusCode: 401, Description: fmt.Sprintf("CBS Put token failed: unsupported token type %q.", req.TokenType), ErrorCondition: "amqp:unauthorized-access"}
		}
	}
	entry, reason := b.verifySASToken(conn, token, req.Audience, true)
	if entry == nil {
		return TokenResult{StatusCode: 401, Description: "CBS Put token failed: " + reason, ErrorCondition: "amqp:unauthorized-access"}
	}
	st := sbState(conn)
	st.entries = pruneSBAuthEntries(st.entries, b.now())
	st.entries = append(st.entries, entry)
	st.namespace = entry.Namespace
	return TokenResult{StatusCode: 200, Description: ""}
}

func pruneSBAuthEntries(entries []*sbAuthEntry, now time.Time) []*sbAuthEntry {
	out := entries[:0]
	for _, e := range entries {
		if e != nil && now.Before(e.Expiry) {
			out = append(out, e)
		}
	}
	return out
}

func scopeBasePath(p string) string {
	p = strings.TrimSpace(p)
	p = strings.Trim(p, "/")
	lower := strings.ToLower(p)
	for _, suffix := range []string{"/$transfer$deadletterqueue", "/$deadletterqueue"} {
		if strings.HasSuffix(lower, suffix) {
			p = p[:len(p)-len(suffix)]
			lower = lower[:len(lower)-len(suffix)]
		}
	}
	return strings.Trim(p, "/")
}

func parseURIHostPath(raw string) (host, path string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", ""
	}
	if strings.Contains(raw, "://") {
		if u, err := url.Parse(raw); err == nil {
			return u.Hostname(), strings.Trim(u.Path, "/")
		}
	}
	// legacy "host/path" or "path"
	if i := strings.IndexByte(raw, '/'); i >= 0 {
		return "", strings.Trim(raw, "/")
	}
	return "", strings.Trim(raw, "/")
}

func hostWithoutPort(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(host, "[]")
}

func knownNamespace(known map[string]string, name string) (string, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return "", false
	}
	actual, ok := known[name]
	return actual, ok
}

func hostNamespaceHint(host string, known map[string]string) (ns string, explicit bool) {
	h := strings.ToLower(hostWithoutPort(host))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".localhost") == false && !strings.Contains(h, ".") {
		if h == "localhost" || h == "" {
			return "", false
		}
		// single-label host: only treat as a namespace hint when it names one
		if actual, ok := knownNamespace(known, h); ok {
			return actual, true
		}
		return "", false
	}
	if net.ParseIP(h) != nil {
		return "", false
	}
	label := h
	if i := strings.IndexByte(h, '.'); i > 0 {
		label = h[:i]
	}
	if label == "www" || label == "" {
		return "", true
	}
	if actual, ok := knownNamespace(known, label); ok {
		return actual, true
	}
	return label, true
}

func (b *ServiceBusBackend) knownNamespaces() (map[string]string, []string, error) {
	names, err := b.Store.ListServiceBusNamespaceNames()
	if err != nil {
		return nil, nil, err
	}
	m := make(map[string]string, len(names))
	for _, n := range names {
		m[strings.ToLower(n)] = n
	}
	return m, names, nil
}

// verifySASToken locates the namespace/rule that validates the token and checks
// its scope against the requested audience. When enforceAudience is false
// (legacy Open SAS tokens) the token's own sr defines its scope.
func (b *ServiceBusBackend) verifySASToken(conn *Conn, tokenStr, audience string, enforceAudience bool) (*sbAuthEntry, string) {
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
	tokenScope := scopeBasePath(tokenRawPath)
	audHost, audRawPath := parseURIHostPath(audience)
	audScope := scopeBasePath(audRawPath)
	if enforceAudience {
		if audScope == "" {
			if tokenScope != "" {
				return nil, "token scope does not match the namespace audience."
			}
		} else if tokenScope != "" && !strings.EqualFold(tokenScope, audScope) {
			return nil, "token scope does not match the requested entity."
		}
	}
	known, allNames, err := b.knownNamespaces()
	if err != nil {
		return nil, "authorization namespace lookup failed."
	}
	var candidates []string
	seen := map[string]bool{}
	addCandidate := func(ns string) {
		if ns == "" || seen[strings.ToLower(ns)] {
			return
		}
		if actual, ok := knownNamespace(known, ns); ok {
			seen[strings.ToLower(actual)] = true
			candidates = append(candidates, actual)
		}
	}
	// Hint order: open hostname, audience host, token sr host, existing entries.
	if conn != nil && conn.Hostname != "" {
		if ns, _ := hostNamespaceHint(conn.Hostname, known); ns != "" {
			addCandidate(ns)
		}
	}
	if ns, _ := hostNamespaceHint(audHost, known); ns != "" {
		addCandidate(ns)
	}
	if ns, _ := hostNamespaceHint(tokenHost, known); ns != "" {
		addCandidate(ns)
	}
	if conn != nil {
		if st, ok := conn.Auth.(*sbConnState); ok && st != nil {
			for _, e := range st.entries {
				addCandidate(e.Namespace)
			}
		}
	}
	for _, n := range allNames {
		addCandidate(n)
	}
	now := b.now()
	for _, ns := range candidates {
		// Queue-scoped rule (only when the token names an entity scope).
		if tokenScope != "" && !strings.Contains(tokenScope, "/") {
			rule, found, err := b.Store.GetSBQueueAuthRule(ns, tokenScope, parsed.KeyName)
			if err == nil && found {
				if authn.VerifyServiceBusSASKey(rule.Keys.PrimaryKey, parsed, now) ||
					authn.VerifyServiceBusSASKey(rule.Keys.SecondaryKey, parsed, now) {
					return sbEntryFromRule(rule, tokenScope, enforceAudience, audScope, parsed), ""
				}
			}
		}
		rule, found, err := b.Store.GetSBNamespaceAuthRule(ns, parsed.KeyName)
		if err == nil && found {
			if authn.VerifyServiceBusSASKey(rule.Keys.PrimaryKey, parsed, now) ||
				authn.VerifyServiceBusSASKey(rule.Keys.SecondaryKey, parsed, now) {
				return sbEntryFromRule(rule, tokenScope, enforceAudience, audScope, parsed), ""
			}
		}
	}
	return nil, "signature did not match any authorization rule or the scope is not permitted."
}

func sbEntryFromRule(rule store.SBAuthRule, tokenScope string, enforceAudience bool, audScope string, parsed authn.ServiceBusSAS) *sbAuthEntry {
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
	aud := ""
	if enforceAudience {
		aud = audScope
	}
	return &sbAuthEntry{
		Namespace:    rule.Namespace,
		RuleName:     rule.Name,
		ScopePath:    tokenScope,
		AudiencePath: aud,
		TokenType:    "sastoken",
		Expiry:       time.Unix(parsed.ExpiryUnix, 0).UTC(),
		CanSend:      canSend,
		CanListen:    canListen,
		CanManage:    canManage,
	}
}

func (b *ServiceBusBackend) materializeLegacyTokens(conn *Conn) {
	st := sbState(conn)
	if len(st.legacyTokens) == 0 {
		return
	}
	for _, tok := range st.legacyTokens {
		if entry, _ := b.verifySASToken(conn, tok, "", false); entry != nil {
			st.entries = append(st.entries, entry)
			if st.namespace == "" {
				st.namespace = entry.Namespace
			}
		}
	}
	st.legacyTokens = nil
	st.entries = pruneSBAuthEntries(st.entries, b.now())
}

func (b *ServiceBusBackend) authorize(conn *Conn, ns, entityBase string, allowSend, allowListen bool) (*sbAuthEntry, bool) {
	b.materializeLegacyTokens(conn)
	st := sbState(conn)
	now := b.now()
	for _, e := range st.entries {
		if e == nil || !now.Before(e.Expiry) {
			continue
		}
		if !strings.EqualFold(e.Namespace, ns) {
			continue
		}
		if e.ScopePath != "" && !strings.EqualFold(e.ScopePath, entityBase) {
			continue
		}
		if e.AudiencePath != "" && entityBase != "" && !strings.EqualFold(e.AudiencePath, entityBase) {
			continue
		}
		if allowSend && e.allows("send") {
			return e, true
		}
		if allowListen && e.allows("listen") {
			return e, true
		}
	}
	return nil, false
}

// ---------------------------------------------------------------------------
// Routing / Attach
// ---------------------------------------------------------------------------

type sbRoute struct {
	Kind     string // cbs, management, entity
	Host     string
	Entity   string
	SubQueue string
	Address  string
}

func parseSBAddress(address, openHost string, known map[string]string) sbRoute {
	raw := strings.TrimSpace(address)
	route := sbRoute{Kind: "entity", Address: raw}
	if raw == "$cbs" {
		route.Kind = "cbs"
		return route
	}
	host, path := parseURIHostPath(raw)
	if raw == "$management" {
		route.Kind = "management"
		route.Address = "$management"
		return route
	}
	route.Host = host
	path = strings.Trim(path, "/")
	// Legacy lab attaches used "<namespace>/<entity>".
	if host == "" && strings.Contains(path, "/") {
		parts := strings.SplitN(path, "/", 2)
		if openNS, _ := hostNamespaceHint(openHost, known); openNS != "" && strings.EqualFold(parts[0], openNS) {
			path = parts[1]
		} else if _, ok := knownNamespace(known, parts[0]); ok {
			// only strip when the remainder is not a subqueue/management marker
			if parts[1] != "" && !strings.HasPrefix(parts[1], "$") {
				path = parts[1]
			}
		}
	}
	lower := strings.ToLower(path)
	if strings.HasSuffix(lower, "/$management") {
		route.Kind = "management"
		path = path[:len(path)-len("/$management")]
		path = strings.Trim(path, "/")
	}
	// Subqueue suffixes (entity paths can carry them for receivers).
	lower = strings.ToLower(path)
	for _, sfx := range []struct {
		suffix string
		kind   string
	}{
		{"/$transfer$deadletterqueue", "transferdeadletter"},
		{"/$deadletterqueue", "deadletter"},
	} {
		if strings.HasSuffix(lower, sfx.suffix) {
			route.SubQueue = sfx.kind
			path = path[:len(path)-len(sfx.suffix)]
			lower = strings.ToLower(path)
			break
		}
	}
	route.Entity = strings.Trim(path, "/")
	if route.Kind == "management" {
		route.Address = strings.TrimSpace(address)
	}
	if route.Kind == "cbs" {
		route.Address = "$cbs"
	}
	return route
}

// Attach authorizes a link against the namespace/entity and resolves its route.
func (b *ServiceBusBackend) Attach(conn *Conn, req AttachRequest) (*LinkBinding, *AMQPError) {
	known, allNames, err := b.knownNamespaces()
	if err != nil {
		return nil, &AMQPError{Condition: "amqp:internal-error", Description: "namespace lookup failed"}
	}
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
	route := parseSBAddress(address, conn.Hostname, known)
	if route.Kind == "cbs" {
		return &LinkBinding{Kind: "cbs", Address: "$cbs"}, nil
	}
	if route.Entity == "" && route.Kind != "management" {
		return nil, &AMQPError{Condition: "amqp:invalid-field", Description: "link address is empty"}
	}
	// Candidate namespaces: explicit host hints first, then authenticated
	// namespace, then every namespace for loopback endpoints.
	var candidates []string
	seen := map[string]bool{}
	add := func(ns string, explicit bool) (explicitUnknown bool) {
		if ns == "" {
			return false
		}
		actual, ok := knownNamespace(known, ns)
		if !ok {
			if explicit {
				return true
			}
			return false
		}
		if !seen[strings.ToLower(actual)] {
			seen[strings.ToLower(actual)] = true
			candidates = append(candidates, actual)
		}
		return false
	}
	explicitUnknown := false
	if route.Host != "" {
		ns, explicit := hostNamespaceHint(route.Host, known)
		if add(ns, explicit) {
			explicitUnknown = true
		}
	}
	if !explicitUnknown && conn.Hostname != "" {
		ns, explicit := hostNamespaceHint(conn.Hostname, known)
		if add(ns, explicit) {
			explicitUnknown = true
		}
	}
	if !explicitUnknown {
		if st, ok := conn.Auth.(*sbConnState); ok && st != nil && st.namespace != "" {
			add(st.namespace, false)
		}
	}
	if !explicitUnknown && len(candidates) == 0 {
		for _, n := range allNames {
			add(n, false)
		}
	}
	if explicitUnknown {
		return nil, &AMQPError{Condition: "amqp:not-found", Description: fmt.Sprintf("MessagingEntityNotFound: namespace '%s' does not exist.", route.Host)}
	}

	allowSend := !req.PeerRole // client sender -> server receiver -> Send
	allowListen := req.PeerRole
	if route.Kind == "management" {
		allowSend = true
		allowListen = true
	}
	entityBase := route.Entity
	if route.SubQueue != "" {
		entityBase = route.Entity
	}
	var chosen string
	var authorized bool
	for _, ns := range candidates {
		if _, ok := b.authorize(conn, ns, entityBase, allowSend, allowListen); ok {
			chosen = ns
			authorized = true
			break
		}
	}
	if !authorized {
		if len(candidates) == 0 {
			return nil, &AMQPError{Condition: "amqp:not-found", Description: "MessagingEntityNotFound: namespace does not exist."}
		}
		return nil, &AMQPError{Condition: "amqp:unauthorized-access", Description: "Unauthorized access. The token does not grant the required right on this entity."}
	}
	// Entity must exist; never implicitly create queues on attach.
	propsJSON, ok, err := b.Store.GetServiceBusQueue(chosen, route.Entity)
	if err != nil {
		return nil, &AMQPError{Condition: "amqp:internal-error", Description: err.Error()}
	}
	if !ok {
		return nil, &AMQPError{Condition: "amqp:not-found", Description: fmt.Sprintf("MessagingEntityNotFound: queue '%s' does not exist in namespace '%s'.", route.Entity, chosen)}
	}
	meta := sbQueueMeta(propsJSON, chosen, route.Entity, route.SubQueue)
	binding := &LinkBinding{
		Kind:      route.Kind,
		Namespace: chosen,
		Entity:    route.Entity,
		SubQueue:  route.SubQueue,
		Address:   route.Address,
		Meta:      meta,
	}
	return binding, nil
}

func sbQueueMeta(propsJSON, ns, queue, subqueue string) sbLinkMeta {
	m := sbLinkMeta{Namespace: ns, Queue: queue, SubQueue: subqueue, MaxDelivery: 10, LockDuration: 60 * time.Second}
	var props map[string]any
	if strings.TrimSpace(propsJSON) != "" {
		_ = json.Unmarshal([]byte(propsJSON), &props)
	}
	if v, ok := props["maxDeliveryCount"]; ok {
		switch t := v.(type) {
		case float64:
			if int(t) > 0 {
				m.MaxDelivery = int(t)
			}
		case int:
			if t > 0 {
				m.MaxDelivery = t
			}
		case string:
			if n, err := strconv.Atoi(t); err == nil && n > 0 {
				m.MaxDelivery = n
			}
		}
	}
	if v, ok := props["lockDuration"]; ok {
		if s, ok := v.(string); ok {
			if d := parseISODuration(s); d > 0 {
				m.LockDuration = d
			}
		}
	}
	return m
}

func parseISODuration(s string) time.Duration {
	s = strings.TrimSpace(strings.ToUpper(s))
	s = strings.TrimPrefix(s, "P")
	dayPart := ""
	if i := strings.IndexByte(s, 'T'); i >= 0 {
		dayPart = s[:i]
		s = s[i+1:]
	}
	var total time.Duration
	parseParts := func(part string) {
		num := ""
		for _, r := range part {
			if r >= '0' && r <= '9' {
				num += string(r)
				continue
			}
			n, _ := strconv.Atoi(num)
			num = ""
			switch r {
			case 'D':
				total += time.Duration(n) * 24 * time.Hour
			case 'H':
				total += time.Duration(n) * time.Hour
			case 'M':
				total += time.Duration(n) * time.Minute
			case 'S':
				total += time.Duration(n) * time.Second
			}
		}
	}
	parseParts(dayPart)
	parseParts(s)
	return total
}

// ---------------------------------------------------------------------------
// Ingress / Egress / Settlement
// ---------------------------------------------------------------------------

// Transfer stores an incoming message on an entity sender link.
func (b *ServiceBusBackend) Transfer(conn *Conn, link *Link, t Transfer) (Outcome, *AMQPError) {
	meta := linkMeta(link)
	if meta.SubQueue != "" {
		return RejectedOutcome("amqp:not-allowed", "Messages cannot be sent to a subqueue.", nil), nil
	}
	if _, ok := b.authorize(conn, meta.Namespace, meta.Queue, true, false); !ok {
		return RejectedOutcome("amqp:unauthorized-access", "Unauthorized access. Send permission is required.", nil), nil
	}
	if t.Message == nil {
		return RejectedOutcome("amqp:decode-error", "Invalid AMQP message.", nil), nil
	}
	// SDK batch messages (format 0x80013700) carry one complete encoded message
	// per data section; Service Bus unbatches them into individual queue messages.
	const batchMessageFormat uint32 = 0x80013700
	if t.MessageFormat == batchMessageFormat {
		entries := t.Message.BatchEntries()
		if len(entries) == 0 {
			return RejectedOutcome("amqp:decode-error", "Empty AMQP batch message.", nil), nil
		}
		for _, entry := range entries {
			mv, err := ParseMessage(entry)
			if err != nil {
				return RejectedOutcome("amqp:decode-error", "Invalid batch entry.", nil), nil
			}
			if _, err := b.Store.EnqueueSBRaw(meta.Namespace, meta.Queue, store.SBEnqueueOptions{
				Body:       mv.DataBody(),
				RawMessage: entry,
				SessionID:  mv.SessionID(),
				State:      "active",
			}); err != nil {
				return RejectedOutcome("amqp:internal-error", err.Error(), nil), nil
			}
		}
		return AcceptedOutcome(), nil
	}
	body := t.Message.DataBody()
	sessionID := t.Message.SessionID()
	opts := store.SBEnqueueOptions{
		Body:       body,
		RawMessage: t.Raw,
		SessionID:  sessionID,
		State:      "active",
	}
	if _, err := b.Store.EnqueueSBRaw(meta.Namespace, meta.Queue, opts); err != nil {
		return RejectedOutcome("amqp:internal-error", err.Error(), nil), nil
	}
	return AcceptedOutcome(), nil
}

func (b *ServiceBusBackend) sessionFilter(link *Link) string {
	if link == nil {
		return ""
	}
	if link.Source.Filters == nil {
		return ""
	}
	if v, ok := link.Source.Filters.Get("com.microsoft:session-filter"); ok {
		if s, ok := asStringOK(v); ok {
			return s
		}
	}
	return ""
}

// Pull locks or removes available messages for a receiver link.
func (b *ServiceBusBackend) Pull(conn *Conn, link *Link, max int) ([]Outbound, *AMQPError) {
	meta := linkMeta(link)
	if _, ok := b.authorize(conn, meta.Namespace, meta.Queue, false, true); !ok {
		return nil, &AMQPError{Condition: "amqp:unauthorized-access", Description: "Unauthorized access. Listen permission is required."}
	}
	peekLock := link.RcvSettleMode == 1
	sessionID := b.sessionFilter(link)
	subqueue := meta.SubQueue != ""
	now := b.now()
	out := make([]Outbound, 0, max)
	for len(out) < max {
		msg, err := b.Store.ReceiveSBMessage(meta.Namespace, meta.Queue, subqueue, sessionID, peekLock, "", meta.LockDuration, meta.MaxDelivery, now)
		if err != nil {
			return out, &AMQPError{Condition: "amqp:internal-error", Description: err.Error()}
		}
		if msg == nil {
			break
		}
		raw := msg.RawMessage
		if len(raw) == 0 {
			raw = newDataMessagePayload(msg.Body)
		}
		var payload []byte
		if conn != nil && conn.legacy {
			// Legacy lab clients expect a bare data section body and ignore
			// broker annotations/headers.
			payload = raw
		} else {
			var err error
			payload, err = buildDeliveryFromStored(raw, deliveryMeta{
				SequenceNumber:        msg.ID,
				EnqueuedTime:          msg.InsertedAt,
				LockedUntil:           msg.LockedUntil,
				LockToken:             msg.LockToken,
				DeliveryCount:         msg.DeliveryCount,
				DeadLetter:            msg.DeadLetter,
				DeadLetterReason:      msg.DeadLetterReason,
				DeadLetterDescription: msg.DeadLetterDescription,
			})
			if err != nil {
				return out, &AMQPError{Condition: "amqp:decode-error", Description: err.Error()}
			}
		}
		out = append(out, Outbound{
			Payload:   payload,
			Settled:   !peekLock,
			LockToken: msg.LockToken,
			MessageID: msg.ID,
			Meta:      subqueue,
		})
	}
	return out, nil
}

// Disposition applies settlement of a server-delivered message.
func (b *ServiceBusBackend) Disposition(conn *Conn, link *Link, d DeliveryDisposition) *AMQPError {
	meta := linkMeta(link)
	msgID := d.MessageID
	if msgID == 0 && d.LockToken != "" {
		if msg, _ := b.Store.FindSBMessageByLockToken(meta.Namespace, meta.Queue, d.LockToken); msg != nil {
			msgID = msg.ID
		}
	}
	switch d.Outcome.Kind {
	case "accepted":
		if d.LockToken != "" {
			_, _ = b.Store.CompleteSBMessageByLockToken(meta.Namespace, meta.Queue, d.LockToken)
		} else if msgID > 0 {
			_, _ = b.Store.DeleteSBMessageByID(meta.Namespace, meta.Queue, msgID)
		}
	case "modified":
		if msgID > 0 {
			if d.Outcome.UndeliverableHere {
				_ = b.Store.DeferSBMessageByID(meta.Namespace, meta.Queue, msgID)
			} else {
				_ = b.Store.AbandonSBMessageByID(meta.Namespace, meta.Queue, msgID)
			}
		}
	case "rejected":
		if msgID > 0 {
			reason := ""
			desc := d.Outcome.Description
			if d.Outcome.Info != nil {
				if v, ok := d.Outcome.Info.Get("DeadLetterReason"); ok {
					reason = asString(v)
				}
				if v, ok := d.Outcome.Info.Get("DeadLetterErrorDescription"); ok {
					if s, ok := asStringOK(v); ok && s != "" {
						desc = s
					}
				}
			}
			if reason == "" && d.Outcome.Condition != "" && !strings.Contains(strings.ToLower(d.Outcome.Condition), "dead-letter") {
				reason = d.Outcome.Condition
			}
			if reason == "" {
				reason = "DeadLetter"
			}
			_ = b.Store.DeadLetterSBMessageByID(meta.Namespace, meta.Queue, msgID, reason, desc)
		}
	case "released":
		if msgID > 0 {
			_ = b.Store.AbandonSBMessageByID(meta.Namespace, meta.Queue, msgID)
		}
	default:
		if msgID > 0 {
			_ = b.Store.AbandonSBMessageByID(meta.Namespace, meta.Queue, msgID)
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// Management operations
// ---------------------------------------------------------------------------

func requestBodyValue(req ManagementRequest) Map {
	if req.Message == nil {
		return nil
	}
	v := req.Message.ValueBody()
	m, _ := asMap(v)
	if len(m) > 0 {
		return m
	}
	// Some values are plain Go maps decoded as []any; not a map.
	return nil
}

func mapInt64(m Map, key string, def int64) int64 {
	v, ok := m.Get(key)
	if !ok || v == nil {
		return def
	}
	if n, ok := asInt64(v); ok {
		return n
	}
	if s, ok := asStringOK(v); ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64); err == nil {
			return n
		}
	}
	return def
}

func mapStringSlice(m Map, key string) []string {
	v, ok := m.Get(key)
	if !ok || v == nil {
		return nil
	}
	items, _ := asList(v)
	out := make([]string, 0, len(items))
	for _, item := range items {
		switch t := item.(type) {
		case uuid.UUID:
			out = append(out, t.String())
		case []byte:
			out = append(out, string(t))
		case string:
			out = append(out, t)
		case Symbol:
			out = append(out, string(t))
		default:
			// a single scalar rather than an array
			if s, ok := asStringOK(item); ok {
				out = append(out, s)
			}
		}
	}
	return out
}

func mapInt64Slice(m Map, key string) []int64 {
	v, ok := m.Get(key)
	if !ok || v == nil {
		return nil
	}
	items, _ := asList(v)
	out := make([]int64, 0, len(items))
	for _, item := range items {
		if n, ok := asInt64(item); ok {
			out = append(out, n)
			continue
		}
		if s, ok := asStringOK(item); ok {
			if n, err := strconv.ParseInt(s, 10, 64); err == nil {
				out = append(out, n)
			}
		}
	}
	return out
}

// Management handles Service Bus entity management requests (peek, receive by
// sequence number, update disposition, renew lock, schedule/cancel).
func (b *ServiceBusBackend) Management(conn *Conn, link *Link, req ManagementRequest) ManagementResult {
	meta := linkMeta(link)
	body := requestBodyValue(req)
	op := strings.ToLower(strings.TrimSpace(req.Operation))
	// entity management operations that need Listen vs Send.
	needSend := op == "com.microsoft:schedule-message" || op == "com.microsoft:cancel-scheduled-message"
	allowSend, allowListen := needSend, !needSend
	if op == "" {
		allowSend, allowListen = true, true
	}
	if _, ok := b.authorize(conn, meta.Namespace, meta.Queue, allowSend, allowListen); !ok {
		return ManagementResult{StatusCode: 401, Description: "Unauthorized access. The token does not grant the required right.", ErrorCondition: "amqp:unauthorized-access"}
	}
	subqueue := meta.SubQueue != ""
	switch op {
	case "com.microsoft:peek-message":
		fromSeq := mapInt64(body, "from-sequence-number", 1)
		count := int(mapInt64(body, "message-count", 1))
		if count <= 0 {
			count = 1
		}
		msgs, err := b.Store.PeekSBMessages(meta.Namespace, meta.Queue, subqueue, fromSeq, count, "")
		if err != nil {
			return ManagementResult{StatusCode: 500, Description: err.Error(), ErrorCondition: "amqp:internal-error"}
		}
		list := make([]any, 0, len(msgs))
		for _, msg := range msgs {
			raw := msg.RawMessage
			if len(raw) == 0 {
				raw = newDataMessagePayload(msg.Body)
			}
			payload, err := buildDeliveryFromStored(raw, deliveryMeta{
				SequenceNumber:        msg.ID,
				EnqueuedTime:          msg.InsertedAt,
				DeliveryCount:         msg.DeliveryCount,
				DeadLetter:            msg.DeadLetter,
				DeadLetterReason:      msg.DeadLetterReason,
				DeadLetterDescription: msg.DeadLetterDescription,
			})
			if err != nil {
				continue
			}
			list = append(list, Map{{Key: "message", Value: payload}})
		}
		if len(list) == 0 {
			return ManagementResult{StatusCode: 200, Value: Map{{Key: "messages", Value: []any{}}}}
		}
		return ManagementResult{StatusCode: 200, Value: Map{{Key: "messages", Value: list}}}
	case "com.microsoft:receive-by-sequence-number":
		ids := mapInt64Slice(body, "sequence-numbers")
		msgs, err := b.Store.GetSBMessagesByIDs(meta.Namespace, meta.Queue, ids)
		if err != nil {
			return ManagementResult{StatusCode: 500, Description: err.Error(), ErrorCondition: "amqp:internal-error"}
		}
		now := b.now()
		list := make([]any, 0, len(msgs))
		for _, msg := range msgs {
			lockToken := uuid.NewString()
			until := now.Add(meta.LockDuration)
			locked, err := b.Store.LockSBMessageByID(meta.Namespace, meta.Queue, msg.ID, lockToken, until)
			if err != nil || !locked {
				continue
			}
			msg.LockToken = lockToken
			msg.LockedUntil = until
			msg.DeliveryCount++
			raw := msg.RawMessage
			if len(raw) == 0 {
				raw = newDataMessagePayload(msg.Body)
			}
			payload, err := buildDeliveryFromStored(raw, deliveryMeta{
				SequenceNumber:        msg.ID,
				EnqueuedTime:          msg.InsertedAt,
				LockedUntil:           msg.LockedUntil,
				LockToken:             msg.LockToken,
				DeliveryCount:         msg.DeliveryCount,
				DeadLetter:            msg.DeadLetter,
				DeadLetterReason:      msg.DeadLetterReason,
				DeadLetterDescription: msg.DeadLetterDescription,
			})
			if err != nil {
				continue
			}
			tokUUID, _ := uuid.Parse(lockToken)
			list = append(list, Map{
				{Key: "message", Value: payload},
				{Key: "lock-token", Value: tokUUID},
			})
		}
		return ManagementResult{StatusCode: 200, Value: Map{{Key: "messages", Value: list}}}
	case "com.microsoft:update-disposition":
		status := strings.ToLower(strings.TrimSpace(mapString(body, "disposition-status")))
		tokens := mapStringSlice(body, "lock-tokens")
		reason := mapString(body, "deadletter-reason")
		desc := mapString(body, "deadletter-description")
		now := b.now()
		for _, tok := range tokens {
			msg, err := b.Store.FindSBMessageByLockToken(meta.Namespace, meta.Queue, tok)
			if err != nil {
				return ManagementResult{StatusCode: 500, Description: err.Error(), ErrorCondition: "amqp:internal-error"}
			}
			if msg == nil {
				return ManagementResult{StatusCode: 404, Description: "Message lock lost.", ErrorCondition: "com.microsoft:message-lock-lost"}
			}
			_ = now
			switch status {
			case "completed":
				_, _ = b.Store.CompleteSBMessageByLockToken(meta.Namespace, meta.Queue, tok)
			case "abandoned":
				_ = b.Store.AbandonSBMessageByID(meta.Namespace, meta.Queue, msg.ID)
			case "defered", "deferred":
				_ = b.Store.DeferSBMessageByID(meta.Namespace, meta.Queue, msg.ID)
			case "suspended":
				if reason == "" {
					reason = "DeadLetter"
				}
				_ = b.Store.DeadLetterSBMessageByID(meta.Namespace, meta.Queue, msg.ID, reason, desc)
			default:
				return ManagementResult{StatusCode: 400, Description: "Unsupported disposition status.", ErrorCondition: "com.microsoft:argument-error"}
			}
		}
		return ManagementResult{StatusCode: 200}
	case "com.microsoft:renew-lock":
		tokens := mapStringSlice(body, "lock-tokens")
		now := b.now()
		until := now.Add(meta.LockDuration)
		expirations := make([]any, 0, len(tokens))
		for _, tok := range tokens {
			ok, err := b.Store.RenewSBMessageLockByLockToken(meta.Namespace, meta.Queue, tok, until)
			if err != nil {
				return ManagementResult{StatusCode: 500, Description: err.Error(), ErrorCondition: "amqp:internal-error"}
			}
			if !ok {
				return ManagementResult{StatusCode: 404, Description: "Message lock lost.", ErrorCondition: "com.microsoft:message-lock-lost"}
			}
			expirations = append(expirations, until.UnixMilli())
		}
		return ManagementResult{StatusCode: 200, Value: Map{{Key: "expirations", Value: expirations}}}
	case "com.microsoft:schedule-message":
		// The lab does not delay delivery; messages are accepted immediately
		// and their sequence numbers returned.
		v, _ := body.Get("messages")
		items, _ := asList(v)
		seqs := make([]any, 0, len(items))
		for _, item := range items {
			im, _ := asMap(item)
			if im == nil {
				continue
			}
			raw := asBytes(mapValue(im, "message"))
			if len(raw) == 0 {
				continue
			}
			mv, err := ParseMessage(raw)
			if err != nil {
				return ManagementResult{StatusCode: 400, Description: "Invalid scheduled message.", ErrorCondition: "amqp:decode-error"}
			}
			id, err := b.Store.EnqueueSBRaw(meta.Namespace, meta.Queue, store.SBEnqueueOptions{
				Body:       mv.DataBody(),
				RawMessage: raw,
				SessionID:  mv.SessionID(),
				State:      "active",
			})
			if err != nil {
				return ManagementResult{StatusCode: 500, Description: err.Error(), ErrorCondition: "amqp:internal-error"}
			}
			seqs = append(seqs, id)
		}
		return ManagementResult{StatusCode: 200, Value: Map{{Key: "sequence-numbers", Value: seqs}}}
	case "com.microsoft:cancel-scheduled-message":
		ids := mapInt64Slice(body, "sequence-numbers")
		for _, id := range ids {
			_, _ = b.Store.DeleteSBMessageByID(meta.Namespace, meta.Queue, id)
		}
		return ManagementResult{StatusCode: 200}
	case "com.microsoft:get-message-sessions":
		return ManagementResult{StatusCode: 200, Value: Map{{Key: "sessions-ids", Value: []any{}}}}
	default:
		return ManagementResult{
			StatusCode:     501,
			Description:    fmt.Sprintf("Management operation %q is not implemented.", req.Operation),
			ErrorCondition: "amqp:not-implemented",
		}
	}
}

// Detach and Close are lifecycle hooks; no persistent state needs cleanup.
func (b *ServiceBusBackend) Detach(conn *Conn, link *Link) {}

func (b *ServiceBusBackend) Close(conn *Conn) {}

// EntityExistsAnywhere reports whether a Service Bus queue with this name
// exists in any namespace. It lets a multiplexed AMQP listener distinguish
// queue targets from Event Hubs hub targets.
func (b *ServiceBusBackend) EntityExistsAnywhere(entity string) bool {
	names, err := b.Store.ListServiceBusNamespaceNames()
	if err != nil {
		return false
	}
	for _, ns := range names {
		if ok, err := b.Store.ServiceBusQueueExists(ns, entity); err == nil && ok {
			return true
		}
	}
	return false
}
