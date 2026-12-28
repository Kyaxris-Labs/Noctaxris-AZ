package amqp

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func openSBTestStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	var mk store.MasterKey
	for i := range mk {
		mk[i] = byte(i + 17)
	}
	st, err := store.Open(dir, mk)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.UpsertServiceBusNamespace("sub", "rg", "ns1", "eastus"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"orders", "other", "maxq"} {
		if err := st.UpsertServiceBusQueue("ns1", q, `{"maxDeliveryCount":2,"lockDuration":"PT1M"}`); err != nil {
			t.Fatal(err)
		}
	}
	return st
}

func addSBRule(t *testing.T, st *store.Store, entity, name string, rights ...string) string {
	t.Helper()
	var rule store.SBAuthRule
	var err error
	if entity == "" {
		rule, err = st.UpsertSBNamespaceAuthRule("ns1", name, rights)
	} else {
		rule, err = st.UpsertSBQueueAuthRule("ns1", entity, name, rights)
	}
	if err != nil {
		t.Fatal(err)
	}
	return rule.Keys.PrimaryKey
}

func sasToken(key, keyName, sr string, expiry time.Time, sp string) string {
	exp := expiry.UTC().Unix()
	vals := url.Values{}
	vals.Set("sr", sr)
	vals.Set("sig", signSASWithSP(key, sr, exp))
	vals.Set("se", itoa(exp))
	if keyName != "" {
		vals.Set("skn", keyName)
	}
	if sp != "" {
		vals.Set("sp", sp)
	}
	return "SharedAccessSignature " + vals.Encode()
}

func signSASWithSP(key, sr string, exp int64) string {
	sts := url.QueryEscape(sr) + "\n" + itoa(exp)
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(sts))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [24]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}

func newSBAuthTestConn(b *ServiceBusBackend, st *store.Store, t *testing.T) *Conn {
	t.Helper()
	return &Conn{srv: NewServer(Config{Backend: b}), Hostname: "ns1.servicebus.windows.net"}
}

func putTokenSAS(conn *Conn, backend *ServiceBusBackend, token, audience string) TokenResult {
	return backend.PutToken(conn, TokenRequest{
		Operation:   "put-token",
		TokenType:   "servicebus.windows.net:sastoken",
		Audience:    audience,
		Token:       token,
		Application: Map{{Key: "name", Value: audience}},
	})
}

func TestServiceBusSASScopeRightsAndClaims(t *testing.T) {
	st := openSBTestStore(t)
	backend := NewServiceBusBackend(st)
	rootKey, ok, err := st.GetSBNamespaceKey("ns1")
	if err != nil || !ok {
		t.Fatalf("root key %v %v", ok, err)
	}
	listenerKey := addSBRule(t, st, "orders", "orders-listener", "Listen")
	senderKey := addSBRule(t, st, "orders", "orders-sender", "Send")
	nsSendKey := addSBRule(t, st, "", "ns-send", "Send")
	nsBothKey := addSBRule(t, st, "", "ns-both", "Listen", "Send")
	_ = nsSendKey
	_ = nsBothKey
	now := time.Now().UTC()

	// Root namespace key authenticates for an entity audience and can both send and receive.
	c := newSBAuthTestConn(backend, st, t)
	tok := authn.SignServiceBusSAS(rootKey, "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/", now.Add(time.Hour))
	if res := putTokenSAS(c, backend, tok, "sb://ns1.servicebus.windows.net/orders"); res.StatusCode != 200 {
		t.Fatalf("root put-token: %+v", res)
	}
	if _, aerr := backend.Attach(c, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}, SendSettleMode: 0, RcvSettleMode: 1}); aerr != nil {
		t.Fatalf("root sender attach: %v", aerr)
	}
	if _, aerr := backend.Attach(c, AttachRequest{PeerRole: true, Source: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}, SendSettleMode: 0, RcvSettleMode: 1}); aerr != nil {
		t.Fatalf("root receiver attach: %v", aerr)
	}

	// Entity-scoped namespace token (sr=orders) works for orders but not other.
	c2 := newSBAuthTestConn(backend, st, t)
	tokOrders := authn.SignServiceBusSAS(rootKey, "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/orders", now.Add(time.Hour))
	if res := putTokenSAS(c2, backend, tokOrders, "sb://ns1.servicebus.windows.net/orders"); res.StatusCode != 200 {
		t.Fatalf("entity-scoped root put-token: %+v", res)
	}
	if _, aerr := backend.Attach(c2, AttachRequest{PeerRole: true, Source: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}, RcvSettleMode: 1}); aerr != nil {
		t.Fatalf("entity-scoped orders attach: %v", aerr)
	}
	if _, aerr := backend.Attach(c2, AttachRequest{PeerRole: true, Source: Terminus{Address: "amqps://ns1.servicebus.windows.net/other"}, RcvSettleMode: 1}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("entity-scoped token opened other queue: %#v", aerr)
	}
	// same token presented for other audience is rejected at CBS
	c2b := newSBAuthTestConn(backend, st, t)
	if res := putTokenSAS(c2b, backend, tokOrders, "sb://ns1.servicebus.windows.net/other"); res.StatusCode != 401 {
		t.Fatalf("scope mismatch put-token accepted: %+v", res)
	}

	// Listen-only queue rule: receive allowed on orders, send denied, other queue denied.
	listenerTok := authn.SignServiceBusSAS(listenerKey, "orders-listener", "sb://ns1.servicebus.windows.net/orders", now.Add(time.Hour))
	c3 := newSBAuthTestConn(backend, st, t)
	if res := putTokenSAS(c3, backend, listenerTok, "sb://ns1.servicebus.windows.net/orders"); res.StatusCode != 200 {
		t.Fatalf("listener put-token: %+v", res)
	}
	if _, aerr := backend.Attach(c3, AttachRequest{PeerRole: true, Source: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}, RcvSettleMode: 1}); aerr != nil {
		t.Fatalf("listener receiver attach: %v", aerr)
	}
	if _, aerr := backend.Attach(c3, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("listener sender attach: %#v", aerr)
	}
	if _, aerr := backend.Attach(c3, AttachRequest{PeerRole: true, Source: Terminus{Address: "amqps://ns1.servicebus.windows.net/other"}, RcvSettleMode: 1}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("listener cross-queue attach: %#v", aerr)
	}

	// Send-only queue rule: send allowed, receive denied.
	senderTok := authn.SignServiceBusSAS(senderKey, "orders-sender", "sb://ns1.servicebus.windows.net/orders", now.Add(time.Hour))
	c4 := newSBAuthTestConn(backend, st, t)
	if res := putTokenSAS(c4, backend, senderTok, "sb://ns1.servicebus.windows.net/orders"); res.StatusCode != 200 {
		t.Fatalf("sender put-token: %+v", res)
	}
	if _, aerr := backend.Attach(c4, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}}); aerr != nil {
		t.Fatalf("sender attach: %v", aerr)
	}
	if _, aerr := backend.Attach(c4, AttachRequest{PeerRole: true, Source: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}, RcvSettleMode: 1}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("sender receiver attach: %#v", aerr)
	}

	// Namespace rule rights: Send-only namespace key can send anywhere but cannot receive; rights enforced even with entity sr.
	nsSendTok := authn.SignServiceBusSAS(nsSendKey, "ns-send", "sb://ns1.servicebus.windows.net/other", now.Add(time.Hour))
	c5 := newSBAuthTestConn(backend, st, t)
	if res := putTokenSAS(c5, backend, nsSendTok, "sb://ns1.servicebus.windows.net/other"); res.StatusCode != 200 {
		t.Fatalf("ns-send put-token: %+v", res)
	}
	if _, aerr := backend.Attach(c5, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/other"}}); aerr != nil {
		t.Fatalf("ns-send sender other: %v", aerr)
	}
	if _, aerr := backend.Attach(c5, AttachRequest{PeerRole: true, Source: Terminus{Address: "amqps://ns1.servicebus.windows.net/other"}, RcvSettleMode: 1}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("ns-send receiver: %#v", aerr)
	}

	// Optional sp claim further restricts rule rights: RootManage key with sp=Listen cannot send.
	spTok := sasToken(rootKey, "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/orders", now.Add(time.Hour), "Listen")
	c6 := newSBAuthTestConn(backend, st, t)
	if res := putTokenSAS(c6, backend, spTok, "sb://ns1.servicebus.windows.net/orders"); res.StatusCode != 200 {
		t.Fatalf("sp token put-token: %+v", res)
	}
	if _, aerr := backend.Attach(c6, AttachRequest{PeerRole: true, Source: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}, RcvSettleMode: 1}); aerr != nil {
		t.Fatalf("sp listener receiver: %v", aerr)
	}
	if _, aerr := backend.Attach(c6, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("sp listener sender: %#v", aerr)
	}

	// Unknown policy, expired token, wrong key, scope mismatch all rejected at CBS.
	for label, tc := range map[string]struct {
		token string
		aud   string
	}{
		"unknown policy": {authn.SignServiceBusSAS(rootKey, "missing-rule", "sb://ns1.servicebus.windows.net/", now.Add(time.Hour)), "sb://ns1.servicebus.windows.net/orders"},
		"expired":        {authn.SignServiceBusSAS(rootKey, "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/", now.Add(-time.Minute)), "sb://ns1.servicebus.windows.net/orders"},
		"wrong key":      {authn.SignServiceBusSAS(rootKey+"bad", "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/", now.Add(time.Hour)), "sb://ns1.servicebus.windows.net/orders"},
		"scope mismatch": {authn.SignServiceBusSAS(rootKey, "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/orders", now.Add(time.Hour)), "sb://ns1.servicebus.windows.net/other"},
		"malformed":      {"SharedAccessSignature sr=x", "sb://ns1.servicebus.windows.net/orders"},
		"empty":          {"", "sb://ns1.servicebus.windows.net/orders"},
		"jwt disabled":   {"eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.sig", "sb://ns1.servicebus.windows.net/orders"},
		"unsupported":    {"SharedAccessSignature sr=sb%3A%2F%2Fns1.servicebus.windows.net%2F&sig=x&se=" + itoa(now.Add(time.Hour).Unix()) + "&skn=RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/orders"},
	} {
		cc := newSBAuthTestConn(backend, st, t)
		if res := backend.PutToken(cc, TokenRequest{Audience: tc.aud, Token: tc.token, TokenType: "jwt"}); res.StatusCode == 200 {
			t.Fatalf("%s token accepted", label)
		}
	}
	if res := backend.PutToken(newSBAuthTestConn(backend, st, t), TokenRequest{Audience: "sb://ns1.servicebus.windows.net/orders", Token: "x", TokenType: "unknown"}); res.StatusCode == 200 {
		t.Fatal("unknown token type accepted")
	}
	// Legacy Open property path: signed SAS accepted, bare SharedAccessKey ignored.
	c7 := &Conn{srv: NewServer(Config{Backend: backend}), Hostname: "ns1.servicebus.windows.net"}
	backend.Open(c7, Map{{Key: "SharedAccessSignature", Value: tokOrders}})
	if _, aerr := backend.Attach(c7, AttachRequest{PeerRole: true, Source: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}, RcvSettleMode: 1}); aerr != nil {
		t.Fatalf("legacy SAS attach: %v", aerr)
	}
	c8 := &Conn{srv: NewServer(Config{Backend: backend}), Hostname: "ns1.servicebus.windows.net"}
	backend.Open(c8, Map{{Key: "SharedAccessKey", Value: rootKey}})
	if _, aerr := backend.Attach(c8, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("bare key attach: %#v", aerr)
	}
	// Legacy connection-string property mints a SAS from key material.
	c9 := &Conn{srv: NewServer(Config{Backend: backend}), Hostname: "ns1.servicebus.windows.net"}
	backend.Open(c9, Map{{Key: "connection-string", Value: "Endpoint=sb://ns1.servicebus.windows.net/;SharedAccessKeyName=RootManageSharedAccessKey;SharedAccessKey=" + rootKey}})
	if _, aerr := backend.Attach(c9, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}}); aerr != nil {
		t.Fatalf("legacy connection string attach: %v", aerr)
	}

	// Missing queue returns MessagingEntityNotFound only after authorization.
	cGhost := newSBAuthTestConn(backend, st, t)
	if res := putTokenSAS(cGhost, backend, tok, "sb://ns1.servicebus.windows.net/ghost"); res.StatusCode != 200 {
		t.Fatalf("ghost put-token: %+v", res)
	}
	if _, aerr := backend.Attach(cGhost, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/ghost"}}); aerr == nil || aerr.Condition != "amqp:not-found" || !strings.Contains(aerr.Description, "MessagingEntityNotFound") {
		t.Fatalf("missing queue attach: %#v", aerr)
	}
	if exists, _ := st.ServiceBusQueueExists("ns1", "ghost"); exists {
		t.Fatal("attach created missing queue")
	}
	// Bad token + missing queue must be unauthorized, not not-found.
	c10 := newSBAuthTestConn(backend, st, t)
	if res := putTokenSAS(c10, backend, authn.SignServiceBusSAS("bad", "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/", now.Add(time.Hour)), "sb://ns1.servicebus.windows.net/"); res.StatusCode == 200 {
		t.Fatal("bad token accepted")
	}
	if _, aerr := backend.Attach(c10, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/ghost"}}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("bad token missing queue attach: %#v", aerr)
	}
}

func TestServiceBusAuthFailuresMapToUnauthorizedAndMissingEntityNotFound(t *testing.T) {
	st := openSBTestStore(t)
	backend := NewServiceBusBackend(st)
	now := time.Now().UTC()
	rootKey, ok, err := st.GetSBNamespaceKey("ns1")
	if err != nil || !ok {
		t.Fatalf("root key %v %v", ok, err)
	}

	// Invalid, expired, and cross-entity tokens report amqp:unauthorized-access,
	// never the generic amqp:client-error condition.
	failures := map[string]struct {
		token string
		aud   string
	}{
		"bad key":       {authn.SignServiceBusSAS("not-the-key", "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/", now.Add(time.Hour)), "sb://ns1.servicebus.windows.net/orders"},
		"old key":       {authn.SignServiceBusSAS(rootKey, "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/", now.Add(-time.Hour)), "sb://ns1.servicebus.windows.net/orders"},
		"cross entity":  {authn.SignServiceBusSAS(rootKey, "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/orders", now.Add(time.Hour)), "sb://ns1.servicebus.windows.net/other"},
		"malformed sas": {"SharedAccessSignature sr=x", "sb://ns1.servicebus.windows.net/orders"},
	}
	for name, tc := range failures {
		conn := newSBAuthTestConn(backend, st, t)
		res := putTokenSAS(conn, backend, tc.token, tc.aud)
		if res.StatusCode != 401 {
			t.Fatalf("%s: status=%d want 401", name, res.StatusCode)
		}
		if res.ErrorCondition != "amqp:unauthorized-access" {
			t.Fatalf("%s: ErrorCondition=%q want amqp:unauthorized-access", name, res.ErrorCondition)
		}
		if !strings.Contains(strings.ToLower(res.Description), "cbs put token failed") {
			t.Fatalf("%s: description=%q", name, res.Description)
		}
	}

	// Authorized attach to a missing entity still returns MessagingEntityNotFound.
	conn := newSBAuthTestConn(backend, st, t)
	rootTok := authn.SignServiceBusSAS(rootKey, "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/", now.Add(time.Hour))
	if res := putTokenSAS(conn, backend, rootTok, "sb://ns1.servicebus.windows.net/ghost"); res.StatusCode != 200 {
		t.Fatalf("ghost put-token %+v", res)
	}
	if _, aerr := backend.Attach(conn, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/ghost"}}); aerr == nil ||
		aerr.Condition != "amqp:not-found" || !strings.Contains(aerr.Description, "MessagingEntityNotFound") {
		t.Fatalf("missing entity attach error %#v", aerr)
	}
}

func TestServiceBusBackendMessageLifecycle(t *testing.T) {
	st := openSBTestStore(t)
	backend := NewServiceBusBackend(st)
	now := time.Now().UTC()
	rootKey, _, _ := st.GetSBNamespaceKey("ns1")
	tok := authn.SignServiceBusSAS(rootKey, "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/", now.Add(time.Hour))
	c := newSBAuthTestConn(backend, st, t)
	if res := putTokenSAS(c, backend, tok, "sb://ns1.servicebus.windows.net/orders"); res.StatusCode != 200 {
		t.Fatalf("put token %+v", res)
	}
	senderLink := &Link{
		PeerRole: false, ServerRole: true, SendSettleMode: 0, RcvSettleMode: 1,
		Binding: &LinkBinding{Kind: "entity", Namespace: "ns1", Entity: "orders", Address: "orders", Meta: sbLinkMeta{Namespace: "ns1", Queue: "orders", MaxDelivery: 10, LockDuration: time.Minute}},
	}
	// Send two messages through the backend.
	for _, body := range []string{"one", "two"} {
		raw := newDataMessagePayload([]byte(body))
		mv, err := ParseMessage(raw)
		if err != nil {
			t.Fatal(err)
		}
		out, aerr := backend.Transfer(c, senderLink, Transfer{DeliveryID: 1, Raw: raw, Message: mv})
		if aerr != nil || out.Kind != "accepted" {
			t.Fatalf("transfer %q: %#v %v", body, out, aerr)
		}
	}
	// Pull with peek-lock type receiver.
	receiverLink := &Link{
		PeerRole: true, ServerRole: false, SendSettleMode: 0, RcvSettleMode: 1,
		Binding: senderLink.Binding,
	}
	msgs, aerr := backend.Pull(c, receiverLink, 10)
	if aerr != nil || len(msgs) != 2 {
		t.Fatalf("pull %d %v", len(msgs), aerr)
	}
	if msgs[0].LockToken == "" || msgs[0].Settled {
		t.Fatalf("peek-lock metadata %+v", msgs[0])
	}
	if mv, err := ParseMessage(msgs[0].Payload); err != nil || string(mv.DataBody()) != "one" {
		t.Fatalf("delivered payload %v %q", err, mv.DataBody())
	}
	// Locked messages are not delivered again.
	if msgs2, _ := backend.Pull(c, receiverLink, 10); len(msgs2) != 0 {
		t.Fatalf("locked messages redelivered: %d", len(msgs2))
	}
	// Peek is non-destructive and does not lock.
	peekReq := managementRequest(t, "com.microsoft:peek-message", Map{
		{Key: "from-sequence-number", Value: int64(1)},
		{Key: "message-count", Value: int32(10)},
	})
	res := backend.Management(c, senderLink, peekReq)
	if res.StatusCode != 200 {
		t.Fatalf("peek result %+v", res)
	}
	vm, _ := asMap(res.Value)
	items, _ := asList(mapValue(vm, "messages"))
	if len(items) != 2 {
		t.Fatalf("peeked %d", len(items))
	}
	// Abandon first message -> redelivered with incremented delivery count.
	if aerr := backend.Disposition(c, receiverLink, DeliveryDisposition{
		MessageID: msgs[0].MessageID, LockToken: msgs[0].LockToken, Outcome: ModifiedOutcome(true, false),
	}); aerr != nil {
		t.Fatal(aerr)
	}
	again, _ := backend.Pull(c, receiverLink, 10)
	if len(again) != 1 || again[0].MessageID != msgs[0].MessageID {
		t.Fatalf("abandon redelivery %d", len(again))
	}
	payload, _ := ParseMessage(again[0].Payload)
	header := payload.msg.headerFields()
	if asUint32Val(header[4]) != 2 {
		t.Fatalf("delivery count %#v", header)
	}
	// Complete via disposition deletes the row.
	if aerr := backend.Disposition(c, receiverLink, DeliveryDisposition{
		MessageID: again[0].MessageID, LockToken: again[0].LockToken, Outcome: AcceptedOutcome(),
	}); aerr != nil {
		t.Fatal(aerr)
	}
	// Dead-letter second message, then receive it from the dead-letter subqueue.
	if aerr := backend.Disposition(c, receiverLink, DeliveryDisposition{
		MessageID: msgs[1].MessageID, LockToken: msgs[1].LockToken,
		Outcome: RejectedOutcome("com.microsoft:dead-letter", "bad", Map{{Key: "DeadLetterReason", Value: "Why"}, {Key: "DeadLetterErrorDescription", Value: "Details"}}),
	}); aerr != nil {
		t.Fatal(aerr)
	}
	if left, _ := backend.Pull(c, receiverLink, 10); len(left) != 0 {
		t.Fatalf("messages left in main queue: %d", len(left))
	}
	dlqLink := &Link{
		PeerRole: true, ServerRole: false, SendSettleMode: 0, RcvSettleMode: 1,
		Binding: &LinkBinding{Kind: "entity", Namespace: "ns1", Entity: "orders", SubQueue: "deadletter", Address: "orders/$DeadLetterQueue", Meta: sbLinkMeta{Namespace: "ns1", Queue: "orders", SubQueue: "deadletter", MaxDelivery: 10, LockDuration: time.Minute}},
	}
	dlqMsgs, _ := backend.Pull(c, dlqLink, 10)
	if len(dlqMsgs) != 1 || dlqMsgs[0].Settled {
		t.Fatalf("dlq pull %d", len(dlqMsgs))
	}
	dlqView, err := ParseMessage(dlqMsgs[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := dlqView.ApplicationProperties().Get("DeadLetterReason"); !ok || asString(v) != "Why" {
		t.Fatalf("dlq app props %#v", dlqView.ApplicationProperties())
	}
	_ = backend.Disposition(c, dlqLink, DeliveryDisposition{MessageID: dlqMsgs[0].MessageID, LockToken: dlqMsgs[0].LockToken, Outcome: AcceptedOutcome()})

	// Defer + receive by sequence number + management settlement.
	raw := newDataMessagePayload([]byte("defer-me"))
	mv, _ := ParseMessage(raw)
	if out, _ := backend.Transfer(c, senderLink, Transfer{Raw: raw, Message: mv}); out.Kind != "accepted" {
		t.Fatal("defer enqueue")
	}
	got, _ := backend.Pull(c, receiverLink, 10)
	if len(got) != 1 {
		t.Fatalf("defer pull %d", len(got))
	}
	if aerr := backend.Disposition(c, receiverLink, DeliveryDisposition{MessageID: got[0].MessageID, LockToken: got[0].LockToken, Outcome: ModifiedOutcome(true, true)}); aerr != nil {
		t.Fatal(aerr)
	}
	if none, _ := backend.Pull(c, receiverLink, 10); len(none) != 0 {
		t.Fatal("deferred message still deliverable")
	}
	recvReq := managementRequest(t, "com.microsoft:receive-by-sequence-number", Map{
		{Key: "sequence-numbers", Value: Array{int64(got[0].MessageID)}},
		{Key: "receiver-settle-mode", Value: uint32(1)},
	})
	res = backend.Management(c, senderLink, recvReq)
	if res.StatusCode != 200 {
		t.Fatalf("receive-by-seq %+v", res)
	}
	vm, _ = asMap(res.Value)
	items, _ = asList(mapValue(vm, "messages"))
	if len(items) != 1 {
		t.Fatalf("receive-by-seq messages %d", len(items))
	}
	wrapper, _ := asMap(items[0])
	lockVal, _ := wrapper.Get("lock-token")
	lockID := tokenStringForTest(lockVal)
	if lockID == "" {
		t.Fatalf("missing lock token %#v", wrapper)
	}
	// Renew lock through management.
	renewReq := managementRequest(t, "com.microsoft:renew-lock", Map{{Key: "lock-tokens", Value: Array{lockVal}}})
	res = backend.Management(c, senderLink, renewReq)
	if res.StatusCode != 200 {
		t.Fatalf("renew-lock %+v", res)
	}
	vm, _ = asMap(res.Value)
	if exp, ok := vm.Get("expirations"); !ok {
		t.Fatalf("renew value %#v", res.Value)
	} else if list, _ := asList(exp); len(list) != 1 {
		t.Fatalf("expirations %#v", exp)
	}
	// Complete via update-disposition.
	updReq := managementRequest(t, "com.microsoft:update-disposition", Map{
		{Key: "disposition-status", Value: "completed"},
		{Key: "lock-tokens", Value: Array{lockVal}},
	})
	res = backend.Management(c, senderLink, updReq)
	if res.StatusCode != 200 {
		t.Fatalf("update-disposition %+v", res)
	}
	if again, _ := backend.Pull(c, receiverLink, 10); len(again) != 0 {
		t.Fatal("completed deferred message still present")
	}
	// Management errors: unknown op, missing lock token, unauthorized op.
	if res := backend.Management(c, senderLink, managementRequest(t, "com.microsoft:unknown", Map{})); res.StatusCode != 501 {
		t.Fatalf("unknown op %+v", res)
	}
	if res := backend.Management(c, senderLink, managementRequest(t, "com.microsoft:update-disposition", Map{
		{Key: "disposition-status", Value: "completed"},
		{Key: "lock-tokens", Value: Array{"missing-token"}},
	})); res.StatusCode != 404 {
		t.Fatalf("missing lock token %+v", res)
	}
	if res := backend.Management(c, senderLink, managementRequest(t, "com.microsoft:update-disposition", Map{
		{Key: "disposition-status", Value: "bogus"},
		{Key: "lock-tokens", Value: Array{}},
	})); res.StatusCode != 200 {
		// empty token list is a no-op
		t.Fatalf("empty update-disposition %+v", res)
	}
	// Schedule and cancel management operations.
	schedReq := managementRequest(t, "com.microsoft:schedule-message", Map{
		{Key: "messages", Value: []any{Map{{Key: "message", Value: raw}}}},
	})
	res = backend.Management(c, senderLink, schedReq)
	if res.StatusCode != 200 {
		t.Fatalf("schedule %+v", res)
	}
	vm, _ = asMap(res.Value)
	seqs, _ := asList(mapValue(vm, "sequence-numbers"))
	if len(seqs) != 1 {
		t.Fatalf("scheduled seqs %#v", res.Value)
	}
	seqVal, _ := asInt64(seqs[0])
	cancelReq := managementRequest(t, "com.microsoft:cancel-scheduled-message", Map{
		{Key: "sequence-numbers", Value: Array{seqVal}},
	})
	if res := backend.Management(c, senderLink, cancelReq); res.StatusCode != 200 {
		t.Fatalf("cancel %+v", res)
	}
	if res := backend.Management(c, senderLink, managementRequest(t, "com.microsoft:get-message-sessions", Map{})); res.StatusCode != 200 {
		t.Fatalf("sessions %+v", res)
	}

	// SDK batch message format splits data sections into individual messages.
	child1 := newDataMessagePayload([]byte("batch-a"))
	child2 := newDataMessagePayload([]byte("batch-b"))
	batchRaw := append(encodeSection(secData, child1), encodeSection(secData, child2)...)
	batchView, err := ParseMessage(batchRaw)
	if err != nil {
		t.Fatal(err)
	}
	if entries := batchView.BatchEntries(); len(entries) != 2 {
		t.Fatalf("batch entries %d", len(entries))
	}
	if out, aerr := backend.Transfer(c, senderLink, Transfer{MessageFormat: 0x80013700, Raw: batchRaw, Message: batchView}); aerr != nil || out.Kind != "accepted" {
		t.Fatalf("batch transfer %#v %v", out, aerr)
	}
	batchOut, _ := backend.Pull(c, receiverLink, 10)
	if len(batchOut) != 2 {
		t.Fatalf("batch delivery %d", len(batchOut))
	}
	for i, want := range []string{"batch-a", "batch-b"} {
		mv, err := ParseMessage(batchOut[i].Payload)
		if err != nil || string(mv.DataBody()) != want {
			t.Fatalf("batch item %d: %q %v", i, mv.DataBody(), err)
		}
		_ = backend.Disposition(c, receiverLink, DeliveryDisposition{MessageID: batchOut[i].MessageID, LockToken: batchOut[i].LockToken, Outcome: AcceptedOutcome()})
	}

	// Max delivery count moves a message to the dead-letter subqueue.
	if res := putTokenSAS(c, backend, tok, "sb://ns1.servicebus.windows.net/maxq"); res.StatusCode != 200 {
		t.Fatalf("maxq put token %+v", res)
	}
	maxBinding := &LinkBinding{Kind: "entity", Namespace: "ns1", Entity: "maxq", Address: "maxq", Meta: sbLinkMeta{Namespace: "ns1", Queue: "maxq", MaxDelivery: 2, LockDuration: time.Minute}}
	maxSender := &Link{PeerRole: false, ServerRole: true, Binding: maxBinding}
	maxRecv := &Link{PeerRole: true, ServerRole: false, RcvSettleMode: 1, Binding: maxBinding}
	rawMax := newDataMessagePayload([]byte("max"))
	mvMax, _ := ParseMessage(rawMax)
	if out, _ := backend.Transfer(c, maxSender, Transfer{Raw: rawMax, Message: mvMax}); out.Kind != "accepted" {
		t.Fatal("maxq enqueue")
	}
	for i := 0; i < 2; i++ {
		got, _ := backend.Pull(c, maxRecv, 1)
		if len(got) != 1 {
			t.Fatalf("maxq delivery %d missing", i)
		}
		_ = backend.Disposition(c, maxRecv, DeliveryDisposition{MessageID: got[0].MessageID, LockToken: got[0].LockToken, Outcome: ModifiedOutcome(true, false)})
	}
	if got, _ := backend.Pull(c, maxRecv, 1); len(got) != 0 {
		t.Fatal("maxq delivered past max delivery count")
	}
	maxDLQ := &Link{PeerRole: true, ServerRole: false, RcvSettleMode: 1, Binding: &LinkBinding{Kind: "entity", Namespace: "ns1", Entity: "maxq", SubQueue: "deadletter", Meta: sbLinkMeta{Namespace: "ns1", Queue: "maxq", SubQueue: "deadletter", MaxDelivery: 2, LockDuration: time.Minute}}}
	if got, _ := backend.Pull(c, maxDLQ, 1); len(got) != 1 {
		t.Fatal("maxq message not moved to DLQ")
	}
}

func tokenStringForTest(v any) string {
	switch t := v.(type) {
	case interface{ String() string }:
		return t.String()
	case string:
		return t
	case []byte:
		return string(t)
	case Symbol:
		return string(t)
	}
	return ""
}

func managementRequest(t *testing.T, op string, body Map) ManagementRequest {
	t.Helper()
	raw := encodeSection(secValue, body)
	mv, err := ParseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	return ManagementRequest{
		Operation:     op,
		Type:          "entity-mgmt",
		CorrelationID: "corr",
		Raw:           raw,
		Message:       mv,
		Application: Map{
			{Key: "operation", Value: op},
			{Key: "type", Value: "entity-mgmt"},
		},
	}
}
