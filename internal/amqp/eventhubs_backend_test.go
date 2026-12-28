package amqp

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func openEHTestStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	var mk store.MasterKey
	for i := range mk {
		mk[i] = byte(i + 41)
	}
	st, err := store.Open(dir, mk)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.UpsertEventHubsNamespace("sub", "rg", "ns1", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEventHubsNamespaceWithProperties("sub", "rg", "ns2", "eastus", `{"disableLocalAuth":true}`); err != nil {
		t.Fatal(err)
	}
	ns1Key := store.EventHubNamespaceKey("sub", "rg", "ns1")
	ns2Key := store.EventHubNamespaceKey("sub", "rg", "ns2")
	for _, h := range []string{"hub1", "hub2"} {
		if err := st.CreateEventHub(ns1Key, h, 2); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CreateEventHub(ns2Key, "hub2", 2); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateEventHubConsumerGroup(ns1Key, "hub1", "cg1"); err != nil {
		t.Fatal(err)
	}
	return st
}

type fakeJWTVerifier struct{}

func (fakeJWTVerifier) VerifyAccessToken(token string, now time.Time) (string, bool, error) {
	_, claims, err := authn.DecodeJWTUnverified(token)
	if err != nil {
		return "", false, err
	}
	id, _ := claims["oid"].(string)
	if id == "" {
		id, _ = claims["sub"].(string)
	}
	return id, id != "", nil
}

func testJWT(t *testing.T, principal, aud, iss string, exp time.Time) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims := map[string]any{"oid": principal, "sub": principal, "exp": exp.Unix()}
	if aud != "" {
		claims["aud"] = aud
	}
	if iss != "" {
		claims["iss"] = iss
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return header + "." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
}

func newEHBackend(t *testing.T, st *store.Store) (*EventHubsBackend, *authn.Authenticator, *authz.Evaluator) {
	t.Helper()
	auth := &authn.Authenticator{JWT: fakeJWTVerifier{}}
	ev := &authz.Evaluator{Assignments: st}
	return NewEventHubsBackend(st, auth, ev), auth, ev
}

func newEHTestConn(backend *EventHubsBackend, host string) *Conn {
	return &Conn{srv: NewServer(Config{Backend: backend}), Hostname: host}
}

func putTokenEH(conn *Conn, backend *EventHubsBackend, tokenType, token, audience string) TokenResult {
	return backend.PutToken(conn, TokenRequest{
		Operation: "put-token",
		TokenType: tokenType,
		Audience:  audience,
		Token:     token,
	})
}

func ehRootRuleKey(t *testing.T, st *store.Store, ns string) string {
	t.Helper()
	rule, ok, err := st.GetEHNamespaceAuthRule(ns, store.RootEHAuthRuleName)
	if err != nil || !ok {
		t.Fatalf("root rule %s: ok=%v err=%v", ns, ok, err)
	}
	return rule.Keys.PrimaryKey
}

func addEHRule(t *testing.T, st *store.Store, ns, hub, name string, rights ...string) string {
	t.Helper()
	var rule store.EHAuthRule
	var err error
	if hub == "" {
		rule, err = st.UpsertEHNamespaceAuthRule(ns, name, rights)
	} else {
		rule, err = st.UpsertEHHubAuthRule(ns, hub, name, rights)
	}
	if err != nil {
		t.Fatal(err)
	}
	return rule.Keys.PrimaryKey
}

func selectorTerminus(address, selector string) Terminus {
	t := Terminus{Address: address}
	if selector != "" {
		t.Filters = Map{{
			Key: Symbol("apache.org:selector-filter:string"),
			Value: Described{
				Descriptor: Symbol("apache.org:selector-filter:string"),
				Value:      selector,
			},
		}}
	}
	return t
}

func testEHMessage(body, contentType, partitionKey string, appProps Map) []byte {
	out := []byte{}
	if partitionKey != "" {
		ann := Map{{Key: Symbol("x-opt-partition-key"), Value: partitionKey}}
		out = append(out, encodeDescribedValue(secMessageAnnots, ann)...)
	}
	if contentType != "" {
		props := make([]any, 7)
		props[6] = contentType
		out = append(out, encodeDescribedValue(secProperties, props)...)
	}
	if len(appProps) > 0 {
		out = append(out, encodeDescribedValue(secApplicationProp, appProps)...)
	}
	out = append(out, encodeDescribedValue(secData, []byte(body))...)
	return out
}

func transferOutcome(t *testing.T, backend *EventHubsBackend, conn *Conn, link *Link, raw []byte, format uint32) Outcome {
	t.Helper()
	mv, err := ParseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	out, aerr := backend.Transfer(conn, link, Transfer{MessageFormat: format, Raw: raw, Message: mv})
	if aerr != nil {
		t.Fatalf("transfer amqp error %v", aerr)
	}
	return out
}

func TestEventHubsSASRulesCBSAndDisableLocalAuth(t *testing.T) {
	st := openEHTestStore(t)
	backend, _, _ := newEHBackend(t, st)
	now := time.Now().UTC()
	rootNS1 := ehRootRuleKey(t, st, "ns1")
	sendOnly := addEHRule(t, st, "ns1", "", "send-only", "Send")
	listenOnly := addEHRule(t, st, "ns1", "", "listen-only", "Listen")
	hubListen := addEHRule(t, st, "ns1", "hub1", "hub-listen", "Listen")

	// Root namespace rule token scoped to hub1 authenticates and attaches both ways.
	c := newEHTestConn(backend, "ns1.servicebus.windows.net")
	tok := authn.SignServiceBusSAS(rootNS1, store.RootEHAuthRuleName, "sb://ns1.servicebus.windows.net/hub1", now.Add(time.Hour))
	if res := putTokenEH(c, backend, "servicebus.windows.net:sastoken", tok, "sb://ns1.servicebus.windows.net/hub1"); res.StatusCode != 200 {
		t.Fatalf("root put-token: %+v", res)
	}
	sendBinding, aerr := backend.Attach(c, AttachRequest{
		PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/hub1"},
		SendSettleMode: 0, RcvSettleMode: 1,
	})
	if aerr != nil || sendBinding == nil || sendBinding.Kind != "entity" {
		t.Fatalf("sender attach %#v %v", sendBinding, aerr)
	}
	recvBinding, aerr := backend.Attach(c, AttachRequest{
		PeerRole: true,
		Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/cg1/Partitions/0", "amqp.annotation.x-opt-offset > '-1'"),
	})
	if aerr != nil || recvBinding == nil || recvBinding.Kind != "entity" {
		t.Fatalf("receiver attach %#v %v", recvBinding, aerr)
	}

	// Consumer token scope includes the consumer group; a mismatched consumer group is denied.
	cCG := newEHTestConn(backend, "ns1.servicebus.windows.net")
	cgTok := authn.SignServiceBusSAS(rootNS1, store.RootEHAuthRuleName, "sb://ns1.servicebus.windows.net/hub1/consumergroups/cg1", now.Add(time.Hour))
	if res := putTokenEH(cCG, backend, "servicebus.windows.net:sastoken", cgTok, "sb://ns1.servicebus.windows.net/hub1/consumergroups/cg1"); res.StatusCode != 200 {
		t.Fatalf("cg put-token %+v", res)
	}
	if _, aerr := backend.Attach(cCG, AttachRequest{
		PeerRole: true,
		Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", ""),
	}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("cg-scoped token opened another group: %#v", aerr)
	}
	if _, aerr := backend.Attach(cCG, AttachRequest{
		PeerRole: true,
		Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/cg1/Partitions/0", ""),
	}); aerr != nil {
		t.Fatalf("cg-scoped token failed own group: %v", aerr)
	}

	// Scope mismatch at CBS and attach across hubs.
	cMismatch := newEHTestConn(backend, "ns1.servicebus.windows.net")
	hub1Tok := authn.SignServiceBusSAS(rootNS1, store.RootEHAuthRuleName, "sb://ns1.servicebus.windows.net/hub1", now.Add(time.Hour))
	if res := putTokenEH(cMismatch, backend, "servicebus.windows.net:sastoken", hub1Tok, "sb://ns1.servicebus.windows.net/hub2"); res.StatusCode != 401 {
		t.Fatalf("scope mismatch put-token accepted: %+v", res)
	}
	if res := putTokenEH(cMismatch, backend, "servicebus.windows.net:sastoken", hub1Tok, "sb://ns1.servicebus.windows.net/hub1"); res.StatusCode != 200 {
		t.Fatalf("valid put-token failed: %+v", res)
	}
	if _, aerr := backend.Attach(cMismatch, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/hub2"}}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("hub-scoped token opened hub2: %#v", aerr)
	}
	// Unknown hub and unknown consumer group errors.
	if res := putTokenEH(newEHTestConn(backend, "ns1.servicebus.windows.net"), backend, "servicebus.windows.net:sastoken",
		authn.SignServiceBusSAS(rootNS1, store.RootEHAuthRuleName, "sb://ns1.servicebus.windows.net/missing", now.Add(time.Hour)),
		"sb://ns1.servicebus.windows.net/missing"); res.StatusCode != 401 {
		t.Fatalf("missing hub put-token %+v", res)
	}
	if _, aerr := backend.Attach(c, AttachRequest{
		PeerRole: true,
		Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/missing/Partitions/0", ""),
	}); aerr == nil || aerr.Condition != "amqp:not-found" {
		t.Fatalf("missing cg attach %#v", aerr)
	}
	if _, aerr := backend.Attach(c, AttachRequest{PeerRole: true, Source: selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/cg1/Partitions/9", "")}); aerr == nil || aerr.Condition != "com.microsoft:argument-out-of-range" {
		t.Fatalf("invalid partition attach %#v", aerr)
	}

	// Send-only rule allows producer attach, denies consumer attach.
	cSend := newEHTestConn(backend, "ns1.servicebus.windows.net")
	sendTok := authn.SignServiceBusSAS(sendOnly, "send-only", "sb://ns1.servicebus.windows.net/hub1", now.Add(time.Hour))
	if res := putTokenEH(cSend, backend, "servicebus.windows.net:sastoken", sendTok, "sb://ns1.servicebus.windows.net/hub1"); res.StatusCode != 200 {
		t.Fatalf("send rule put-token %+v", res)
	}
	if _, aerr := backend.Attach(cSend, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/hub1"}}); aerr != nil {
		t.Fatalf("send rule producer attach %v", aerr)
	}
	if _, aerr := backend.Attach(cSend, AttachRequest{PeerRole: true, Source: selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", "")}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("send rule receiver attach %#v", aerr)
	}
	// Listen-only rule allows consumer attach, denies producer attach.
	cListen := newEHTestConn(backend, "ns1.servicebus.windows.net")
	listenTok := authn.SignServiceBusSAS(listenOnly, "listen-only", "sb://ns1.servicebus.windows.net/hub1", now.Add(time.Hour))
	if res := putTokenEH(cListen, backend, "servicebus.windows.net:sastoken", listenTok, "sb://ns1.servicebus.windows.net/hub1"); res.StatusCode != 200 {
		t.Fatalf("listen rule put-token %+v", res)
	}
	if _, aerr := backend.Attach(cListen, AttachRequest{PeerRole: true, Source: selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", "")}); aerr != nil {
		t.Fatalf("listen rule receiver attach %v", aerr)
	}
	if _, aerr := backend.Attach(cListen, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/hub1"}}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("listen rule producer attach %#v", aerr)
	}
	// Hub-scoped rule works on the named hub only.
	cHub := newEHTestConn(backend, "ns1.servicebus.windows.net")
	hubTok := authn.SignServiceBusSAS(hubListen, "hub-listen", "sb://ns1.servicebus.windows.net/hub1", now.Add(time.Hour))
	if res := putTokenEH(cHub, backend, "servicebus.windows.net:sastoken", hubTok, "sb://ns1.servicebus.windows.net/hub1"); res.StatusCode != 200 {
		t.Fatalf("hub rule put-token %+v", res)
	}
	if _, aerr := backend.Attach(cHub, AttachRequest{PeerRole: true, Source: selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", "")}); aerr != nil {
		t.Fatalf("hub rule receiver attach %v", aerr)
	}
	// sp claim restricts rights on a Manage rule.
	rootListen := authn.SignServiceBusSAS(rootNS1, store.RootEHAuthRuleName, "sb://ns1.servicebus.windows.net/hub1", now.Add(time.Hour))
	spTok := sasToken(rootNS1, store.RootEHAuthRuleName, "sb://ns1.servicebus.windows.net/hub1", now.Add(time.Hour), "Listen")
	_ = rootListen
	cSP := newEHTestConn(backend, "ns1.servicebus.windows.net")
	if res := putTokenEH(cSP, backend, "servicebus.windows.net:sastoken", spTok, "sb://ns1.servicebus.windows.net/hub1"); res.StatusCode != 200 {
		t.Fatalf("sp token put %+v", res)
	}
	if _, aerr := backend.Attach(cSP, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/hub1"}}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("sp Listen token producer attach %#v", aerr)
	}
	if _, aerr := backend.Attach(cSP, AttachRequest{PeerRole: true, Source: selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", "")}); aerr != nil {
		t.Fatalf("sp Listen token receiver attach %v", aerr)
	}

	// Bad SAS tokens rejected.
	for name, tok := range map[string]string{
		"wrong key":   authn.SignServiceBusSAS("bad-key", store.RootEHAuthRuleName, "sb://ns1.servicebus.windows.net/hub1", now.Add(time.Hour)),
		"unknown skn": authn.SignServiceBusSAS(rootNS1, "nope", "sb://ns1.servicebus.windows.net/hub1", now.Add(time.Hour)),
		"expired":     authn.SignServiceBusSAS(rootNS1, store.RootEHAuthRuleName, "sb://ns1.servicebus.windows.net/hub1", now.Add(-time.Hour)),
		"malformed":   "SharedAccessSignature garbage",
		"empty":       "",
	} {
		if res := putTokenEH(newEHTestConn(backend, "ns1.servicebus.windows.net"), backend, "servicebus.windows.net:sastoken", tok, "sb://ns1.servicebus.windows.net/hub1"); res.StatusCode != 401 {
			t.Fatalf("%s put-token status %+v", name, res)
		}
	}

	// disableLocalAuth rejects even a valid namespace key; AAD still works on ns2.
	rootNS2 := ehRootRuleKey(t, st, "ns2")
	tok2 := authn.SignServiceBusSAS(rootNS2, store.RootEHAuthRuleName, "sb://ns2.servicebus.windows.net/hub2", now.Add(time.Hour))
	cNS2 := newEHTestConn(backend, "ns2.servicebus.windows.net")
	if res := putTokenEH(cNS2, backend, "servicebus.windows.net:sastoken", tok2, "sb://ns2.servicebus.windows.net/hub2"); res.StatusCode != 401 || !strings.Contains(strings.ToLower(res.Description), "local authentication is disabled") {
		t.Fatalf("disableLocalAuth SAS put-token %+v", res)
	}
	if _, aerr := backend.Attach(cNS2, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns2.servicebus.windows.net/hub2"}}); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("disableLocalAuth attach %#v", aerr)
	}
}

func TestEventHubsAADRolesAudienceAndManagement(t *testing.T) {
	st := openEHTestStore(t)
	backend, _, _ := newEHBackend(t, st)
	now := time.Now().UTC()
	nsScope := store.EventHubNamespaceKey("sub", "rg", "ns1")
	rgScope := "/subscriptions/sub/resourceGroups/rg"
	assignments := []authz.Assignment{
		{ID: "ra-sender", Scope: nsScope, RoleDefinitionID: authz.RoleEventHubsDataSender, PrincipalID: "sender", PrincipalType: "User"},
		{ID: "ra-receiver", Scope: nsScope, RoleDefinitionID: authz.RoleEventHubsDataReceiver, PrincipalID: "receiver", PrincipalType: "User"},
		{ID: "ra-owner-data", Scope: nsScope, RoleDefinitionID: authz.RoleEventHubsDataOwner, PrincipalID: "dataowner", PrincipalType: "User"},
		{ID: "ra-owner", Scope: rgScope, RoleDefinitionID: authz.RoleOwner, PrincipalID: "owner", PrincipalType: "User"},
		{ID: "ra-contrib", Scope: rgScope, RoleDefinitionID: authz.RoleContributor, PrincipalID: "contributor", PrincipalType: "User"},
	}
	for _, a := range assignments {
		if err := st.UpsertRoleAssignment(a); err != nil {
			t.Fatal(err)
		}
	}
	aud := "sb://ns1.servicebus.windows.net/hub1"
	jwtFor := func(principal, tokenAud string) string {
		return testJWT(t, principal, tokenAud, "https://sts.example/tid", now.Add(time.Hour))
	}
	putJWT := func(conn *Conn, token, audience string) TokenResult {
		return putTokenEH(conn, backend, "jwt", token, audience)
	}
	prodAttach := func(conn *Conn, hub string) (*LinkBinding, *AMQPError) {
		return backend.Attach(conn, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/" + hub}})
	}
	consAttach := func(conn *Conn, hub, cg, part string) (*LinkBinding, *AMQPError) {
		return backend.Attach(conn, AttachRequest{
			PeerRole: true,
			Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/"+hub+"/ConsumerGroups/"+cg+"/Partitions/"+part, ""),
		})
	}

	// Data Sender only.
	cSend := newEHTestConn(backend, "ns1.servicebus.windows.net")
	if res := putJWT(cSend, jwtFor("sender", authn.AudienceEventHubs), aud); res.StatusCode != 200 {
		t.Fatalf("sender jwt put %+v", res)
	}
	if binding, aerr := prodAttach(cSend, "hub1"); aerr != nil || binding == nil {
		t.Fatalf("sender producer attach %#v %v", binding, aerr)
	}
	if _, aerr := consAttach(cSend, "hub1", "$Default", "0"); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("sender receiver attach %#v", aerr)
	}
	// Data Receiver only.
	cRecv := newEHTestConn(backend, "ns1.servicebus.windows.net")
	if res := putJWT(cRecv, jwtFor("receiver", authn.AudienceEventHubs), aud); res.StatusCode != 200 {
		t.Fatalf("receiver jwt put %+v", res)
	}
	if binding, aerr := consAttach(cRecv, "hub1", "$Default", "0"); aerr != nil || binding == nil {
		t.Fatalf("receiver consumer attach %#v %v", binding, aerr)
	}
	if _, aerr := prodAttach(cRecv, "hub1"); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("receiver producer attach %#v", aerr)
	}
	// Data Owner can both.
	cDataOwner := newEHTestConn(backend, "ns1.servicebus.windows.net")
	if res := putJWT(cDataOwner, jwtFor("dataowner", authn.AudienceEventHubs), aud); res.StatusCode != 200 {
		t.Fatalf("dataowner jwt put %+v", res)
	}
	if _, aerr := prodAttach(cDataOwner, "hub1"); aerr != nil {
		t.Fatalf("dataowner producer attach %v", aerr)
	}
	if _, aerr := consAttach(cDataOwner, "hub1", "$Default", "0"); aerr != nil {
		t.Fatalf("dataowner receiver attach %v", aerr)
	}
	// Owner / Contributor control-plane roles do not grant data actions.
	for _, id := range []string{"owner", "contributor"} {
		c := newEHTestConn(backend, "ns1.servicebus.windows.net")
		if res := putJWT(c, jwtFor(id, authn.AudienceEventHubs), aud); res.StatusCode != 200 {
			t.Fatalf("%s jwt put %+v", id, res)
		}
		if _, aerr := prodAttach(c, "hub1"); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
			t.Fatalf("%s producer attach %#v", id, aerr)
		}
		if _, aerr := consAttach(c, "hub1", "$Default", "0"); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
			t.Fatalf("%s receiver attach %#v", id, aerr)
		}
	}
	// Wrong audiences (ARM, Graph, no aud, mixed) rejected at CBS.
	for name, tokenAud := range map[string]string{
		"arm":   authn.AudienceARM,
		"graph": authn.AudienceGraph,
		"empty": "",
		"mixed": authn.AudienceEventHubs + " " + authn.AudienceARM,
	} {
		tok := jwtFor("sender", tokenAud)
		if name == "mixed" {
			// Craft a real mixed audience array.
			header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
			claims := map[string]any{"oid": "sender", "aud": []string{authn.AudienceEventHubs, authn.AudienceARM}, "exp": now.Add(time.Hour).Unix()}
			payload, _ := json.Marshal(claims)
			tok = header + "." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"
		}
		if res := putJWT(newEHTestConn(backend, "ns1.servicebus.windows.net"), tok, aud); res.StatusCode != 401 {
			t.Fatalf("%s audience accepted: %+v", name, res)
		}
	}
	// Hub audience binding: token put for hub1 cannot attach hub2.
	if _, aerr := prodAttach(cSend, "hub2"); aerr == nil || aerr.Condition != "amqp:unauthorized-access" {
		t.Fatalf("hub1 token opened hub2: %#v", aerr)
	}
	// Expired JWT rejected even if verifier accepted it.
	expiredTok := testJWT(t, "sender", authn.AudienceEventHubs, "https://sts.example/x", now.Add(-time.Minute))
	if res := putJWT(newEHTestConn(backend, "ns1.servicebus.windows.net"), expiredTok, aud); res.StatusCode != 401 {
		t.Fatalf("expired jwt accepted: %+v", res)
	}
	// Empty/malformed JWT rejected.
	if res := putJWT(newEHTestConn(backend, "ns1.servicebus.windows.net"), "not-a-jwt", aud); res.StatusCode != 401 {
		t.Fatalf("malformed jwt accepted: %+v", res)
	}

	// Management requires send or receive at namespace scope; owner/contributor denied.
	mgmtReq := ManagementRequest{
		Operation:   "READ",
		Type:        "com.microsoft:eventhub",
		Application: Map{{Key: "name", Value: "hub1"}},
	}
	res := backend.Management(cSend, &Link{Binding: &LinkBinding{Kind: "management", Address: "$management"}}, mgmtReq)
	if res.StatusCode != 200 {
		t.Fatalf("management sender %+v", res)
	}
	vm, ok := res.Value.(Map)
	if !ok {
		t.Fatalf("management value %#v", res.Value)
	}
	if name, _ := vm.Get("name"); asString(name) != "hub1" {
		t.Fatalf("management name %#v", vm)
	}
	if ids, _ := vm.Get("partition_ids"); len(asAnySlice(ids)) != 2 {
		t.Fatalf("management partitions %#v", vm)
	}
	if res := backend.Management(cRecv, &Link{Binding: &LinkBinding{Kind: "management", Address: "$management"}}, ManagementRequest{
		Operation: "READ", Type: "com.microsoft:partition", Application: Map{{Key: "name", Value: "hub1"}, {Key: "partition", Value: "0"}},
	}); res.StatusCode != 200 {
		t.Fatalf("management receiver partition %+v", res)
	}
	for _, id := range []string{"owner", "contributor"} {
		c := newEHTestConn(backend, "ns1.servicebus.windows.net")
		if res := putJWT(c, jwtFor(id, authn.AudienceEventHubs), aud); res.StatusCode != 200 {
			t.Fatalf("%s jwt put %+v", id, res)
		}
		if res := backend.Management(c, &Link{Binding: &LinkBinding{Kind: "management", Address: "$management"}}, mgmtReq); res.StatusCode != 401 {
			t.Fatalf("%s management %+v", id, res)
		}
	}
	// Missing hub management returns 404; security_token fallback works without CBS entries.
	cNoAuth := newEHTestConn(backend, "ns1.servicebus.windows.net")
	if res := backend.Management(cNoAuth, &Link{Binding: &LinkBinding{Kind: "management", Address: "$management"}}, ManagementRequest{
		Operation: "READ", Type: "com.microsoft:eventhub", Application: Map{{Key: "name", Value: "missing"}},
	}); res.StatusCode != 404 {
		t.Fatalf("management missing hub %+v", res)
	}
	if res := backend.Management(cNoAuth, &Link{Binding: &LinkBinding{Kind: "management", Address: "$management"}}, ManagementRequest{
		Operation: "READ", Type: "com.microsoft:eventhub",
		Application: Map{{Key: "name", Value: "hub1"}, {Key: "security_token", Value: jwtFor("sender", authn.AudienceEventHubs)}},
	}); res.StatusCode != 200 {
		t.Fatalf("management security_token fallback %+v", res)
	}
	if res := backend.Management(cNoAuth, &Link{Binding: &LinkBinding{Kind: "management", Address: "$management"}}, ManagementRequest{
		Operation: "READ", Type: "com.microsoft:eventhub",
		Application: Map{{Key: "name", Value: "hub1"}, {Key: "security_token", Value: "bad"}},
	}); res.StatusCode != 401 {
		t.Fatalf("management bad security_token %+v", res)
	}
	// disableLocalAuth namespace AAD still allowed (assign receiver on ns2).
	ns2Scope := store.EventHubNamespaceKey("sub", "rg", "ns2")
	if err := st.UpsertRoleAssignment(authz.Assignment{ID: "ra-ns2-recv", Scope: ns2Scope, RoleDefinitionID: authz.RoleEventHubsDataReceiver, PrincipalID: "receiver", PrincipalType: "User"}); err != nil {
		t.Fatal(err)
	}
	cNS2 := newEHTestConn(backend, "ns2.servicebus.windows.net")
	if res := putJWT(cNS2, jwtFor("receiver", authn.AudienceEventHubs), "sb://ns2.servicebus.windows.net/hub2"); res.StatusCode != 200 {
		t.Fatalf("ns2 aad put %+v", res)
	}
	if _, aerr := backend.Attach(cNS2, AttachRequest{PeerRole: true, Source: selectorTerminus("amqps://ns2.servicebus.windows.net/hub2/ConsumerGroups/$Default/Partitions/0", "")}); aerr != nil {
		t.Fatalf("ns2 aad receiver attach %v", aerr)
	}
}

func asAnySlice(v any) []any {
	switch t := v.(type) {
	case []any:
		return t
	case Array:
		return []any(t)
	default:
		return nil
	}
}

func TestEventHubsRetentionPartitionsDeliveryAndBatch(t *testing.T) {
	st := openEHTestStore(t)
	backend, _, _ := newEHBackend(t, st)
	now := time.Now().UTC()
	rootKey := ehRootRuleKey(t, st, "ns1")
	conn := newEHTestConn(backend, "ns1.servicebus.windows.net")
	tok := authn.SignServiceBusSAS(rootKey, store.RootEHAuthRuleName, "sb://ns1.servicebus.windows.net/hub1", now.Add(time.Hour))
	if res := putTokenEH(conn, backend, "servicebus.windows.net:sastoken", tok, "sb://ns1.servicebus.windows.net/hub1"); res.StatusCode != 200 {
		t.Fatalf("put token %+v", res)
	}
	// Producer attached to all partitions (no explicit partition target).
	prodBinding, aerr := backend.Attach(conn, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/hub1"}})
	if aerr != nil {
		t.Fatal(aerr)
	}
	prodLink := &Link{Binding: prodBinding}

	// Batch message (0x80013700): two child events; no partition key => same partition (0) for the batch.
	child1 := testEHMessage(`{"n":1}`, "application/json", "", Map{{Key: "source", Value: "batch"}})
	child2 := testEHMessage("second", "", "", nil)
	batchRaw := append(encodeDescribedValue(secData, child1), encodeDescribedValue(secData, child2)...)
	if out := transferOutcome(t, backend, conn, prodLink, batchRaw, 0x80013700); out.Kind != "accepted" {
		t.Fatalf("batch outcome %#v", out)
	}
	ns1Key := store.EventHubNamespaceKey("sub", "rg", "ns1")
	stored, err := st.ListEventHubStoredMessages(ns1Key, "hub1", "0", -1, 10)
	if err != nil || len(stored) != 2 || stored[0].SequenceNumber != 0 || stored[1].SequenceNumber != 1 {
		t.Fatalf("batch stored %#v err=%v", stored, err)
	}
	if stored[0].Offset != "0" || stored[1].Offset != "1" {
		t.Fatalf("batch offsets %#v", stored)
	}

	// Producer attached to explicit partition 1.
	partBinding, aerr := backend.Attach(conn, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/hub1/Partitions/1"}})
	if aerr != nil {
		t.Fatal(aerr)
	}
	partLink := &Link{Binding: partBinding}
	rawP1 := testEHMessage("partition-one", "text/plain", "", Map{{Key: "k", Value: "v"}})
	if out := transferOutcome(t, backend, conn, partLink, rawP1, 0); out.Kind != "accepted" {
		t.Fatalf("p1 outcome %#v", out)
	}
	storedP1, err := st.ListEventHubStoredMessages(ns1Key, "hub1", "1", -1, 10)
	if err != nil || len(storedP1) != 1 || storedP1[0].SequenceNumber != 0 || string(storedP1[0].Body) != "partition-one" {
		t.Fatalf("p1 stored %#v err=%v", storedP1, err)
	}

	// Partition key routes deterministically.
	keyRaw1 := testEHMessage("keyed-1", "", "device-42", nil)
	if out := transferOutcome(t, backend, conn, prodLink, keyRaw1, 0); out.Kind != "accepted" {
		t.Fatalf("keyed1 %#v", out)
	}
	keyRaw2 := testEHMessage("keyed-2", "", "device-42", nil)
	if out := transferOutcome(t, backend, conn, prodLink, keyRaw2, 0); out.Kind != "accepted" {
		t.Fatalf("keyed2 %#v", out)
	}
	statsP0, _ := st.EventHubPartitionStats(ns1Key, "hub1", "0")
	statsP1, _ := st.EventHubPartitionStats(ns1Key, "hub1", "1")
	keyedPart := "0"
	if statsP1.Count > 1 {
		keyedPart = "1"
	}
	keyedMsgs, err := st.ListEventHubStoredMessages(ns1Key, "hub1", keyedPart, -1, 20)
	if err != nil {
		t.Fatal(err)
	}
	if keyedMsgs[len(keyedMsgs)-1].SequenceNumber != keyedMsgs[len(keyedMsgs)-2].SequenceNumber+1 ||
		string(keyedMsgs[len(keyedMsgs)-1].Body) != "keyed-2" {
		t.Fatalf("keyed partition %s messages %#v stats0=%#v stats1=%#v", keyedPart, keyedMsgs, statsP0, statsP1)
	}

	// Consumer link: earliest, receive non-destructively, annotations + content-type + app props.
	consBinding, aerr := backend.Attach(conn, AttachRequest{
		PeerRole: true,
		Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", "amqp.annotation.x-opt-offset > '-1'"),
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	consLink := &Link{Binding: consBinding}
	out, aerr := backend.Pull(conn, consLink, 10)
	if aerr != nil {
		t.Fatal(aerr)
	}
	if len(out) < 2 {
		t.Fatalf("pull p0 got %d", len(out))
	}
	if !out[0].Settled {
		t.Fatal("event hubs deliveries must be pre-settled/non-destructive")
	}
	mv, err := ParseMessage(out[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	if string(mv.DataBody()) != `{"n":1}` || mv.ContentType() != "application/json" {
		t.Fatalf("delivered body=%q ct=%q", mv.DataBody(), mv.ContentType())
	}
	if v, ok := mv.ApplicationProperties().Get("source"); !ok || asString(v) != "batch" {
		t.Fatalf("delivered app props %#v", mv.ApplicationProperties())
	}
	ann := mv.MessageAnnotations()
	if seq, ok := ann.Get("x-opt-sequence-number"); !ok {
		t.Fatalf("sequence annotation %#v", ann)
	} else if n, ok := asInt64(seq); !ok || n != 0 {
		t.Fatalf("sequence annotation %#v", ann)
	}
	if off, ok := ann.Get("x-opt-offset"); !ok || string(asBytes(off)) != "0" {
		t.Fatalf("offset annotation %#v", ann)
	}
	if _, ok := ann.Get("x-opt-enqueued-time"); !ok {
		t.Fatalf("missing enqueued-time %#v", ann)
	}
	if mv.msg.deliveryAnnotations() == nil {
		t.Fatal("missing last-enqueued delivery annotations")
	}
	if v, ok := mv.msg.deliveryAnnotations().Get("last_enqueued_offset"); !ok || string(asBytes(v)) == "" {
		t.Fatalf("delivery annotations %#v", mv.msg.deliveryAnnotations())
	}
	// Second Pull on the same link returns nothing (cursor advanced).
	if more, aerr := backend.Pull(conn, consLink, 10); aerr != nil || len(more) != 0 {
		t.Fatalf("cursor did not advance: %d %v", len(more), aerr)
	}
	// Disposition accepted no-op; events retained.
	backend.Disposition(conn, consLink, DeliveryDisposition{Outcome: AcceptedOutcome(), MessageID: out[0].MessageID})
	// A fresh consumer (and another consumer group) sees the same retained events.
	for _, cg := range []string{"$Default", "cg1"} {
		b, aerr := backend.Attach(conn, AttachRequest{
			PeerRole: true,
			Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/"+cg+"/Partitions/0", "amqp.annotation.x-opt-offset > '-1'"),
		})
		if aerr != nil {
			t.Fatalf("attach cg %s: %v", cg, aerr)
		}
		l := &Link{Binding: b}
		again, aerr := backend.Pull(conn, l, 10)
		if aerr != nil || len(again) != len(out) {
			t.Fatalf("non-destructive cg %s len=%d want %d err=%v", cg, len(again), len(out), aerr)
		}
	}
	// Partition 1 has text content type and app props.
	b1, aerr := backend.Attach(conn, AttachRequest{
		PeerRole: true,
		Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/1", "amqp.annotation.x-opt-sequence-number > '-1'"),
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	out1, aerr := backend.Pull(conn, &Link{Binding: b1}, 10)
	if aerr != nil || len(out1) != len(storedP1) {
		t.Fatalf("p1 pull len=%d want %d err=%v", len(out1), len(storedP1), aerr)
	}
	mv1, err := ParseMessage(out1[0].Payload)
	if err != nil {
		t.Fatal(err)
	}
	if string(mv1.DataBody()) != "partition-one" || mv1.ContentType() != "text/plain" {
		t.Fatalf("p1 payload body=%q ct=%q", mv1.DataBody(), mv1.ContentType())
	}
	if v, ok := mv1.ApplicationProperties().Get("k"); !ok || asString(v) != "v" {
		t.Fatalf("p1 app props %#v", mv1.ApplicationProperties())
	}

	// Starting-position selectors.
	seqAfter, aerr := backend.Attach(conn, AttachRequest{
		PeerRole: true,
		Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", "amqp.annotation.x-opt-sequence-number > '0'"),
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	seqOut, aerr := backend.Pull(conn, &Link{Binding: seqAfter}, 10)
	if aerr != nil || len(seqOut) != len(out)-1 {
		t.Fatalf("sequence selector len=%d want %d err=%v", len(seqOut), len(out)-1, aerr)
	}
	firstAnn, _ := func() (any, bool) {
		m, _ := ParseMessage(seqOut[0].Payload)
		return m.MessageAnnotations().Get("x-opt-sequence-number")
	}()
	if n, ok := asInt64(firstAnn); !ok || n != 1 {
		t.Fatalf("sequence selector first seq %v", firstAnn)
	}
	// offset selector mapped to numeric sequence.
	offAfter, aerr := backend.Attach(conn, AttachRequest{
		PeerRole: true,
		Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", "amqp.annotation.x-opt-offset > '0'"),
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	offOut, aerr := backend.Pull(conn, &Link{Binding: offAfter}, 10)
	if aerr != nil || len(offOut) != len(out)-1 {
		t.Fatalf("offset selector len=%d err=%v", len(offOut), aerr)
	}
	// enqueued-time future yields no events; past includes all.
	pastSel := "amqp.annotation.x-opt-enqueued-time > '" + itoa(now.Add(-time.Hour).UnixMilli()) + "'"
	timePast, aerr := backend.Attach(conn, AttachRequest{
		PeerRole: true,
		Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", pastSel),
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if pastOut, _ := backend.Pull(conn, &Link{Binding: timePast}, 10); len(pastOut) != len(out) {
		t.Fatalf("past time selector len=%d want %d", len(pastOut), len(out))
	}
	futureSel := "amqp.annotation.x-opt-enqueued-time > '" + itoa(now.Add(time.Hour).UnixMilli()) + "'"
	timeFuture, aerr := backend.Attach(conn, AttachRequest{
		PeerRole: true,
		Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", futureSel),
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	if futOut, _ := backend.Pull(conn, &Link{Binding: timeFuture}, 10); len(futOut) != 0 {
		t.Fatalf("future time selector len=%d", len(futOut))
	}
	// @latest skips retained events, then delivers a new transfer.
	latestBinding, aerr := backend.Attach(conn, AttachRequest{
		PeerRole: true,
		Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", "amqp.annotation.x-opt-offset > '@latest'"),
	})
	if aerr != nil {
		t.Fatal(aerr)
	}
	latestLink := &Link{Binding: latestBinding}
	if latestOut, _ := backend.Pull(conn, latestLink, 10); len(latestOut) != 0 {
		t.Fatalf("@latest returned retained events %d", len(latestOut))
	}
	if out := transferOutcome(t, backend, conn, prodLink, testEHMessage("after-latest", "", "", nil), 0); out.Kind != "accepted" {
		t.Fatalf("after latest transfer %#v", out)
	}
	// Ensure new keyless event landed partition 0 for this assertion; force explicit p0 if needed.
	// Send explicit p0 event too so latestLink is guaranteed to see one.
	p0Binding, aerrP0 := backend.Attach(conn, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/hub1/Partitions/0"}})
	if aerrP0 != nil {
		t.Fatalf("p0 attach: %v", aerrP0)
	}
	if out := transferOutcome(t, backend, conn, &Link{Binding: p0Binding}, testEHMessage("latest-p0", "", "", nil), 0); out.Kind != "accepted" {
		t.Fatalf("latest p0 transfer %#v", out)
	}
	latestOut, aerr := backend.Pull(conn, latestLink, 10)
	if aerr != nil || len(latestOut) == 0 {
		t.Fatalf("latest pull len=%d err=%v", len(latestOut), aerr)
	}
	sawLatestP0 := false
	for _, item := range latestOut {
		m, _ := ParseMessage(item.Payload)
		body := string(m.DataBody())
		if body == `{"n":1}` || body == "second" {
			t.Fatalf("@latest returned retained event %q", body)
		}
		if body == "latest-p0" {
			sawLatestP0 = true
		}
	}
	if !sawLatestP0 {
		t.Fatalf("@latest did not deliver latest-p0: %d events", len(latestOut))
	}

	// Invalid selector is rejected at attach.
	if _, aerr := backend.Attach(conn, AttachRequest{
		PeerRole: true,
		Source:   selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", "bad selector"),
	}); aerr == nil || aerr.Condition != "amqp:invalid-field" {
		t.Fatalf("invalid selector attach %#v", aerr)
	}
	if _, aerr := backend.Attach(conn, AttachRequest{PeerRole: true, Source: selectorTerminus("amqps://ns1.servicebus.windows.net/hub1/ConsumerGroups/$Default/Partitions/0", "amqp.annotation.x-opt-offset > 'bad'")}); aerr == nil || aerr.Condition != "amqp:invalid-field" {
		t.Fatalf("bad offset selector attach %#v", aerr)
	}
	// Management partition properties reflect sequence numbers and timestamps.
	mres := backend.Management(conn, &Link{Binding: &LinkBinding{Kind: "management", Address: "$management"}}, ManagementRequest{
		Operation: "READ", Type: "com.microsoft:partition", Application: Map{{Key: "name", Value: "hub1"}, {Key: "partition", Value: "1"}},
	})
	if mres.StatusCode != 200 {
		t.Fatalf("management partition %+v", mres)
	}
	pm := mres.Value.(Map)
	if v, _ := pm.Get("last_enqueued_sequence_number"); func() bool { n, ok := asInt64(v); return !ok || n < 0 }() {
		t.Fatalf("partition last seq %#v", pm)
	}
	if v, _ := pm.Get("is_partition_empty"); v != false {
		t.Fatalf("partition empty %#v", pm)
	}
	if res := backend.Management(conn, &Link{Binding: &LinkBinding{Kind: "management", Address: "$management"}}, ManagementRequest{
		Operation: "READ", Type: "com.microsoft:partition", Application: Map{{Key: "name", Value: "hub1"}, {Key: "partition", Value: "9"}},
	}); res.StatusCode != 400 {
		t.Fatalf("management invalid partition %+v", res)
	}
	if res := backend.Management(conn, &Link{Binding: &LinkBinding{Kind: "management", Address: "$management"}}, ManagementRequest{
		Operation: "READ", Type: "com.microsoft:unknown", Application: Map{{Key: "name", Value: "hub1"}},
	}); res.StatusCode != 400 {
		t.Fatalf("management unknown type %+v", res)
	}
}

func TestEventHubsMultiplexRoutingAndContainerID(t *testing.T) {
	// Build a store with both Service Bus and Event Hubs namespaces sharing a host name.
	dir := t.TempDir()
	var mk store.MasterKey
	for i := range mk {
		mk[i] = byte(i + 61)
	}
	st, err := store.Open(dir, mk)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	sbKey, err := st.UpsertServiceBusNamespace("sub", "rg", "ns1", "eastus")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertServiceBusQueue("ns1", "orders", `{}`); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEventHubsNamespace("sub", "rg", "ns1", "eastus"); err != nil {
		t.Fatal(err)
	}
	ehKey := store.EventHubNamespaceKey("sub", "rg", "ns1")
	if err := st.CreateEventHub(ehKey, "hub1", 2); err != nil {
		t.Fatal(err)
	}
	auth := &authn.Authenticator{JWT: fakeJWTVerifier{}}
	ehBackend := NewEventHubsBackend(st, auth, &authz.Evaluator{Assignments: st})
	sbBackend := NewServiceBusBackend(st)
	mux := NewMultiplexBackend(sbBackend, ehBackend)
	if !mux.PushEnabled() {
		t.Fatal("multiplex must enable push polling")
	}
	// Container id selection by client family and env override.
	ehConn := &Conn{srv: NewServer(Config{Backend: mux}), Hostname: "ns1.servicebus.windows.net",
		Properties: Map{{Key: "product", Value: "azsdk-python-eventhubs"}}}
	if got := mux.ContainerID(ehConn); got != "eventhubs" {
		t.Fatalf("eh container id %q", got)
	}
	sbConn := &Conn{srv: NewServer(Config{Backend: mux}), Hostname: "ns1.servicebus.windows.net",
		Properties: Map{{Key: "user-agent", Value: "azsdk-python-servicebus/7.15"}}}
	if got := mux.ContainerID(sbConn); got != "servicebus" {
		t.Fatalf("sb container id %q", got)
	}
	// Official SDK client container ids also identify the service family.
	if got := mux.ContainerID(&Conn{ContainerID: "eventhub.pysdk-1234"}); got != "eventhubs" {
		t.Fatalf("eh container id from client container id %q", got)
	}
	if got := mux.ContainerID(&Conn{ContainerID: "servicebus.pysdk-1234"}); got != "servicebus" {
		t.Fatalf("sb container id from client container id %q", got)
	}
	// Management connections without Open properties fall back to Event Hubs
	// (Event Hubs opens a separate management AMQP client without properties).
	if got := mux.ContainerID(&Conn{ContainerID: "3d4f0e11-0000-4000-8000-000000000001"}); got != "eventhubs" {
		t.Fatalf("fallback container id %q", got)
	}
	t.Setenv("NOCTAXRIS_AZ_AMQP_CONTAINER_ID", "custom-amqp")
	if got := mux.ContainerID(ehConn); got != "custom-amqp" {
		t.Fatalf("override container id %q", got)
	}
	t.Setenv("NOCTAXRIS_AZ_AMQP_CONTAINER_ID", "")

	// Event Hubs CBS token routes to Event Hubs and entity attach/transfer works.
	now := time.Now().UTC()
	ehRoot := ehRootRuleKey(t, st, "ns1")
	ehTok := authn.SignServiceBusSAS(ehRoot, store.RootEHAuthRuleName, "sb://ns1.servicebus.windows.net/hub1", now.Add(time.Hour))
	ehConn2 := &Conn{srv: NewServer(Config{Backend: mux}), Hostname: "ns1.servicebus.windows.net"}
	// Use mux PutToken directly (backend interface).
	if res := mux.PutToken(ehConn2, TokenRequest{TokenType: "servicebus.windows.net:sastoken", Token: ehTok, Audience: "sb://ns1.servicebus.windows.net/hub1"}); res.StatusCode != 200 {
		t.Fatalf("mux eh put-token %+v", res)
	}
	ehBinding, aerr := mux.Attach(ehConn2, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/hub1"}})
	if aerr != nil || ehBinding == nil || ehBinding.Route != "eventhubs" {
		t.Fatalf("mux eh attach %#v %v", ehBinding, aerr)
	}
	ehLink := &Link{Binding: ehBinding}
	raw := testEHMessage("via-mux", "text/plain", "", nil)
	mv, _ := ParseMessage(raw)
	if out, aerr := mux.Transfer(ehConn2, ehLink, Transfer{MessageFormat: 0, Raw: raw, Message: mv}); aerr != nil || out.Kind != "accepted" {
		t.Fatalf("mux eh transfer %#v %v", out, aerr)
	}
	stored, _ := st.ListEventHubStoredMessages(ehKey, "hub1", "0", -1, 10)
	if len(stored) != 1 || string(stored[0].Body) != "via-mux" {
		t.Fatalf("mux eh stored %#v", stored)
	}
	// Management link on an EH-authenticated connection routes to EH.
	mgmtBind, aerr := mux.Attach(ehConn2, AttachRequest{PeerRole: false, Address: "$management", Target: Terminus{Address: "$management"}})
	if aerr != nil || mgmtBind == nil || mgmtBind.Route != "eventhubs" {
		t.Fatalf("mux eh management attach %#v %v", mgmtBind, aerr)
	}
	mgmtLink := &Link{Binding: mgmtBind}
	if res := mux.Management(ehConn2, mgmtLink, ManagementRequest{
		Operation: "READ", Type: "com.microsoft:eventhub", Application: Map{{Key: "name", Value: "hub1"}},
	}); res.StatusCode != 200 {
		t.Fatalf("mux eh management %+v", res)
	}

	// Service Bus CBS token routes to Service Bus; entity attach/transfer goes to SB store.
	sbTok := authn.SignServiceBusSAS(sbKey, store.RootEHAuthRuleName, "sb://ns1.servicebus.windows.net/", now.Add(time.Hour))
	sbConn2 := &Conn{srv: NewServer(Config{Backend: mux}), Hostname: "ns1.servicebus.windows.net"}
	if res := mux.PutToken(sbConn2, TokenRequest{TokenType: "servicebus.windows.net:sastoken", Token: sbTok, Audience: "sb://ns1.servicebus.windows.net/orders"}); res.StatusCode != 200 {
		t.Fatalf("mux sb put-token %+v", res)
	}
	sbBinding, aerr := mux.Attach(sbConn2, AttachRequest{PeerRole: false, Target: Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}})
	if aerr != nil || sbBinding == nil || sbBinding.Route != "servicebus" {
		t.Fatalf("mux sb attach %#v %v", sbBinding, aerr)
	}
	sbLink := &Link{Binding: sbBinding}
	sbRaw := newDataMessagePayload([]byte("sb-via-mux"))
	sbMV, _ := ParseMessage(sbRaw)
	if out, aerr := mux.Transfer(sbConn2, sbLink, Transfer{MessageFormat: 0, Raw: sbRaw, Message: sbMV}); aerr != nil || out.Kind != "accepted" {
		t.Fatalf("mux sb transfer %#v %v", out, aerr)
	}
	sbMsgs, err := st.PeekSBMessages("ns1", "orders", false, 0, 10, "")
	if err != nil || len(sbMsgs) != 1 || string(sbMsgs[0].Body) != "sb-via-mux" {
		t.Fatalf("mux sb stored %#v err=%v", sbMsgs, err)
	}
	// Multiplex close cleans connection state.
	mux.Close(ehConn2)
	mux.Close(sbConn2)
	if got, _ := mux.listStateForTest(ehConn2); got != nil {
		t.Fatal("mux state not removed on close")
	}
}

func (m *MultiplexBackend) listStateForTest(conn *Conn) (*muxConnState, bool) {
	return m.lookupState(conn), true
}
