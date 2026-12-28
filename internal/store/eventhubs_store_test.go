package store_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func TestEventHubsStoreNamespacesHubsAndConsumerGroups(t *testing.T) {
	st := openStore(t)
	defer st.Close()

	if err := st.UpsertEventHubsNamespace("sub1", "rg1", "ns1", ""); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEventHubsNamespaceWithProperties("sub2", "rg2", "ns1", "westus", `{"disableLocalAuth":true,"retentionInDays":3}`); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEventHubsNamespaceWithProperties("sub1", "rg1", "ns2", "eastus", `not-json`); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEventHubsNamespaceWithProperties("sub1", "rg1", "ns3", "eastus", `{"disableLocalAuth":"true"}`); err != nil {
		t.Fatal(err)
	}

	all, err := st.ListEventHubsNamespaces("", "")
	if err != nil || len(all) != 4 {
		t.Fatalf("list all namespaces %#v err=%v", all, err)
	}
	sub1, err := st.ListEventHubsNamespaces("sub1", "")
	if err != nil || len(sub1) != 3 {
		t.Fatalf("list sub1 %#v err=%v", sub1, err)
	}
	rg2, err := st.ListEventHubsNamespaces("sub2", "RG2")
	if err != nil || len(rg2) != 1 || rg2[0].Name != "ns1" {
		t.Fatalf("list rg2 %#v err=%v", rg2, err)
	}
	byName, err := st.ListEventHubsNamespacesByName("ns1")
	if err != nil || len(byName) != 2 {
		t.Fatalf("byName %#v err=%v", byName, err)
	}
	if byName[0].PropertiesJSON != "{}" && !strings.Contains(byName[1].PropertiesJSON, "disableLocalAuth") {
		t.Fatalf("properties normalization %#v", byName)
	}
	sub, rg, loc, ok, err := st.GetEventHubsNamespaceByName("ns1")
	if err != nil || !ok || sub == "" || rg == "" || loc == "" {
		t.Fatalf("get by name %q %q %q %v %v", sub, rg, loc, ok, err)
	}
	if _, _, _, ok, err := st.GetEventHubsNamespaceByName("missing"); err != nil || ok {
		t.Fatalf("missing by name ok=%v err=%v", ok, err)
	}
	loc, props, ok, err := st.GetEventHubsNamespaceWithProperties("sub2", "rg2", "ns1")
	if err != nil || !ok || loc != "westus" || !store.EventHubsLocalAuthDisabled(props) {
		t.Fatalf("ns1 props loc=%q props=%q ok=%v err=%v", loc, props, ok, err)
	}
	if loc, ok, err := st.GetEventHubsNamespace("sub1", "rg1", "ns2"); err != nil || !ok || loc != "eastus" {
		t.Fatalf("get ns2 loc=%q ok=%v err=%v", loc, ok, err)
	}
	if _, props, ok, err := st.GetEventHubsNamespaceWithProperties("sub1", "rg1", "ns2"); err != nil || !ok || props != "{}" {
		t.Fatalf("invalid props normalized %q %v %v", props, ok, err)
	}
	if _, ok, err := st.GetEventHubsNamespace("sub1", "rg1", "missing"); err != nil || ok {
		t.Fatalf("missing ns ok=%v err=%v", ok, err)
	}
	if store.EventHubsLocalAuthDisabled("") || store.EventHubsLocalAuthDisabled("{bad") || !store.EventHubsLocalAuthDisabled(`{"disableLocalAuth":"TRUE"}`) {
		t.Fatal("local auth disabled parsing")
	}

	nsKey := store.EventHubNamespaceKey("sub1", "rg1", "ns1")
	if err := st.CreateEventHubWithProperties(nsKey, "hub1", 0, `{"messageRetentionInDays":2}`); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateEventHub(nsKey, "hub2", 4); err != nil {
		t.Fatal(err)
	}
	info, found, err := st.GetEventHubInfo(nsKey, "hub1")
	if err != nil || !found || info.PartitionCount != 2 || info.CreatedAt == "" || !strings.Contains(info.PropertiesJSON, "messageRetentionInDays") {
		t.Fatalf("hub1 info %#v found=%v err=%v", info, found, err)
	}
	if _, found, err := st.GetEventHubInfo(nsKey, "missing"); err != nil || found {
		t.Fatalf("missing hub found=%v err=%v", found, err)
	}
	hubs, err := st.ListEventHubsInfo(nsKey)
	if err != nil || len(hubs) != 2 || hubs[0].Name != "hub1" || hubs[1].Name != "hub2" {
		t.Fatalf("list hubs %#v err=%v", hubs, err)
	}

	groups, err := st.ListEventHubConsumerGroups(nsKey, "hub1")
	if err != nil || len(groups) != 1 || groups[0].Name != store.DefaultEventHubConsumerGroup {
		t.Fatalf("default cg %#v err=%v", groups, err)
	}
	if ok, err := st.EventHubConsumerGroupExists(nsKey, "hub1", "$Default"); err != nil || !ok {
		t.Fatalf("default exists %v %v", ok, err)
	}
	if ok, err := st.EventHubConsumerGroupExists(nsKey, "hub1", "$default"); err != nil || !ok {
		t.Fatalf("case-insensitive default exists %v %v", ok, err)
	}
	if ok, err := st.EventHubConsumerGroupExists(nsKey, "missing", "$Default"); err != nil || ok {
		t.Fatalf("default on missing hub %v %v", ok, err)
	}
	if ok, err := st.EventHubConsumerGroupExists(nsKey, "hub1", "cg1"); err != nil || ok {
		t.Fatalf("cg1 should be missing %v %v", ok, err)
	}
	if err := st.CreateEventHubConsumerGroup(nsKey, "hub1", "cg1"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateEventHubConsumerGroup(nsKey, "hub1", "cg1"); err != nil {
		t.Fatalf("upsert cg1: %v", err)
	}
	if ok, err := st.EventHubConsumerGroupExists(nsKey, "hub1", "cg1"); err != nil || !ok {
		t.Fatalf("cg1 exists %v %v", ok, err)
	}
	groups, err = st.ListEventHubConsumerGroups(nsKey, "hub1")
	if err != nil || len(groups) != 2 || groups[0].Name != "$Default" || groups[1].Name != "cg1" {
		t.Fatalf("cg list %#v err=%v", groups, err)
	}
	if ok, err := st.DeleteEventHubConsumerGroup(nsKey, "hub1", "$Default"); err == nil || ok {
		t.Fatalf("deleting default should fail ok=%v err=%v", ok, err)
	}
	if ok, err := st.DeleteEventHubConsumerGroup(nsKey, "hub1", "cg1"); err != nil || !ok {
		t.Fatalf("delete cg1 %v %v", ok, err)
	}
	if ok, err := st.DeleteEventHubConsumerGroup(nsKey, "hub1", "cg1"); err != nil || ok {
		t.Fatalf("delete missing cg1 %v %v", ok, err)
	}
}

func TestEventHubsStoreRetainedEventsPartitionsAndCapture(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if err := st.UpsertEventHubsNamespace("sub", "rg", "ns1", "eastus"); err != nil {
		t.Fatal(err)
	}
	nsKey := store.EventHubNamespaceKey("sub", "rg", "ns1")
	if err := st.CreateEventHub(nsKey, "hub1", 2); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()

	// Explicit partitions and invalid partition.
	raw1 := []byte{0x00, 0x53, 0x70}
	e1, err := st.EnqueueEventHubRaw(nsKey, "hub1", store.EventHubEnqueueOptions{Partition: "0", Body: []byte("p0-a"), RawMessage: raw1})
	if err != nil || e1.PartitionID != "0" || e1.SequenceNumber != 0 || e1.Offset != "0" || e1.ID == 0 || e1.InsertedAt == "" {
		t.Fatalf("enqueue p0-a %#v err=%v", e1, err)
	}
	e2, err := st.EnqueueEventHubRaw(nsKey, "hub1", store.EventHubEnqueueOptions{Partition: "0", Body: []byte("p0-b")})
	if err != nil || e2.SequenceNumber != 1 || e2.Offset != "1" {
		t.Fatalf("enqueue p0-b %#v err=%v", e2, err)
	}
	e3, err := st.EnqueueEventHubRaw(nsKey, "hub1", store.EventHubEnqueueOptions{Partition: "1", Body: []byte("p1-a")})
	if err != nil || e3.PartitionID != "1" || e3.SequenceNumber != 0 {
		t.Fatalf("enqueue p1-a %#v err=%v", e3, err)
	}
	if _, err := st.EnqueueEventHubRaw(nsKey, "hub1", store.EventHubEnqueueOptions{Partition: "9", Body: []byte("bad")}); err == nil {
		t.Fatal("expected invalid partition error")
	}
	if _, err := st.EnqueueEventHubRaw(nsKey, "hub1", store.EventHubEnqueueOptions{Partition: "x", Body: []byte("bad")}); err == nil {
		t.Fatal("expected non-numeric partition error")
	}
	// Partition-key hashing is deterministic and routes to one partition.
	keyed1, err := st.EnqueueEventHubRaw(nsKey, "hub1", store.EventHubEnqueueOptions{PartitionKey: "device-1", Body: []byte("keyed-1")})
	if err != nil {
		t.Fatal(err)
	}
	keyed2, err := st.EnqueueEventHubRaw(nsKey, "hub1", store.EventHubEnqueueOptions{PartitionKey: "device-1", Body: []byte("keyed-2")})
	if err != nil {
		t.Fatal(err)
	}
	if keyed1.PartitionID != keyed2.PartitionID || keyed2.SequenceNumber != keyed1.SequenceNumber+1 {
		t.Fatalf("keyed partition mismatch %#v %#v", keyed1, keyed2)
	}
	// No partition/key spreads by total count round-robin.
	r1, err := st.EnqueueEventHubRaw(nsKey, "hub1", store.EventHubEnqueueOptions{Body: []byte("rr-1")})
	if err != nil {
		t.Fatal(err)
	}
	r2, err := st.EnqueueEventHubRaw(nsKey, "hub1", store.EventHubEnqueueOptions{Body: []byte("rr-2")})
	if err != nil {
		t.Fatal(err)
	}
	if r1.PartitionID == r2.PartitionID {
		t.Fatalf("round-robin did not alternate: %#v %#v", r1, r2)
	}
	if count, err := st.EventHubMessageCount(nsKey, "hub1"); err != nil || count != 7 {
		t.Fatalf("message count %d err=%v", count, err)
	}
	if max0, err := st.EventHubMaxSequence(nsKey, "hub1", "0"); err != nil || max0 < 1 {
		t.Fatalf("max seq p0 %d err=%v", max0, err)
	}
	if maxEmpty, err := st.EventHubMaxSequence(nsKey, "hub1", "0"); err != nil {
		t.Fatal(err)
	} else if maxEmpty < 0 {
		t.Fatalf("max seq unexpectedly negative %d", maxEmpty)
	}

	// Stored reads are ordered and non-destructive with afterSeq/limit.
	p0, err := st.ListEventHubStoredMessages(nsKey, "hub1", "0", -1, 0)
	if err != nil || len(p0) < 2 || p0[0].SequenceNumber != 0 || p0[1].SequenceNumber != 1 || string(p0[0].Body) != "p0-a" || !bytes.Equal(p0[0].RawMessage, raw1) {
		t.Fatalf("stored p0 %#v err=%v", p0, err)
	}
	if p0[0].InsertedTime.IsZero() {
		t.Fatal("stored InsertedTime not parsed")
	}
	after, err := st.ListEventHubStoredMessages(nsKey, "hub1", "0", 0, 1)
	if err != nil || len(after) != 1 || after[0].SequenceNumber != 1 {
		t.Fatalf("stored after/limit %#v err=%v", after, err)
	}
	allStored, err := st.ListEventHubStoredMessages(nsKey, "hub1", "", -1, 0)
	if err != nil || len(allStored) != 7 {
		t.Fatalf("all stored len=%d err=%v", len(allStored), err)
	}
	if again, err := st.ListEventHubStoredMessages(nsKey, "hub1", "0", -1, 0); err != nil || len(again) != len(p0) {
		t.Fatalf("stored read not non-destructive len=%d err=%v", len(again), err)
	}

	// Legacy retained stream listing and multi-namespace helper.
	msgs, err := st.ListEventHubMessages(nsKey, "hub1", "0")
	if err != nil || len(msgs) != len(p0) || msgs[0].PartitionID != "0" || msgs[0].InsertedAt == "" {
		t.Fatalf("legacy list %#v err=%v", msgs, err)
	}
	msgsNS, err := st.ListEventHubMessagesForNamespaces([]string{nsKey, " "}, "hub1", "")
	if err != nil || len(msgsNS) != 7 {
		t.Fatalf("legacy list namespaces %d err=%v", len(msgsNS), err)
	}
	if empty, err := st.ListEventHubMessagesForNamespaces(nil, "hub1", ""); err != nil || len(empty) != 0 {
		t.Fatalf("empty legacy list %#v err=%v", empty, err)
	}

	// Partition stats.
	stats0, err := st.EventHubPartitionStats(nsKey, "hub1", "0")
	if err != nil || stats0.Empty || stats0.BeginningSequenceNumber != 0 || stats0.LastSequenceNumber != p0[len(p0)-1].SequenceNumber ||
		stats0.Count != int64(len(p0)) || stats0.LastEnqueuedOffset == "" || stats0.LastEnqueuedTime.IsZero() {
		t.Fatalf("stats0 %#v err=%v", stats0, err)
	}
	if err := st.CreateEventHub(nsKey, "emptyhub", 2); err != nil {
		t.Fatal(err)
	}
	statsEmpty, err := st.EventHubPartitionStats(nsKey, "emptyhub", "0")
	if err != nil || !statsEmpty.Empty || statsEmpty.Count != 0 || statsEmpty.LastEnqueuedOffset != "" {
		t.Fatalf("stats empty %#v err=%v", statsEmpty, err)
	}

	// Time cursor: far past includes everything (cursor -1), far future skips all (cursor max seq).
	if cur, err := st.EventHubStartCursorForTime(nsKey, "hub1", "0", now.Add(-time.Hour).UnixMilli(), false); err != nil || cur != -1 {
		t.Fatalf("time cursor past %d err=%v", cur, err)
	}
	if cur, err := st.EventHubStartCursorForTime(nsKey, "hub1", "0", now.Add(time.Hour).UnixMilli(), true); err != nil || cur != p0[len(p0)-1].SequenceNumber {
		t.Fatalf("time cursor future %d err=%v", cur, err)
	}
	if cur, err := st.EventHubStartCursorForTime(nsKey, "hub1", "0", now.UnixMilli(), true); err != nil || cur < -1 {
		t.Fatalf("time cursor inclusive now %d err=%v", cur, err)
	}

	// Captured events mirror enqueue and can be fetched by id/namespace.
	caps, err := st.ListEventHubCaptured(nsKey, "hub1")
	if err != nil || len(caps) != 7 || string(caps[0].Body) != "p0-a" {
		t.Fatalf("captured list %#v err=%v", caps, err)
	}
	capsNS, err := st.ListEventHubCapturedForNamespaces([]string{nsKey}, "hub1")
	if err != nil || len(capsNS) != 7 {
		t.Fatalf("captured namespaces %d err=%v", len(capsNS), err)
	}
	if none, err := st.ListEventHubCapturedForNamespaces([]string{""}, "hub1"); err != nil || len(none) != 0 {
		t.Fatalf("captured empty %#v err=%v", none, err)
	}
	one, ok, err := st.GetEventHubCaptured(nsKey, "hub1", caps[0].ID)
	if err != nil || !ok || string(one.Body) != "p0-a" {
		t.Fatalf("get captured %#v ok=%v err=%v", one, ok, err)
	}
	if one, ok, err := st.GetEventHubCapturedForNamespaces([]string{nsKey}, "hub1", caps[0].ID); err != nil || !ok || one.ID != caps[0].ID {
		t.Fatalf("get captured namespaces %#v ok=%v err=%v", one, ok, err)
	}
	if _, ok, err := st.GetEventHubCapturedForNamespaces([]string{""}, "hub1", caps[0].ID); err != nil || ok {
		t.Fatalf("get captured empty ok=%v err=%v", ok, err)
	}
	if _, ok, err := st.GetEventHubCaptured(nsKey, "hub1", 999999); err != nil || ok {
		t.Fatalf("get missing captured ok=%v err=%v", ok, err)
	}

	// Legacy enqueue helper and destructive dequeue helper on an isolated hub.
	if err := st.CreateEventHub(nsKey, "dqhub", 1); err != nil {
		t.Fatal(err)
	}
	if err := st.EnqueueEventHub(nsKey, "dqhub", "", []byte("dq-1")); err != nil {
		t.Fatal(err)
	}
	if err := st.EnqueueEventHub(nsKey, "dqhub", "0", []byte("dq-2")); err != nil {
		t.Fatal(err)
	}
	if body, ok, err := st.DequeueEventHub(nsKey, "dqhub", "0"); err != nil || !ok || string(body) != "dq-1" {
		t.Fatalf("dequeue first %q ok=%v err=%v", body, ok, err)
	}
	if body, ok, err := st.DequeueEventHub(nsKey, "dqhub", ""); err != nil || !ok || string(body) != "dq-2" {
		t.Fatalf("dequeue second %q ok=%v err=%v", body, ok, err)
	}
	if _, ok, err := st.DequeueEventHub(nsKey, "dqhub", "0"); err != nil || ok {
		t.Fatalf("dequeue empty ok=%v err=%v", ok, err)
	}

	// Deleting a hub removes its retained data and rules.
	if err := st.DeleteEventHub(nsKey, "hub1"); err != nil {
		t.Fatal(err)
	}
	if count, err := st.EventHubMessageCount(nsKey, "hub1"); err != nil || count != 0 {
		t.Fatalf("deleted hub messages %d err=%v", count, err)
	}
	if _, found, err := st.GetEventHubInfo(nsKey, "hub1"); err != nil || found {
		t.Fatalf("deleted hub still found=%v err=%v", found, err)
	}
}

func TestEventHubsStoreAuthorizationRulesAndNamespaceDelete(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if err := st.UpsertEventHubsNamespace("sub", "rg", "ns1", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEventHubsNamespace("sub", "rg", "ns2", "eastus"); err != nil {
		t.Fatal(err)
	}
	nsKey := store.EventHubNamespaceKey("sub", "rg", "ns1")
	if err := st.CreateEventHub(nsKey, "hub1", 2); err != nil {
		t.Fatal(err)
	}
	if err := st.EnqueueEventHub(nsKey, "hub1", "0", []byte("x")); err != nil {
		t.Fatal(err)
	}

	if _, err := st.ListEHNamespaceAuthRules("missing"); err == nil {
		t.Fatal("expected missing namespace root rule error")
	}
	rules, err := st.ListEHNamespaceAuthRules("ns1")
	if err != nil || len(rules) != 1 || rules[0].Name != store.RootEHAuthRuleName || rules[0].Rights == "" {
		t.Fatalf("namespace rules %#v err=%v", rules, err)
	}
	if root, ok, err := st.GetEHNamespaceAuthRule("ns1", store.RootEHAuthRuleName); err != nil || !ok || root.Keys.PrimaryKey == "" || root.Keys.SecondaryKey == "" {
		t.Fatalf("get root rule %#v ok=%v err=%v", root, ok, err)
	}
	if _, ok, err := st.GetEHNamespaceAuthRule("ns1", "missing"); err != nil || ok {
		t.Fatalf("missing namespace rule ok=%v err=%v", ok, err)
	}
	if _, err := st.UpsertEHNamespaceAuthRule("ns1", "", []string{"Send"}); err == nil {
		t.Fatal("expected empty rule name error")
	}
	if _, err := st.UpsertEHNamespaceAuthRule("ns1", "bad", nil); err == nil {
		t.Fatal("expected missing rights error")
	}
	rule, err := st.UpsertEHNamespaceAuthRule("ns1", "send-rule", []string{"Send"})
	if err != nil || rule.Name != "send-rule" || rule.Entity != "" || rule.Keys.PrimaryKey == "" {
		t.Fatalf("upsert send rule %#v err=%v", rule, err)
	}
	updated, err := st.UpsertEHNamespaceAuthRule("ns1", "send-rule", []string{"Listen", "Send"})
	if err != nil || updated.Keys.PrimaryKey != rule.Keys.PrimaryKey || updated.Rights != "Send,Listen" {
		t.Fatalf("upsert update preserve key %#v vs %#v err=%v", updated, rule, err)
	}
	rotated, err := st.RegenerateEHNamespaceAuthRuleKey("ns1", "send-rule", "PrimaryKey")
	if err != nil || rotated.Keys.PrimaryKey == rule.Keys.PrimaryKey || rotated.Keys.SecondaryKey != rule.Keys.SecondaryKey {
		t.Fatalf("rotate primary %#v err=%v", rotated, err)
	}
	rotated2, err := st.RegenerateEHNamespaceAuthRuleKey("ns1", "send-rule", "secondary")
	if err != nil || rotated2.Keys.SecondaryKey == rule.Keys.SecondaryKey {
		t.Fatalf("rotate secondary %#v err=%v", rotated2, err)
	}
	if _, err := st.RegenerateEHNamespaceAuthRuleKey("ns1", "send-rule", "bogus"); err == nil {
		t.Fatal("expected invalid key type error")
	}
	if _, err := st.RegenerateEHNamespaceAuthRuleKey("ns1", "missing", "primary"); err == nil {
		t.Fatal("expected missing rule rotate error")
	}
	rules, err = st.ListEHNamespaceAuthRules("ns1")
	if err != nil || len(rules) != 2 {
		t.Fatalf("namespace rules after upsert %#v err=%v", rules, err)
	}
	if ok, err := st.DeleteEHNamespaceAuthRule("ns1", "send-rule"); err != nil || !ok {
		t.Fatalf("delete ns rule %v %v", ok, err)
	}
	if ok, err := st.DeleteEHNamespaceAuthRule("ns1", "send-rule"); err != nil || ok {
		t.Fatalf("delete missing ns rule %v %v", ok, err)
	}

	// Hub-level rules.
	if _, err := st.UpsertEHHubAuthRule("ns1", "hub1", "", []string{"Listen"}); err == nil {
		t.Fatal("expected empty hub rule name error")
	}
	hubRule, err := st.UpsertEHHubAuthRule("ns1", "hub1", "hub-listen", []string{"Listen"})
	if err != nil || hubRule.Entity != "hub1" || hubRule.Keys.PrimaryKey == "" {
		t.Fatalf("upsert hub rule %#v err=%v", hubRule, err)
	}
	hubRule2, err := st.UpsertEHHubAuthRule("ns1", "hub1", "hub-listen", []string{"Listen", "Send"})
	if err != nil || hubRule2.Keys.PrimaryKey != hubRule.Keys.PrimaryKey {
		t.Fatalf("update hub rule %#v err=%v", hubRule2, err)
	}
	hubRules, err := st.ListEHHubAuthRules("ns1", "hub1")
	if err != nil || len(hubRules) != 1 || hubRules[0].Name != "hub-listen" {
		t.Fatalf("list hub rules %#v err=%v", hubRules, err)
	}
	if got, ok, err := st.GetEHHubAuthRule("ns1", "hub1", "hub-listen"); err != nil || !ok || got.Keys.PrimaryKey != hubRule.Keys.PrimaryKey {
		t.Fatalf("get hub rule %#v ok=%v err=%v", got, ok, err)
	}
	if _, ok, err := st.GetEHHubAuthRule("ns1", "hub1", "missing"); err != nil || ok {
		t.Fatalf("missing hub rule ok=%v err=%v", ok, err)
	}
	rotHub, err := st.RegenerateEHHubAuthRuleKey("ns1", "hub1", "hub-listen", "secondary")
	if err != nil || rotHub.Keys.SecondaryKey == hubRule.Keys.SecondaryKey {
		t.Fatalf("rotate hub rule %#v err=%v", rotHub, err)
	}
	if ok, err := st.DeleteEHHubAuthRule("ns1", "hub1", "hub-listen"); err != nil || !ok {
		t.Fatalf("delete hub rule %v %v", ok, err)
	}
	if ok, err := st.DeleteEHHubAuthRule("ns1", "hub1", "hub-listen"); err != nil || ok {
		t.Fatalf("delete missing hub rule %v %v", ok, err)
	}

	// Delete namespace cascades namespaces/hubs/messages/rules.
	if err := st.DeleteEventHubsNamespace("sub", "rg", "ns1"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.GetEventHubsNamespace("sub", "rg", "ns1"); err != nil || ok {
		t.Fatalf("namespace still present ok=%v err=%v", ok, err)
	}
	if count, err := st.EventHubMessageCount(nsKey, "hub1"); err != nil || count != 0 {
		t.Fatalf("cascade messages %d err=%v", count, err)
	}
	if _, found, err := st.GetEventHubInfo(nsKey, "hub1"); err != nil || found {
		t.Fatalf("hub still present found=%v err=%v", found, err)
	}
	if hubs, err := st.ListEventHubsInfo(nsKey); err != nil || len(hubs) != 0 {
		t.Fatalf("hubs after namespace delete %#v err=%v", hubs, err)
	}
	if names, err := st.ListEventHubsNamespaceNames(); err != nil || len(names) != 1 || names[0] != "ns2" {
		t.Fatalf("namespace names after delete %#v err=%v", names, err)
	}
}
