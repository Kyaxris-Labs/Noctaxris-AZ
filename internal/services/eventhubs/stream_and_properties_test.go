package eventhubs_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/eventhubs"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

type ehStreamItem struct {
	ID           int64  `json:"id"`
	PartitionID  string `json:"partitionId"`
	EnqueuedTime string `json:"enqueuedTime"`
	Body         string `json:"body"`
}

type ehStreamResponse struct {
	Value []ehStreamItem `json:"value"`
}

func openEHStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(dir + "/master.key")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir+"/data", key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func ehDo(t *testing.T, client *http.Client, method, url, token, body string) (int, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

func decodeEHStream(t *testing.T, body []byte) []ehStreamItem {
	t.Helper()
	var out ehStreamResponse
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("stream JSON %v body=%s", err, body)
	}
	return out.Value
}

func TestEventHubsNamespacePropertiesPersistence(t *testing.T) {
	st := openEHStore(t)
	h := &eventhubs.Handler{Store: st, Auth: &authn.Authenticator{RootClientID: "r", RootAccessToken: "tok"}}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := srv.Client()

	nsURL := srv.URL + "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns1"
	body := `{"location":"westus","sku":{"name":"Standard","tier":"Standard","capacity":1},"properties":{"disableLocalAuth":true,"retentionInDays":3}}`
	code, respBody := ehDo(t, client, http.MethodPut, nsURL, "tok", body)
	if code != http.StatusOK {
		t.Fatalf("put ns status=%d body=%s", code, respBody)
	}
	var putResp map[string]any
	if err := json.Unmarshal(respBody, &putResp); err != nil {
		t.Fatal(err)
	}
	props, _ := putResp["properties"].(map[string]any)
	if props["disableLocalAuth"] != true || props["retentionInDays"] != float64(3) {
		t.Fatalf("put properties %#v", props)
	}
	sku, _ := props["sku"].(map[string]any)
	if sku["name"] != "Standard" {
		t.Fatalf("put sku %#v", sku)
	}
	if props["provisioningState"] != "Succeeded" {
		t.Fatalf("put provisioningState %#v", props)
	}

	code, getBody := ehDo(t, client, http.MethodGet, nsURL, "tok", "")
	if code != http.StatusOK {
		t.Fatalf("get ns status=%d body=%s", code, getBody)
	}
	var getResp map[string]any
	if err := json.Unmarshal(getBody, &getResp); err != nil {
		t.Fatal(err)
	}
	if getResp["location"] != "westus" || getResp["name"] != "ns1" || getResp["type"] != "Microsoft.EventHub/namespaces" {
		t.Fatalf("get namespace %#v", getResp)
	}
	getProps, _ := getResp["properties"].(map[string]any)
	if getProps["disableLocalAuth"] != true || getProps["retentionInDays"] != float64(3) ||
		getProps["provisioningState"] != "Succeeded" {
		t.Fatalf("get properties %#v", getProps)
	}
	getSKU, _ := getProps["sku"].(map[string]any)
	if getSKU["name"] != "Standard" || getSKU["tier"] != "Standard" || getSKU["capacity"] != float64(1) {
		t.Fatalf("get sku %#v", getSKU)
	}

	update := `{"location":"eastus","properties":{"disableLocalAuth":false,"retentionInDays":7,"sku":{"name":"Premium","tier":"Premium","capacity":2}}}`
	code, respBody = ehDo(t, client, http.MethodPut, nsURL, "tok", update)
	if code != http.StatusOK {
		t.Fatalf("update ns status=%d body=%s", code, respBody)
	}
	_, getBody = ehDo(t, client, http.MethodGet, nsURL, "tok", "")
	_ = json.Unmarshal(getBody, &getResp)
	getProps, _ = getResp["properties"].(map[string]any)
	if getProps["disableLocalAuth"] != false || getProps["retentionInDays"] != float64(7) {
		t.Fatalf("updated properties %#v", getProps)
	}
	getSKU, _ = getProps["sku"].(map[string]any)
	if getSKU["name"] != "Premium" {
		t.Fatalf("updated sku %#v", getSKU)
	}

	location, propsJSON, ok, err := st.GetEventHubsNamespaceWithProperties("s", "rg", "ns1")
	if err != nil || !ok || location != "eastus" || !strings.Contains(propsJSON, `"disableLocalAuth":false`) {
		t.Fatalf("stored properties location=%q json=%s ok=%v err=%v", location, propsJSON, ok, err)
	}

	// PATCH merges properties instead of clearing unrelated settings.
	code, patchBody := ehDo(t, client, http.MethodPatch, nsURL, "tok", `{"properties":{"retentionInDays":5}}`)
	if code != http.StatusOK {
		t.Fatalf("patch ns status=%d body=%s", code, patchBody)
	}
	_, getBody = ehDo(t, client, http.MethodGet, nsURL, "tok", "")
	_ = json.Unmarshal(getBody, &getResp)
	getProps, _ = getResp["properties"].(map[string]any)
	if getProps["retentionInDays"] != float64(5) || getProps["disableLocalAuth"] != false {
		t.Fatalf("patched properties %#v", getProps)
	}
}

func TestEventHubsRetainedStreamNonDestructiveAndPartitionFilter(t *testing.T) {
	st := openEHStore(t)
	h := &eventhubs.Handler{Store: st, Auth: &authn.Authenticator{RootClientID: "r", RootAccessToken: "tok"}}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := srv.Client()

	nsURL := srv.URL + "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns1"
	if code, body := ehDo(t, client, http.MethodPut, nsURL, "tok", `{"location":"eastus"}`); code != http.StatusOK {
		t.Fatalf("put ns %d %s", code, body)
	}
	if code, body := ehDo(t, client, http.MethodPut, nsURL+"/eventhubs/hub1", "tok", `{}`); code != http.StatusOK {
		t.Fatalf("put hub %d %s", code, body)
	}

	post := func(partition, payload string) {
		t.Helper()
		code, body := ehDo(t, client, http.MethodPost,
			srv.URL+"/eventhubs/ns1/hubs/hub1/messages?partition="+partition, "tok", payload)
		if code != http.StatusCreated {
			t.Fatalf("post %s %d %s", payload, code, body)
		}
	}
	post("0", "first")
	post("1", "second")
	post("0", "third")

	messagesURL := srv.URL + "/eventhubs/ns1/hubs/hub1/messages"
	code, body := ehDo(t, client, http.MethodGet, messagesURL, "tok", "")
	if code != http.StatusOK {
		t.Fatalf("get messages %d %s", code, body)
	}
	firstRead := decodeEHStream(t, body)
	if len(firstRead) != 3 {
		t.Fatalf("want 3 retained events, got %#v", firstRead)
	}
	wantBodies := []string{"first", "second", "third"}
	wantParts := []string{"0", "1", "0"}
	seenIDs := map[int64]bool{}
	for i, item := range firstRead {
		if item.Body != wantBodies[i] || item.PartitionID != wantParts[i] || item.ID <= 0 || item.EnqueuedTime == "" {
			t.Fatalf("item %d %#v", i, item)
		}
		if seenIDs[item.ID] {
			t.Fatalf("duplicate id %#v", firstRead)
		}
		seenIDs[item.ID] = true
	}

	for i := 0; i < 2; i++ {
		code, againBody := ehDo(t, client, http.MethodGet, messagesURL, "tok", "")
		if code != http.StatusOK {
			t.Fatalf("reread %d status=%d %s", i, code, againBody)
		}
		again := decodeEHStream(t, againBody)
		if len(again) != 3 {
			t.Fatalf("reread %d lost events: %#v", i, again)
		}
		for j, item := range again {
			if item.ID != firstRead[j].ID || item.Body != firstRead[j].Body {
				t.Fatalf("reread %d changed item %d: %#v vs %#v", i, j, item, firstRead[j])
			}
		}
	}

	code, body = ehDo(t, client, http.MethodGet, messagesURL+"?partition=1", "tok", "")
	if code != http.StatusOK {
		t.Fatalf("partition filter %d %s", code, body)
	}
	part1 := decodeEHStream(t, body)
	if len(part1) != 1 || part1[0].Body != "second" || part1[0].PartitionID != "1" {
		t.Fatalf("partition filter result %#v", part1)
	}

	code, body = ehDo(t, client, http.MethodGet, messagesURL+"?partition=0", "tok", "")
	if code != http.StatusOK {
		t.Fatalf("partition 0 filter %d %s", code, body)
	}
	part0 := decodeEHStream(t, body)
	if len(part0) != 2 || part0[0].Body != "first" || part0[1].Body != "third" {
		t.Fatalf("partition 0 result %#v", part0)
	}

	capturedURL := srv.URL + "/eventhubs/ns1/hubs/hub1/capturedEvents"
	code, body = ehDo(t, client, http.MethodGet, capturedURL, "tok", "")
	if code != http.StatusOK {
		t.Fatalf("capturedEvents %d %s", code, body)
	}
	captured := decodeEHStream(t, body)
	if len(captured) != 3 {
		t.Fatalf("capturedEvents list %#v", captured)
	}
	code, body = ehDo(t, client, http.MethodGet, capturedURL, "tok", "")
	if code != http.StatusOK || len(decodeEHStream(t, body)) != 3 {
		t.Fatalf("capturedEvents reread %d %s", code, body)
	}
	code, body = ehDo(t, client, http.MethodGet, capturedURL+"?partition=1", "tok", "")
	if code != http.StatusOK {
		t.Fatalf("capturedEvents partition %d %s", code, body)
	}
	if got := decodeEHStream(t, body); len(got) != 1 || got[0].Body != "second" {
		t.Fatalf("capturedEvents partition result %#v", got)
	}

	post("0", "fourth")
	code, body = ehDo(t, client, http.MethodGet, messagesURL, "tok", "")
	if code != http.StatusOK || len(decodeEHStream(t, body)) != 4 {
		t.Fatalf("after fourth post %d %s", code, body)
	}
}

func TestEventHubsStoreSequencesOffsetsAndStats(t *testing.T) {
	st := openEHStore(t)
	if err := st.UpsertEventHubsNamespace("s", "rg", "ns1", "eastus"); err != nil {
		t.Fatal(err)
	}
	key := store.EventHubNamespaceKey("s", "rg", "ns1")
	if err := st.CreateEventHub(key, "hub1", 3); err != nil {
		t.Fatal(err)
	}
	// Partition 0 two events, partition 1 one event; sequences are per partition.
	e0, err := st.EnqueueEventHubRaw(key, "hub1", store.EventHubEnqueueOptions{Partition: "0", Body: []byte("a")})
	if err != nil || e0.SequenceNumber != 0 || e0.Offset != "0" || e0.PartitionID != "0" {
		t.Fatalf("e0 %#v err=%v", e0, err)
	}
	e1, err := st.EnqueueEventHubRaw(key, "hub1", store.EventHubEnqueueOptions{Partition: "0", Body: []byte("b")})
	if err != nil || e1.SequenceNumber != 1 || e1.Offset != "1" {
		t.Fatalf("e1 %#v err=%v", e1, err)
	}
	// Partition key hashes deterministically to one partition.
	pk1, err := st.EnqueueEventHubRaw(key, "hub1", store.EventHubEnqueueOptions{PartitionKey: "device-1", Body: []byte("keyed")})
	if err != nil || pk1.PartitionID == "" {
		t.Fatalf("pk1 %#v err=%v", pk1, err)
	}
	pk2, err := st.EnqueueEventHubRaw(key, "hub1", store.EventHubEnqueueOptions{PartitionKey: "device-1", Body: []byte("keyed2")})
	if err != nil || pk2.PartitionID != pk1.PartitionID {
		t.Fatalf("keyed partitions differ: %#v vs %#v", pk1, pk2)
	}
	// Round-robin without partition/key eventually touches multiple partitions.
	seen := map[string]bool{}
	for i := 0; i < 3; i++ {
		enq, err := st.EnqueueEventHubRaw(key, "hub1", store.EventHubEnqueueOptions{Body: []byte("rr")})
		if err != nil {
			t.Fatal(err)
		}
		seen[enq.PartitionID] = true
	}
	if len(seen) < 2 {
		t.Fatalf("round-robin did not spread: %#v", seen)
	}
	msgs, err := st.ListEventHubStoredMessages(key, "hub1", "0", -1, 10)
	if err != nil || len(msgs) < 2 || msgs[0].SequenceNumber != 0 || msgs[1].SequenceNumber != 1 {
		t.Fatalf("stored msgs %#v err=%v", msgs, err)
	}
	after, err := st.ListEventHubStoredMessages(key, "hub1", "0", 0, 10)
	if err != nil || len(after) == 0 || after[0].SequenceNumber != 1 {
		t.Fatalf("after seq 0 %#v err=%v", after, err)
	}
	stats, err := st.EventHubPartitionStats(key, "hub1", "0")
	if err != nil || stats.Empty || stats.BeginningSequenceNumber != 0 || stats.LastSequenceNumber < 1 || stats.LastEnqueuedOffset == "" || stats.LastEnqueuedTime.IsZero() {
		t.Fatalf("stats %#v err=%v", stats, err)
	}
	if err := st.CreateEventHub(key, "emptyhub", 2); err != nil {
		t.Fatal(err)
	}
	empty, err := st.EventHubPartitionStats(key, "emptyhub", "1")
	if err != nil || !empty.Empty || empty.LastSequenceNumber != 0 {
		t.Fatalf("empty stats %#v err=%v", empty, err)
	}
	maxSeq, err := st.EventHubMaxSequence(key, "emptyhub", "1")
	if err != nil || maxSeq != -1 {
		t.Fatalf("max empty seq %d err=%v", maxSeq, err)
	}
	cursor, err := st.EventHubStartCursorForTime(key, "hub1", "0", time.Now().Add(time.Hour).UnixMilli(), true)
	if err != nil {
		t.Fatal(err)
	}
	if cursor != stats.LastSequenceNumber {
		t.Fatalf("time cursor %d want %d", cursor, stats.LastSequenceNumber)
	}
	if _, err := st.EnqueueEventHubRaw(key, "hub1", store.EventHubEnqueueOptions{Partition: "9", Body: []byte("bad")}); err == nil {
		t.Fatal("out of range partition should fail")
	}
	raw, err := json.Marshal(map[string]any{"ok": true})
	if err != nil {
		t.Fatal(err)
	}
	withRaw, err := st.EnqueueEventHubRaw(key, "hub1", store.EventHubEnqueueOptions{Partition: "1", Body: raw, RawMessage: []byte("raw-bytes")})
	if err != nil || withRaw.PartitionID != "1" || withRaw.SequenceNumber < 0 {
		t.Fatalf("raw enqueue %#v err=%v", withRaw, err)
	}
	msgsP1, err := st.ListEventHubStoredMessages(key, "hub1", "1", -1, 50)
	if err != nil {
		t.Fatal(err)
	}
	foundRaw := false
	for _, m := range msgsP1 {
		if string(m.RawMessage) == "raw-bytes" && m.SequenceNumber == withRaw.SequenceNumber {
			foundRaw = true
		}
	}
	if !foundRaw {
		t.Fatalf("p1 stored %#v err=%v", msgsP1, err)
	}
}
