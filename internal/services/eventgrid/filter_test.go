package eventgrid_test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/eventgrid"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

type recordedHook struct {
	url   string
	mu    sync.Mutex
	posts [][]byte
}

func newRecordedHook(t *testing.T) *recordedHook {
	t.Helper()
	h := &recordedHook{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var events []map[string]any
		_ = json.Unmarshal(raw, &events)
		if len(events) > 0 {
			if et, _ := events[0]["eventType"].(string); et == "Microsoft.EventGrid.SubscriptionValidationEvent" {
				data, _ := events[0]["data"].(map[string]any)
				code, _ := data["validationCode"].(string)
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]string{"validationResponse": code})
				return
			}
		}
		h.mu.Lock()
		h.posts = append(h.posts, append([]byte(nil), raw...))
		h.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	h.url = srv.URL
	return h
}

func (h *recordedHook) bodies() [][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([][]byte, len(h.posts))
	for i, body := range h.posts {
		out[i] = append([]byte(nil), body...)
	}
	return out
}

func newTopicFixture(t *testing.T, topic string) (*httptest.Server, *store.Store, string) {
	t.Helper()
	st := openStore(t)
	t.Cleanup(func() { _ = st.Close() })
	h := &eventgrid.Handler{
		Store: st,
		Auth:  &authn.Authenticator{RootClientID: "root", RootAccessToken: "tok"},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	topicURL := srv.URL + "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.EventGrid/topics/" + topic
	req, err := http.NewRequest(http.MethodPut, topicURL, strings.NewReader(`{"location":"eastus"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK && res.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(res.Body)
		t.Fatalf("put topic %d: %s", res.StatusCode, b)
	}
	return srv, st, topicURL
}

func putEventSubscriptionResult(t *testing.T, topicURL, name, hookURL string, filter any, includeFilter bool) (int, []byte) {
	t.Helper()
	props := map[string]any{
		"destination": map[string]any{
			"endpointType": "WebHook",
			"properties":   map[string]any{"endpointUrl": hookURL},
		},
	}
	if includeFilter {
		props["filter"] = filter
	}
	raw, err := json.Marshal(map[string]any{"properties": props})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPut, topicURL+"/providers/Microsoft.EventGrid/eventSubscriptions/"+name, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, b
}

func putEventSubscription(t *testing.T, topicURL, name, hookURL string, filter any, includeFilter bool) {
	t.Helper()
	code, b := putEventSubscriptionResult(t, topicURL, name, hookURL, filter, includeFilter)
	if code != http.StatusOK && code != http.StatusCreated {
		t.Fatalf("put subscription %s: %d %s", name, code, b)
	}
}

func publishTopic(t *testing.T, srv *httptest.Server, topic, body string) (int, bool) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/eventgrid/"+topic+"/api/events", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer tok")
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out struct {
		Delivered bool `json:"delivered"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil && res.StatusCode == http.StatusOK {
		t.Fatal(err)
	}
	return res.StatusCode, out.Delivered
}

func eventTypesOf(t *testing.T, body []byte) []string {
	t.Helper()
	var events []map[string]any
	if err := json.Unmarshal(body, &events); err != nil {
		t.Fatalf("delivery %s: %v", body, err)
	}
	types := make([]string, 0, len(events))
	for _, ev := range events {
		et, _ := ev["eventType"].(string)
		types = append(types, et)
	}
	return types
}

func storedFilter(t *testing.T, st *store.Store, topic string) string {
	t.Helper()
	subs, err := st.ListEventGridSubscriptions(topic)
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 1 {
		t.Fatalf("subscriptions %d", len(subs))
	}
	return subs[0].FilterJSON
}

func TestEventGridIncludedEventTypesFiltersDelivery(t *testing.T) {
	const topic = "eg-types"
	srv, st, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	putEventSubscription(t, topicURL, "created-only", hook.url, map[string]any{
		"includedEventTypes": []string{"Sample.Created"},
	}, true)
	if got := storedFilter(t, st, topic); !strings.Contains(got, `"Sample.Created"`) {
		t.Fatalf("filter_json %s", got)
	}

	code, delivered := publishTopic(t, srv, topic, `[{"id":"1","eventType":"Sample.Created"}]`)
	if code != http.StatusOK || !delivered {
		t.Fatalf("Sample.Created publish status %d delivered %v", code, delivered)
	}
	if got := hook.bodies(); len(got) != 1 || len(eventTypesOf(t, got[0])) != 1 || eventTypesOf(t, got[0])[0] != "Sample.Created" {
		t.Fatalf("Sample.Created delivery %#v", got)
	}

	code, delivered = publishTopic(t, srv, topic, `[{"id":"2","eventType":"Sample.Status"}]`)
	if code != http.StatusOK || delivered {
		t.Fatalf("Sample.Status publish status %d delivered %v", code, delivered)
	}
	if len(hook.bodies()) != 1 {
		t.Fatal("Sample.Status was delivered")
	}

	code, delivered = publishTopic(t, srv, topic, `[{"id":"3","eventType":"Sample.Create"}]`)
	if code != http.StatusOK || delivered {
		t.Fatalf("Sample.Create publish status %d delivered %v", code, delivered)
	}
	if len(hook.bodies()) != 1 {
		t.Fatal("Sample.Create was delivered")
	}

	code, delivered = publishTopic(t, srv, topic, `[{"id":"4","eventType":"Sample.Created"},{"id":"5","eventType":"Sample.Status"}]`)
	if code != http.StatusOK || !delivered {
		t.Fatalf("mixed publish status %d delivered %v", code, delivered)
	}
	bodies := hook.bodies()
	if len(bodies) != 2 {
		t.Fatalf("mixed deliveries %d", len(bodies))
	}
	var posted []map[string]any
	if err := json.Unmarshal(bodies[1], &posted); err != nil {
		t.Fatal(err)
	}
	if len(posted) != 1 || posted[0]["eventType"] != "Sample.Created" || posted[0]["id"] != "4" {
		t.Fatalf("mixed body %s", bodies[1])
	}
}

func TestEventGridEmptyFilterReceivesEveryEvent(t *testing.T) {
	const topic = "eg-empty"
	srv, st, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	putEventSubscription(t, topicURL, "unfiltered", hook.url, map[string]any{}, true)
	if got := storedFilter(t, st, topic); got != "{}" {
		t.Fatalf("filter_json %q", got)
	}

	for _, body := range []string{
		`[{"id":"1","eventType":"Sample.Created"}]`,
		`[{"id":"2","eventType":"Sample.Status"}]`,
	} {
		code, delivered := publishTopic(t, srv, topic, body)
		if code != http.StatusOK || !delivered {
			t.Fatalf("publish %s status %d delivered %v", body, code, delivered)
		}
	}
	bodies := hook.bodies()
	if len(bodies) != 2 {
		t.Fatalf("deliveries %d", len(bodies))
	}
	if types := eventTypesOf(t, bodies[0]); len(types) != 1 || types[0] != "Sample.Created" {
		t.Fatalf("first %s", bodies[0])
	}
	if types := eventTypesOf(t, bodies[1]); len(types) != 1 || types[0] != "Sample.Status" {
		t.Fatalf("second %s", bodies[1])
	}

	rawObj := `{"id":"obj","eventType":"Sample.Status"}`
	code, delivered := publishTopic(t, srv, topic, rawObj)
	if code != http.StatusOK || !delivered {
		t.Fatalf("non-array publish status %d delivered %v", code, delivered)
	}
	bodies = hook.bodies()
	if len(bodies) != 3 || string(bodies[2]) != rawObj {
		t.Fatalf("raw delivery %#v", bodies)
	}
}

func TestEventGridAbsentFilterStoresEmptyObject(t *testing.T) {
	const topic = "eg-absent"
	srv, st, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	putEventSubscription(t, topicURL, "absent", hook.url, nil, false)
	if got := storedFilter(t, st, topic); got != "{}" {
		t.Fatalf("filter_json %q", got)
	}
	code, delivered := publishTopic(t, srv, topic, `[{"id":"1","eventType":"Sample.Status"}]`)
	if code != http.StatusOK || !delivered {
		t.Fatalf("status %d delivered %v", code, delivered)
	}
	if bodies := hook.bodies(); len(bodies) != 1 {
		t.Fatalf("deliveries %d", len(bodies))
	}
}

func TestEventGridIncludedEventTypesAllReceivesEveryEvent(t *testing.T) {
	const topic = "eg-all"
	srv, _, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	putEventSubscription(t, topicURL, "all-types", hook.url, map[string]any{
		"includedEventTypes": []string{"All"},
	}, true)

	body := `[{"id":"1","eventType":"Sample.Created"},{"id":"2","eventType":"Sample.Status"}]`
	code, delivered := publishTopic(t, srv, topic, body)
	if code != http.StatusOK || !delivered {
		t.Fatalf("publish status %d delivered %v", code, delivered)
	}
	bodies := hook.bodies()
	if len(bodies) != 1 {
		t.Fatalf("deliveries %d", len(bodies))
	}
	types := eventTypesOf(t, bodies[0])
	if len(types) != 2 || types[0] != "Sample.Created" || types[1] != "Sample.Status" {
		t.Fatalf("body %s", bodies[0])
	}
}

func TestEventGridRestrictiveFilterSkipsNonArray(t *testing.T) {
	const topic = "eg-nonarray"
	srv, _, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	putEventSubscription(t, topicURL, "created-only", hook.url, map[string]any{
		"includedEventTypes": []string{"Sample.Created"},
	}, true)
	code, delivered := publishTopic(t, srv, topic, `{"id":"1","eventType":"Sample.Created"}`)
	if code != http.StatusOK || delivered {
		t.Fatalf("status %d delivered %v", code, delivered)
	}
	if len(hook.bodies()) != 0 {
		t.Fatal("non-array body was delivered")
	}
}

func TestEventGridSubjectPrefixMissDoesNotDeliver(t *testing.T) {
	const topic = "eg-prefix"
	srv, st, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	putEventSubscription(t, topicURL, "prefix", hook.url, map[string]any{
		"subjectBeginsWith": "/keep/",
	}, true)
	if got := storedFilter(t, st, topic); !strings.Contains(got, `"subjectBeginsWith":"/keep/"`) {
		t.Fatalf("filter_json %s", got)
	}

	misses := []string{
		`[{"id":"1","eventType":"Sample.Created","subject":"/drop/file"}]`,
		`[{"id":"2","eventType":"Sample.Created"}]`,
		`{"id":"3","eventType":"Sample.Created","subject":"/keep/file"}`,
	}
	for _, body := range misses {
		code, delivered := publishTopic(t, srv, topic, body)
		if code != http.StatusOK || delivered {
			t.Fatalf("publish %s status %d delivered %v", body, code, delivered)
		}
	}
	if len(hook.bodies()) != 0 {
		t.Fatal("prefix miss was delivered")
	}

	code, delivered := publishTopic(t, srv, topic, `[{"id":"4","eventType":"Sample.Other","subject":"/keep/file"}]`)
	if code != http.StatusOK || !delivered {
		t.Fatalf("prefix hit status %d delivered %v", code, delivered)
	}
	bodies := hook.bodies()
	if len(bodies) != 1 {
		t.Fatalf("deliveries %d", len(bodies))
	}
	var posted []map[string]any
	if err := json.Unmarshal(bodies[0], &posted); err != nil {
		t.Fatal(err)
	}
	if len(posted) != 1 || posted[0]["subject"] != "/keep/file" || posted[0]["id"] != "4" {
		t.Fatalf("body %s", bodies[0])
	}
}

func TestEventGridSubjectSuffixMatchDelivers(t *testing.T) {
	const topic = "eg-suffix"
	srv, _, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	putEventSubscription(t, topicURL, "suffix", hook.url, map[string]any{
		"subjectEndsWith": ".jpg",
	}, true)

	code, delivered := publishTopic(t, srv, topic, `[{"id":"1","eventType":"Sample.Created","subject":"notes.txt"},{"id":"2","eventType":"Sample.Created","subject":"dir/pic.jpg"}]`)
	if code != http.StatusOK || !delivered {
		t.Fatalf("status %d delivered %v", code, delivered)
	}
	bodies := hook.bodies()
	if len(bodies) != 1 {
		t.Fatalf("deliveries %d", len(bodies))
	}
	var posted []map[string]any
	if err := json.Unmarshal(bodies[0], &posted); err != nil {
		t.Fatal(err)
	}
	if len(posted) != 1 || posted[0]["id"] != "2" || posted[0]["subject"] != "dir/pic.jpg" {
		t.Fatalf("body %s", bodies[0])
	}
}

func TestEventGridSubjectMatchIsCaseInsensitiveByDefault(t *testing.T) {
	const topic = "eg-subject-fold"
	srv, _, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	putEventSubscription(t, topicURL, "fold", hook.url, map[string]any{
		"subjectBeginsWith": "/Images/",
		"subjectEndsWith":   ".JPEG",
	}, true)

	code, delivered := publishTopic(t, srv, topic, `[{"id":"1","eventType":"Sample.Created","subject":"/images/cat.jpeg"}]`)
	if code != http.StatusOK || !delivered {
		t.Fatalf("folded status %d delivered %v", code, delivered)
	}
	if bodies := hook.bodies(); len(bodies) != 1 || !strings.Contains(string(bodies[0]), "/images/cat.jpeg") {
		t.Fatalf("folded delivery %#v", bodies)
	}

	code, delivered = publishTopic(t, srv, topic, `[{"id":"2","eventType":"Sample.Created","subject":"/video/cat.jpeg"}]`)
	if code != http.StatusOK || delivered {
		t.Fatalf("other prefix status %d delivered %v", code, delivered)
	}
	if len(hook.bodies()) != 1 {
		t.Fatal("non-matching subject was delivered")
	}
}

func TestEventGridSubjectCaseSensitiveRejectsDifferentCase(t *testing.T) {
	const topic = "eg-subject-case"
	srv, _, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	putEventSubscription(t, topicURL, "sensitive", hook.url, map[string]any{
		"subjectBeginsWith":      "/Images/",
		"isSubjectCaseSensitive": true,
	}, true)

	code, delivered := publishTopic(t, srv, topic, `[{"id":"1","eventType":"Sample.Created","subject":"/images/cat.jpeg"}]`)
	if code != http.StatusOK || delivered {
		t.Fatalf("different case status %d delivered %v", code, delivered)
	}
	if len(hook.bodies()) != 0 {
		t.Fatal("different case was delivered")
	}

	code, delivered = publishTopic(t, srv, topic, `[{"id":"2","eventType":"Sample.Created","subject":"/Images/cat.jpeg"}]`)
	if code != http.StatusOK || !delivered {
		t.Fatalf("same case status %d delivered %v", code, delivered)
	}
	bodies := hook.bodies()
	if len(bodies) != 1 || !strings.Contains(string(bodies[0]), "/Images/cat.jpeg") {
		t.Fatalf("same case delivery %#v", bodies)
	}
}

func TestEventGridSubjectAndTypeFilter(t *testing.T) {
	const topic = "eg-subject-type"
	srv, _, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	putEventSubscription(t, topicURL, "both", hook.url, map[string]any{
		"includedEventTypes": []string{"Sample.Created"},
		"subjectEndsWith":    ".jpg",
	}, true)

	for _, body := range []string{
		`[{"id":"1","eventType":"Sample.Created","subject":"notes.txt"}]`,
		`[{"id":"2","eventType":"Sample.Other","subject":"a.jpg"}]`,
	} {
		code, delivered := publishTopic(t, srv, topic, body)
		if code != http.StatusOK || delivered {
			t.Fatalf("publish %s status %d delivered %v", body, code, delivered)
		}
	}
	if len(hook.bodies()) != 0 {
		t.Fatal("partial match was delivered")
	}

	code, delivered := publishTopic(t, srv, topic, `[{"id":"3","eventType":"Sample.Created","subject":"a.jpg"}]`)
	if code != http.StatusOK || !delivered {
		t.Fatalf("both match status %d delivered %v", code, delivered)
	}
	if bodies := hook.bodies(); len(bodies) != 1 {
		t.Fatalf("deliveries %d", len(bodies))
	}
}

func TestEventGridAdvancedFiltersRejected(t *testing.T) {
	const topic = "eg-advanced"
	srv, st, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	putEventSubscription(t, topicURL, "empty-advanced", hook.url, map[string]any{
		"advancedFilters":    []any{},
		"includedEventTypes": []string{"Sample.Created"},
	}, true)

	code, body := putEventSubscriptionResult(t, topicURL, "advanced", hook.url, map[string]any{
		"advancedFilters": []any{
			map[string]any{"operatorType": "StringContains", "key": "data", "values": []string{"x"}},
		},
	}, true)
	if code != http.StatusBadRequest || !strings.Contains(string(body), "advancedFilters") {
		t.Fatalf("create status %d %s", code, body)
	}
	code, body = putEventSubscriptionResult(t, topicURL, "empty-advanced", hook.url, map[string]any{
		"advancedFilters": []any{
			map[string]any{"operatorType": "NumberGreaterThan", "key": "data", "value": 1},
		},
	}, true)
	if code != http.StatusBadRequest || !strings.Contains(string(body), "advancedFilters") {
		t.Fatalf("update status %d %s", code, body)
	}

	subs, err := st.ListEventGridSubscriptions(topic)
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 1 || subs[0].Name != "empty-advanced" || !strings.Contains(subs[0].FilterJSON, `"Sample.Created"`) {
		t.Fatalf("stored %#v", subs)
	}

	code, delivered := publishTopic(t, srv, topic, `[{"id":"1","eventType":"Sample.Status"}]`)
	if code != http.StatusOK || delivered {
		t.Fatalf("other type status %d delivered %v", code, delivered)
	}
	code, delivered = publishTopic(t, srv, topic, `[{"id":"2","eventType":"Sample.Created"}]`)
	if code != http.StatusOK || !delivered {
		t.Fatalf("created status %d delivered %v", code, delivered)
	}
	if len(hook.bodies()) != 1 {
		t.Fatalf("deliveries %d", len(hook.bodies()))
	}
}

func TestEventGridInvalidFilterRejected(t *testing.T) {
	const topic = "eg-bad-filter"
	srv, st, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	putEventSubscription(t, topicURL, "keep", hook.url, map[string]any{
		"includedEventTypes": []string{"Sample.Created"},
	}, true)

	invalid := []any{
		nil,
		[]any{},
		"not-an-object",
		1,
		true,
		map[string]any{"includedEventTypes": "All"},
		map[string]any{"includedEventTypes": []any{"Sample.Created", nil}},
		map[string]any{"subjectBeginsWith": 1},
		map[string]any{"isSubjectCaseSensitive": "true"},
	}
	for _, filter := range invalid {
		code, body := putEventSubscriptionResult(t, topicURL, "bad", hook.url, filter, true)
		if code != http.StatusBadRequest {
			t.Fatalf("filter %#v status %d %s", filter, code, body)
		}
	}
	code, body := putEventSubscriptionResult(t, topicURL, "keep", hook.url, []any{}, true)
	if code != http.StatusBadRequest {
		t.Fatalf("update status %d %s", code, body)
	}

	subs, err := st.ListEventGridSubscriptions(topic)
	if err != nil {
		t.Fatal(err)
	}
	if len(subs) != 1 || !strings.Contains(subs[0].FilterJSON, `"Sample.Created"`) {
		t.Fatalf("stored %#v", subs)
	}

	code, delivered := publishTopic(t, srv, topic, `[{"id":"1","eventType":"Sample.Status"}]`)
	if code != http.StatusOK || delivered {
		t.Fatalf("status %d delivered %v", code, delivered)
	}
	if len(hook.bodies()) != 0 {
		t.Fatal("invalid filter delivered")
	}
}

func TestEventGridUnparsedFilterDoesNotDeliver(t *testing.T) {
	const topic = "eg-unparsed"
	srv, st, _ := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	if err := st.UpsertEventGridSubscription(topic, "broken-json", hook.url, `{`); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEventGridSubscription(topic, "advanced", hook.url, `{"advancedFilters":[{}]}`); err != nil {
		t.Fatal(err)
	}
	code, delivered := publishTopic(t, srv, topic, `[{"id":"1","eventType":"Sample.Created","subject":"/keep/file"}]`)
	if code != http.StatusOK || delivered {
		t.Fatalf("status %d delivered %v", code, delivered)
	}
	if len(hook.bodies()) != 0 {
		t.Fatal("unparsed filter delivered")
	}
}
