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
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/eventhubs"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func TestEventHubsHubMessagesAndGet(t *testing.T) {
	dir := t.TempDir()
	key, err := store.LoadOrCreateMasterKey(dir + "/master.key")
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir+"/data", key)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	h := &eventhubs.Handler{Store: st, Auth: &authn.Authenticator{RootClientID: "r", RootAccessToken: "tok"}}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	auth := func(r *http.Request) { r.Header.Set("Authorization", "Bearer tok") }

	ns := srv.URL + "/subscriptions/s/resourceGroups/rg/providers/Microsoft.EventHub/namespaces/ns1"
	req, _ := http.NewRequest(http.MethodPut, ns, strings.NewReader(`{"location":"eastus"}`))
	auth(req)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	get, _ := http.NewRequest(http.MethodGet, ns, nil)
	auth(get)
	gr, _ := http.DefaultClient.Do(get)
	gr.Body.Close()
	if gr.StatusCode != 200 {
		t.Fatalf("get ns %d", gr.StatusCode)
	}
	hub, _ := http.NewRequest(http.MethodPut, ns+"/eventhubs/hub1", strings.NewReader(`{}`))
	auth(hub)
	hr, _ := http.DefaultClient.Do(hub)
	hr.Body.Close()
	if hr.StatusCode != 200 {
		t.Fatalf("hub %d", hr.StatusCode)
	}
	cg, _ := http.NewRequest(http.MethodPut, ns+"/eventhubs/hub1/consumergroups/$Default", strings.NewReader(`{}`))
	auth(cg)
	cr, _ := http.DefaultClient.Do(cg)
	cr.Body.Close()
	if cr.StatusCode != 200 {
		t.Fatalf("cg %d", cr.StatusCode)
	}
	post, _ := http.NewRequest(http.MethodPost, srv.URL+"/eventhubs/ns1/hubs/hub1/messages?partition=0", strings.NewReader("eh-body"))
	auth(post)
	post.Header.Set("Content-Type", "application/json")
	pr, err := http.DefaultClient.Do(post)
	if err != nil {
		t.Fatal(err)
	}
	pr.Body.Close()
	if pr.StatusCode != http.StatusCreated {
		t.Fatalf("post %d", pr.StatusCode)
	}
	gm, _ := http.NewRequest(http.MethodGet, srv.URL+"/eventhubs/ns1/hubs/hub1/messages?partition=0", nil)
	auth(gm)
	gmr, err := http.DefaultClient.Do(gm)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(gmr.Body)
	gmr.Body.Close()
	if gmr.StatusCode != 200 {
		t.Fatalf("get msg %d %s", gmr.StatusCode, b)
	}
	var stream struct {
		Value []struct {
			ID           int64  `json:"id"`
			PartitionID  string `json:"partitionId"`
			EnqueuedTime string `json:"enqueuedTime"`
			Body         string `json:"body"`
		} `json:"value"`
	}
	if err := json.Unmarshal(b, &stream); err != nil {
		t.Fatalf("get msg JSON %v body=%s", err, b)
	}
	if len(stream.Value) != 1 || stream.Value[0].Body != "eh-body" || stream.Value[0].PartitionID != "0" ||
		stream.Value[0].ID <= 0 || stream.Value[0].EnqueuedTime == "" {
		t.Fatalf("stream %#v", stream)
	}
	// Stored raw message preserves the HTTP content type for SDK consumers.
	key2 := store.EventHubNamespaceKey("s", "rg", "ns1")
	msgs, err := st.ListEventHubStoredMessages(key2, "hub1", "0", -1, 10)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("stored msgs %#v err=%v", msgs, err)
	}
	again, _ := http.NewRequest(http.MethodGet, srv.URL+"/eventhubs/ns1/hubs/hub1/messages", nil)
	auth(again)
	er, _ := http.DefaultClient.Do(again)
	eb, _ := io.ReadAll(er.Body)
	er.Body.Close()
	if er.StatusCode != http.StatusOK || !strings.Contains(string(eb), "eh-body") {
		t.Fatalf("non-destructive reread %d %s", er.StatusCode, eb)
	}
	capReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/eventhubs/ns1/hubs/hub1/capturedEvents", nil)
	auth(capReq)
	capRes, err := http.DefaultClient.Do(capReq)
	if err != nil {
		t.Fatal(err)
	}
	defer capRes.Body.Close()
	if capRes.StatusCode != http.StatusOK {
		t.Fatalf("capture %d", capRes.StatusCode)
	}
	capBody, _ := io.ReadAll(capRes.Body)
	if !strings.Contains(string(capBody), "eh-body") {
		t.Fatalf("capture body %s", capBody)
	}
	one, _ := http.NewRequest(http.MethodGet, srv.URL+"/eventhubs/ns1/hubs/hub1/capturedEvents/1", nil)
	auth(one)
	oneRes, err := http.DefaultClient.Do(one)
	if err != nil {
		t.Fatal(err)
	}
	oneBody, _ := io.ReadAll(oneRes.Body)
	oneRes.Body.Close()
	if oneRes.StatusCode != http.StatusOK || !strings.Contains(string(oneBody), "eh-body") {
		t.Fatalf("capture get %d %s", oneRes.StatusCode, oneBody)
	}
	miss, _ := http.NewRequest(http.MethodGet, ns[:strings.LastIndex(ns, "/")]+"/missing", nil)
	auth(miss)
	mr, _ := http.DefaultClient.Do(miss)
	mr.Body.Close()
	if mr.StatusCode != http.StatusNotFound {
		t.Fatalf("missing %d", mr.StatusCode)
	}
}

type directoryTokens struct {
	id string
}

func (d directoryTokens) LookupAccessToken(string, time.Time) (string, bool, error) {
	if d.id == "" {
		return "", false, nil
	}
	return d.id, true, nil
}

func TestEventHubsLegacyRoutesRootOnly(t *testing.T) {
	st := openEHStore(t)
	if err := st.UpsertEventHubsNamespace("s", "rg", "ns1", "eastus"); err != nil {
		t.Fatal(err)
	}
	key := store.EventHubNamespaceKey("s", "rg", "ns1")
	if err := st.CreateEventHub(key, "hub1", 1); err != nil {
		t.Fatal(err)
	}
	h := &eventhubs.Handler{
		Store: st,
		Auth: &authn.Authenticator{
			RootClientID: "r", RootAccessToken: "tok",
			Tokens: directoryTokens{id: "lab-user"},
		},
		Authz: &authz.Evaluator{Assignments: st},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	nonRoot := func(method, path, body string) int {
		code, _ := ehDo(t, srv.Client(), method, srv.URL+path, "directory-token", body)
		return code
	}
	if code := nonRoot(http.MethodPost, "/eventhubs/ns1/hubs/hub1/messages", "nope"); code != http.StatusForbidden {
		t.Fatalf("non-root post %d", code)
	}
	if code := nonRoot(http.MethodGet, "/eventhubs/ns1/hubs/hub1/messages", ""); code != http.StatusForbidden {
		t.Fatalf("non-root get %d", code)
	}
	if code := nonRoot(http.MethodGet, "/eventhubs/ns1/hubs/hub1/capturedEvents", ""); code != http.StatusForbidden {
		t.Fatalf("non-root captured %d", code)
	}
	// Missing Bearer is 401.
	code, _ := ehDo(t, srv.Client(), http.MethodGet, srv.URL+"/eventhubs/ns1/hubs/hub1/messages", "", "")
	if code != http.StatusUnauthorized {
		t.Fatalf("missing bearer %d", code)
	}
	// Root legacy seed path still works.
	code, body := ehDo(t, srv.Client(), http.MethodPost, srv.URL+"/eventhubs/ns1/hubs/hub1/messages?partition=0", "tok", "root-seed")
	if code != http.StatusCreated {
		t.Fatalf("root post %d %s", code, body)
	}
	code, body = ehDo(t, srv.Client(), http.MethodGet, srv.URL+"/eventhubs/ns1/hubs/hub1/messages", "tok", "")
	if code != http.StatusOK || !strings.Contains(string(body), "root-seed") {
		t.Fatalf("root get %d %s", code, body)
	}
}

func TestEventHubsLegacyRoutesRejectDirectoryAndOpaqueBearers(t *testing.T) {
	st := openEHStore(t)
	if err := st.UpsertEventHubsNamespace("s", "rg", "ns1", "eastus"); err != nil {
		t.Fatal(err)
	}
	key := store.EventHubNamespaceKey("s", "rg", "ns1")
	if err := st.CreateEventHub(key, "hub1", 1); err != nil {
		t.Fatal(err)
	}
	h := &eventhubs.Handler{
		Store: st,
		Auth: &authn.Authenticator{
			RootClientID: "r", RootAccessToken: "tok",
			Tokens: directoryTokens{id: "lab-admin"},
		},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	for _, path := range []string{"/eventhubs/ns1/hubs/hub1/messages", "/eventhubs/ns1/hubs/hub1/capturedEvents"} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Authorization", "Bearer directory-token")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("%s directory bearer %d", path, res.StatusCode)
		}
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/eventhubs/ns1/hubs/hub1/capturedEvents", nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing bearer %d", res.StatusCode)
	}
}

func TestEventHubsCaptureNamespaceIsolationStore(t *testing.T) {
	st := openEHStore(t)
	if err := st.UpsertEventHubsNamespace("s", "rg-attacker", "shared", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertEventHubsNamespace("s", "rg-victim", "shared", "eastus"); err != nil {
		t.Fatal(err)
	}
	attackerKey := store.EventHubNamespaceKey("s", "rg-attacker", "shared")
	victimKey := store.EventHubNamespaceKey("s", "rg-victim", "shared")
	if err := st.CreateEventHub(attackerKey, "hub1", 2); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateEventHub(victimKey, "hub1", 2); err != nil {
		t.Fatal(err)
	}
	if err := st.EnqueueEventHub(victimKey, "hub1", "0", []byte("victim-secret")); err != nil {
		t.Fatal(err)
	}
	attacker, err := st.ListEventHubCapturedForNamespaces([]string{attackerKey}, "hub1")
	if err != nil || len(attacker) != 0 {
		t.Fatalf("attacker capture %#v err=%v", attacker, err)
	}
	victim, err := st.ListEventHubCapturedForNamespaces([]string{victimKey}, "hub1")
	if err != nil || len(victim) != 1 || string(victim[0].Body) != "victim-secret" {
		t.Fatalf("victim capture %#v err=%v", victim, err)
	}
	stream, err := st.ListEventHubMessagesForNamespaces([]string{attackerKey}, "hub1", "")
	if err != nil || len(stream) != 0 {
		t.Fatalf("attacker stream %#v err=%v", stream, err)
	}
}
