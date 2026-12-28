package eventgrid_test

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
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/eventgrid"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func eventGridServer(t *testing.T, st *store.Store) *httptest.Server {
	t.Helper()
	h := &eventgrid.Handler{
		Store: st,
		Auth:  &authn.Authenticator{RootClientID: "root", RootAccessToken: "tok", Tokens: st},
		Authz: &authz.Evaluator{Assignments: st},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func eventGridDo(t *testing.T, method, url, token, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, url, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res.StatusCode, raw
}

func mintEventGridToken(t *testing.T, st *store.Store, principalID, aud string) string {
	t.Helper()
	kid, priv, err := st.EnsureEntraSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().UTC().Add(time.Hour)
	token, err := authn.EncodeRS256JWT(priv, kid, map[string]any{
		"aud": aud,
		"sub": principalID,
		"oid": principalID,
		"exp": exp.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutAccessToken(authn.HashToken(token), principalID, exp); err != nil {
		t.Fatal(err)
	}
	return token
}

func putTopicRoot(t *testing.T, srv *httptest.Server, path, body string) map[string]any {
	t.Helper()
	code, raw := eventGridDo(t, http.MethodPut, srv.URL+path+"?api-version=2022-06-15", "tok", body)
	if code != http.StatusCreated && code != http.StatusOK {
		t.Fatalf("put topic %s => %d %s", path, code, raw)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestEventGridValidationErrorDoesNotExposeInternalConfig(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	srv := eventGridServer(t, st)
	base := "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.EventGrid"
	putTopicRoot(t, srv, base+"/topics/egt", `{"location":"eastus"}`)
	t.Setenv("NOCTAXRIS_AZ_HTTP_EGRESS", "1")
	t.Setenv("NOCTAXRIS_AZ_HTTP_ALLOWLIST", "http://127.0.0.1:8080/eventgrid/deliver")

	body := `{"properties":{"destination":{"endpointType":"WebHook","properties":{"endpointUrl":"https://example.com/hook"}}}}`
	code, raw := eventGridDo(t, http.MethodPut, srv.URL+base+"/topics/egt/eventSubscriptions/es1?api-version=2022-06-15", "tok", body)
	if code != http.StatusBadRequest {
		t.Fatalf("non-allowlisted destination status=%d body=%s", code, raw)
	}
	text := string(raw)
	if !strings.Contains(text, "webhook destination is not allowed") {
		t.Fatalf("expected generic destination error, got %s", text)
	}
	lower := strings.ToLower(text)
	for _, forbidden := range []string{"noctaxris", "_http_egress", "_http_allowlist", "egress:", "allowlist"} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("player-facing error leaked %q: %s", forbidden, text)
		}
	}
}

func TestEventGridListKeysAndSASKeyPublish(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	srv := eventGridServer(t, st)
	base := "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.EventGrid"
	topicPath := base + "/topics/egt"
	putTopicRoot(t, srv, topicPath, `{"location":"eastus"}`)

	ownerTok := mintEventGridToken(t, st, "owner", authn.AudienceARM)
	readerTok := mintEventGridToken(t, st, "reader", authn.AudienceARM)
	senderTok := mintEventGridToken(t, st, "sender", authn.AudienceEventGrid)
	scope := "/subscriptions/sub/resourceGroups/rg"
	for _, a := range []authz.Assignment{
		{ID: "ra-owner", Scope: scope, RoleDefinitionID: authz.RoleOwner, PrincipalID: "owner"},
		{ID: "ra-reader", Scope: scope, RoleDefinitionID: authz.RoleReader, PrincipalID: "reader"},
		{ID: "ra-sender", Scope: topicPath, RoleDefinitionID: authz.RoleEventGridDataSender, PrincipalID: "sender"},
	} {
		if err := st.UpsertRoleAssignment(a); err != nil {
			t.Fatal(err)
		}
	}

	listURL := srv.URL + topicPath + "/listKeys?api-version=2022-06-15"
	code, raw := eventGridDo(t, http.MethodPost, listURL, ownerTok, "")
	if code != http.StatusOK {
		t.Fatalf("owner listKeys=%d %s", code, raw)
	}
	var keys struct {
		Key1 string `json:"key1"`
		Key2 string `json:"key2"`
	}
	if err := json.Unmarshal(raw, &keys); err != nil || keys.Key1 == "" || keys.Key2 == "" || keys.Key1 == keys.Key2 {
		t.Fatalf("listKeys body=%s err=%v", raw, err)
	}
	// Stable keys for the same topic regardless of path casing.
	code, raw2 := eventGridDo(t, http.MethodPost, srv.URL+strings.Replace(topicPath, "/rg/", "/RG/", 1)+"/listKeys?api-version=2022-06-15", ownerTok, "")
	if code != http.StatusOK || !strings.Contains(string(raw2), keys.Key1) {
		t.Fatalf("uppercase listKeys=%d %s", code, raw2)
	}
	if code, raw := eventGridDo(t, http.MethodPost, listURL, readerTok, ""); code != http.StatusForbidden {
		t.Fatalf("reader listKeys=%d %s", code, raw)
	}
	if code, raw := eventGridDo(t, http.MethodPost, listURL, senderTok, ""); code != http.StatusForbidden {
		t.Fatalf("sender listKeys=%d %s", code, raw)
	}

	// Access key from listKeys publishes on the data-plane route.
	pubReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/eventgrid/egt/api/events", strings.NewReader(`[{"id":"1","eventType":"A.B"}]`))
	pubReq.Header.Set("aeg-sas-key", keys.Key1)
	pubReq.Header.Set("Content-Type", "application/json")
	pubRes, err := http.DefaultClient.Do(pubReq)
	if err != nil {
		t.Fatal(err)
	}
	pubRaw, _ := io.ReadAll(pubRes.Body)
	pubRes.Body.Close()
	if pubRes.StatusCode != http.StatusOK {
		t.Fatalf("sas publish=%d %s", pubRes.StatusCode, pubRaw)
	}
	badKeyReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/eventgrid/egt/api/events", strings.NewReader(`[]`))
	badKeyReq.Header.Set("aeg-sas-key", keys.Key2+"x")
	badKeyRes, err := http.DefaultClient.Do(badKeyReq)
	if err != nil {
		t.Fatal(err)
	}
	badKeyRes.Body.Close()
	if badKeyRes.StatusCode != http.StatusUnauthorized {
		t.Fatalf("bad sas key publish=%d", badKeyRes.StatusCode)
	}

	// A Data Sender bearer with the Event Grid audience publishes directly.
	if code, raw := eventGridDo(t, http.MethodPost, srv.URL+"/eventgrid/egt/api/events", senderTok, `[]`); code != http.StatusOK {
		t.Fatalf("data sender publish=%d %s", code, raw)
	}

	// disableLocalAuth blocks key publishing even with a valid key.
	disabledPath := base + "/topics/egt-disabled"
	putTopicRoot(t, srv, disabledPath, `{"location":"eastus","properties":{"disableLocalAuth":true}}`)
	code, raw = eventGridDo(t, http.MethodPost, srv.URL+disabledPath+"/listKeys?api-version=2022-06-15", "tok", "")
	if code != http.StatusOK {
		t.Fatalf("disabled topic listKeys=%d %s", code, raw)
	}
	var disabledKeys struct {
		Key1 string `json:"key1"`
	}
	_ = json.Unmarshal(raw, &disabledKeys)
	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/eventgrid/egt-disabled/api/events", strings.NewReader(`[]`))
	req.Header.Set("aeg-sas-key", disabledKeys.Key1)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("disabled local auth key publish=%d", res.StatusCode)
	}
}

func TestEventGridCustomTopicReaderCannotListSubscriptions(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	srv := eventGridServer(t, st)
	base := "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.EventGrid"
	topicPath := base + "/topics/egt"
	putTopicRoot(t, srv, topicPath, `{"location":"eastus"}`)

	roleName := "eg-topic-reader"
	if err := st.PutCustomRoleDefinition(authz.CustomRoleDefinition{
		Name:             roleName,
		RoleName:         "Event Grid Topic Reader",
		Type:             "CustomRole",
		Permissions:      []authz.Permission{{Actions: []string{"Microsoft.EventGrid/topics/read"}}},
		AssignableScopes: []string{"/subscriptions/sub"},
	}); err != nil {
		t.Fatal(err)
	}
	cobaltTok := mintEventGridToken(t, st, "cobalt", authn.AudienceARM)
	pulsegridTok := mintEventGridToken(t, st, "pulsegrid", authn.AudienceARM)
	builtinReaderTok := mintEventGridToken(t, st, "builtin-reader", authn.AudienceARM)
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-cobalt", Scope: "/subscriptions/sub/resourceGroups/rg",
		RoleDefinitionID: "/providers/Microsoft.Authorization/roleDefinitions/" + roleName, PrincipalID: "cobalt",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-builtin-reader", Scope: "/subscriptions/sub/resourceGroups/rg",
		RoleDefinitionID: authz.RoleReader, PrincipalID: "builtin-reader",
	}); err != nil {
		t.Fatal(err)
	}
	writerRole := "eg-sub-writer"
	if err := st.PutCustomRoleDefinition(authz.CustomRoleDefinition{
		Name:             writerRole,
		RoleName:         "Event Grid Subscription Writer",
		Type:             "CustomRole",
		Permissions:      []authz.Permission{{Actions: []string{"Microsoft.EventGrid/eventSubscriptions/write"}}},
		AssignableScopes: []string{"/subscriptions/sub"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-pulsegrid", Scope: "/subscriptions/sub/resourceGroups/rg",
		RoleDefinitionID: "/providers/Microsoft.Authorization/roleDefinitions/" + writerRole, PrincipalID: "pulsegrid",
	}); err != nil {
		t.Fatal(err)
	}

	// Topic read still works.
	if code, raw := eventGridDo(t, http.MethodGet, srv.URL+topicPath+"?api-version=2022-06-15", cobaltTok, ""); code != http.StatusOK {
		t.Fatalf("cobalt get topic=%d %s", code, raw)
	}
	// Child subscription listing/read requires eventSubscriptions/read.
	for _, path := range []string{
		topicPath + "/eventSubscriptions?api-version=2022-06-15",
		topicPath + "/providers/Microsoft.EventGrid/eventSubscriptions?api-version=2022-06-15",
		base + "/eventSubscriptions?api-version=2022-06-15",
		base + "/topicTypes/Microsoft.Resources.ResourceGroups/eventSubscriptions?api-version=2022-06-15",
	} {
		if code, raw := eventGridDo(t, http.MethodGet, srv.URL+path, cobaltTok, ""); code != http.StatusForbidden {
			t.Fatalf("cobalt get %s=%d %s", path, code, raw)
		}
	}

	// The write-only partner role can still create/update subscriptions but
	// cannot enumerate them.
	hook := newRecordedHook(t)
	body := `{"properties":{"destination":{"endpointType":"WebHook","properties":{"endpointUrl":"` + hook.url + `"}}}}`
	if code, raw := eventGridDo(t, http.MethodPut, srv.URL+topicPath+"/eventSubscriptions/es1?api-version=2022-06-15", pulsegridTok, body); code != http.StatusCreated {
		t.Fatalf("pulsegrid create sub=%d %s", code, raw)
	}
	if code, raw := eventGridDo(t, http.MethodGet, srv.URL+topicPath+"/eventSubscriptions?api-version=2022-06-15", pulsegridTok, ""); code != http.StatusForbidden {
		t.Fatalf("pulsegrid list subs=%d %s", code, raw)
	}
	if code, raw := eventGridDo(t, http.MethodGet, srv.URL+topicPath+"/eventSubscriptions/es1?api-version=2022-06-15", pulsegridTok, ""); code != http.StatusForbidden {
		t.Fatalf("pulsegrid get sub=%d %s", code, raw)
	}
	// Root can list and sees exactly the created subscription.
	if code, raw := eventGridDo(t, http.MethodGet, srv.URL+topicPath+"/eventSubscriptions?api-version=2022-06-15", "tok", ""); code != http.StatusOK || !strings.Contains(string(raw), `"es1"`) {
		t.Fatalf("root list subs=%d %s", code, raw)
	}

	// A built-in Reader assigned only for topic visibility behaves like the
	// Cobalt-style reader: topic GET succeeds, child subscription list/get deny.
	if code, raw := eventGridDo(t, http.MethodGet, srv.URL+topicPath+"?api-version=2022-06-15", builtinReaderTok, ""); code != http.StatusOK {
		t.Fatalf("builtin reader get topic=%d %s", code, raw)
	}
	for _, path := range []string{
		topicPath + "/eventSubscriptions?api-version=2022-06-15",
		topicPath + "/eventSubscriptions/es1?api-version=2022-06-15",
	} {
		if code, raw := eventGridDo(t, http.MethodGet, srv.URL+path, builtinReaderTok, ""); code != http.StatusForbidden {
			t.Fatalf("builtin reader get %s=%d %s", path, code, raw)
		}
	}
}

func TestEventGridCaseInsensitiveScopeAndResourceIDShapes(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	srv := eventGridServer(t, st)
	base := "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.EventGrid"
	topicPath := base + "/topics/egt"
	putTopicRoot(t, srv, topicPath, `{"location":"eastus"}`)
	hook := newRecordedHook(t)
	body := `{"properties":{"destination":{"endpointType":"WebHook","properties":{"endpointUrl":"` + hook.url + `"}}}}`

	// Custom write role assigned on lowercase RG scope; uppercase path must work.
	writerRole := "eg-case-writer"
	if err := st.PutCustomRoleDefinition(authz.CustomRoleDefinition{
		Name:             writerRole,
		RoleName:         "Event Grid Case Writer",
		Type:             "CustomRole",
		Permissions:      []authz.Permission{{Actions: []string{"Microsoft.EventGrid/eventSubscriptions/write"}}},
		AssignableScopes: []string{"/subscriptions/sub"},
	}); err != nil {
		t.Fatal(err)
	}
	writerTok := mintEventGridToken(t, st, "writer", authn.AudienceARM)
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-writer", Scope: "/subscriptions/sub/resourceGroups/rg",
		RoleDefinitionID: "/providers/Microsoft.Authorization/roleDefinitions/" + writerRole, PrincipalID: "writer",
	}); err != nil {
		t.Fatal(err)
	}
	upperTopicPath := "/subscriptions/SUB/resourceGroups/RG/providers/Microsoft.EventGrid/topics/EGT"
	if code, raw := eventGridDo(t, http.MethodPut, srv.URL+upperTopicPath+"/eventSubscriptions/es1?api-version=2022-06-15", writerTok, body); code != http.StatusCreated {
		t.Fatalf("uppercase path create sub=%d %s", code, raw)
	}
	// Uppercase topic lookup and subscription retrieval resolve the stored row.
	if code, raw := eventGridDo(t, http.MethodGet, srv.URL+upperTopicPath+"?api-version=2022-06-15", "tok", ""); code != http.StatusOK || !strings.Contains(string(raw), `"egt"`) {
		t.Fatalf("uppercase get topic=%d %s", code, raw)
	}
	if code, raw := eventGridDo(t, http.MethodGet, srv.URL+upperTopicPath+"/eventSubscriptions/ES1?api-version=2022-06-15", "tok", ""); code != http.StatusOK || !strings.Contains(string(raw), `"es1"`) {
		t.Fatalf("uppercase get sub=%d %s", code, raw)
	}
	code, raw := eventGridDo(t, http.MethodGet, srv.URL+topicPath+"/eventSubscriptions/es1?api-version=2022-06-15", "tok", "")
	if code != http.StatusOK {
		t.Fatalf("lowercase get sub=%d %s", code, raw)
	}
	var topicSub map[string]any
	_ = json.Unmarshal(raw, &topicSub)
	const topicSubID = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.EventGrid/topics/egt/providers/Microsoft.EventGrid/eventSubscriptions/es1"
	if topicSub["id"] != topicSubID {
		t.Fatalf("topic subscription id=%v want %s", topicSub["id"], topicSubID)
	}
	if !strings.Contains(string(raw), `"topic":"/subscriptions/sub/resourceGroups/rg/providers/Microsoft.EventGrid/topics/egt"`) {
		t.Fatalf("topic subscription properties.topic=%s", raw)
	}

	// Resource-group-scoped subscription uses a single provider path.
	rgSubPath := base + "/eventSubscriptions/rgsub"
	code, raw = eventGridDo(t, http.MethodPut, srv.URL+rgSubPath+"?api-version=2022-06-15", "tok", body)
	if code != http.StatusCreated {
		t.Fatalf("rg scoped sub=%d %s", code, raw)
	}
	var rgSub map[string]any
	_ = json.Unmarshal(raw, &rgSub)
	const rgSubID = "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.EventGrid/eventSubscriptions/rgsub"
	if rgSub["id"] != rgSubID {
		t.Fatalf("rg subscription id=%v want %s", rgSub["id"], rgSubID)
	}
	if !strings.Contains(string(raw), `"topic":"/subscriptions/sub/resourceGroups/rg"`) {
		t.Fatalf("rg subscription properties.topic=%s", raw)
	}
	if code, raw := eventGridDo(t, http.MethodGet, srv.URL+base+"/eventSubscriptions?api-version=2022-06-15", "tok", ""); code != http.StatusOK || !strings.Contains(string(raw), `"rgsub"`) {
		t.Fatalf("rg subscription list=%d %s", code, raw)
	}

	// Uppercase topic PUT updates the existing row instead of duplicating it.
	putTopicRoot(t, srv, upperTopicPath, `{"location":"westeurope"}`)
	code, raw = eventGridDo(t, http.MethodGet, srv.URL+"/subscriptions/sub/providers/Microsoft.EventGrid/topics?api-version=2022-06-15", "tok", "")
	if code != http.StatusOK {
		t.Fatalf("list topics=%d %s", code, raw)
	}
	var list struct {
		Value []map[string]any `json:"value"`
	}
	_ = json.Unmarshal(raw, &list)
	if len(list.Value) != 1 {
		t.Fatalf("topics duplicated or missing after uppercase update: %s", raw)
	}
}
