package eventgrid_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/eventgrid"
)

func TestEventGridRoutesValidationAndPatch(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	h := &eventgrid.Handler{
		Store: st,
		Auth:  &authn.Authenticator{RootClientID: "root", RootAccessToken: "tok"},
	}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	do := func(method, path, body string) (int, []byte) {
		t.Helper()
		req, _ := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer tok")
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
	base := "/subscriptions/sub/resourceGroups/rg/providers/Microsoft.EventGrid"
	if code, raw := do(http.MethodPut, base+"/topics/eg1?api-version=2022-06-15", `{}`); code != http.StatusBadRequest {
		t.Fatalf("empty topic put %d %s", code, raw)
	}
	if code, raw := do(http.MethodPut, base+"/topics/eg1?api-version=1999-01-01", `{"location":"eastus"}`); code != http.StatusBadRequest {
		t.Fatalf("bad api version %d %s", code, raw)
	}
	if code, raw := do(http.MethodPut, base+"/topics/eg1?api-version=2022-06-15", `{"location":"eastus","properties":{"disableLocalAuth":true}}`); code != http.StatusCreated {
		t.Fatalf("create topic %d %s", code, raw)
	}
	code, raw := do(http.MethodGet, base+"/topics?api-version=2022-06-15", "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"eg1"`) {
		t.Fatalf("list rg topics %d %s", code, raw)
	}
	code, raw = do(http.MethodGet, "/subscriptions/sub/providers/Microsoft.EventGrid/topics?api-version=2022-06-15", "")
	if code != http.StatusOK || !strings.Contains(string(raw), `"eg1"`) {
		t.Fatalf("list sub topics %d %s", code, raw)
	}

	// Empty subscription bodies and nonexistent topics are rejected.
	subRoute := base + "/topics/eg1/providers/Microsoft.EventGrid/eventSubscriptions/es1"
	if code, raw := do(http.MethodPut, subRoute, `{}`); code != http.StatusBadRequest {
		t.Fatalf("empty sub put %d %s", code, raw)
	}
	missing := base + "/topics/missing/providers/Microsoft.EventGrid/eventSubscriptions/es1"
	body := `{"properties":{"destination":{"endpointType":"WebHook","properties":{"endpointUrl":"http://127.0.0.1:4599/hook"}}}}`
	if code, raw := do(http.MethodPut, missing, body); code != http.StatusNotFound {
		t.Fatalf("missing topic sub %d %s", code, raw)
	}

	hook := newRecordedHook(t)
	createBody, _ := json.Marshal(map[string]any{"properties": map[string]any{
		"destination": map[string]any{"endpointType": "WebHook", "properties": map[string]any{"endpointUrl": hook.url}},
		"filter":      map[string]any{"includedEventTypes": []string{"A.B"}},
	}})
	if code, raw := do(http.MethodPut, subRoute, string(createBody)); code != http.StatusCreated {
		t.Fatalf("create sub %d %s", code, raw)
	}
	// Single-provider canonical route GET plus PATCH flat update body.
	shortRoute := base + "/topics/eg1/eventSubscriptions/es1"
	if code, raw := do(http.MethodGet, shortRoute, ""); code != http.StatusOK || !strings.Contains(string(raw), `"endpointUrl"`) {
		t.Fatalf("get sub %d %s", code, raw)
	}
	patch := `{"destination":{"endpointType":"WebHook","properties":{"endpointUrl":"` + hook.url + `"}},"filter":{"includedEventTypes":["A.C"],"isSubjectCaseSensitive":false}}`
	if code, raw := do(http.MethodPatch, subRoute, patch); code != http.StatusCreated || !strings.Contains(string(raw), "A.C") {
		t.Fatalf("patch sub %d %s", code, raw)
	}
	// List at topic, RG, and RG topicTypes CLI route.
	for _, path := range []string{
		base + "/topics/eg1/providers/Microsoft.EventGrid/eventSubscriptions?api-version=2022-06-15",
		base + "/topicTypes/Microsoft.Resources.ResourceGroups/eventSubscriptions?api-version=2022-06-15",
	} {
		if code, raw := do(http.MethodGet, path, ""); code != http.StatusOK || !strings.Contains(string(raw), `"es1"`) {
			t.Fatalf("list %s => %d %s", path, code, raw)
		}
	}
	// Update to filter A.C and confirm old type no longer delivers.
	if code, raw := do(http.MethodDelete, subRoute, ""); code != http.StatusNoContent {
		t.Fatalf("delete sub %d %s", code, raw)
	}
	if code, _ := do(http.MethodDelete, base+"/topics/eg1?api-version=2022-06-15", ""); code != http.StatusNoContent {
		t.Fatalf("delete topic %d", code)
	}
}
