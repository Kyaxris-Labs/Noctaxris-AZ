package authorization_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/authorization"
)

func TestRoleAssignmentAtEventHubsHubScope(t *testing.T) {
	st := openStore(t)
	sub := config.DefaultSubscriptionID
	if err := st.UpsertResourceGroup(sub, "rg-eh", "eastus"); err != nil {
		t.Fatal(err)
	}
	svc := &authorization.Service{
		Store:          st,
		Authz:          &authz.Evaluator{Assignments: st},
		PrincipalFrom:  authn.PrincipalFromContext,
		SubscriptionID: sub,
	}
	mux := http.NewServeMux()
	svc.Mount(mux)
	h := withAuth(st, mux)

	namespace := "/subscriptions/" + sub + "/resourceGroups/rg-eh/providers/Microsoft.EventHub/namespaces/ns1"
	hubScope := namespace + "/eventhubs/field-metrics"
	otherHub := namespace + "/eventhubs/ops-ingest"
	name := testRoleAssignmentName(6)
	path := hubScope + "/providers/Microsoft.Authorization/roleAssignments/" + name + "?api-version=2022-04-01"
	body := `{"properties":{"roleDefinitionId":"` + authz.RoleEventHubsDataSender + `","principalId":"sp-hub-sender","principalType":"ServicePrincipal"}}`

	putReq := httptest.NewRequest(http.MethodPut, path, strings.NewReader(body))
	putReq.Header.Set("Authorization", "Bearer "+rootToken)
	putReq.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, putReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("put hub assignment status=%d body=%s", rec.Code, rec.Body.String())
	}
	var ra map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &ra); err != nil {
		t.Fatal(err)
	}
	props, _ := ra["properties"].(map[string]any)
	if ra["name"] != name || props["scope"] != hubScope {
		t.Fatalf("hub assignment response = %#v", ra)
	}
	id := hubScope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	stored, ok, err := st.GetRoleAssignment(id)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || stored.Scope != hubScope || stored.PrincipalID != "sp-hub-sender" {
		t.Fatalf("stored = %#v ok=%v", stored, ok)
	}

	ev := &authz.Evaluator{Assignments: st}
	if allowed, err := ev.Evaluate("sp-hub-sender", false, "Microsoft.EventHub/namespaces/eventhubs/send/action", hubScope); err != nil || !allowed {
		t.Fatalf("hub assignment must allow send: allowed=%v err=%v", allowed, err)
	}
	if allowed, err := ev.Evaluate("sp-hub-sender", false, "Microsoft.EventHub/namespaces/eventhubs/send/action", otherHub); err != nil || allowed {
		t.Fatalf("hub assignment must deny sibling hub: allowed=%v err=%v", allowed, err)
	}
	if allowed, err := ev.Evaluate("sp-hub-sender", false, "Microsoft.EventHub/namespaces/eventhubs/send/action", namespace); err != nil || allowed {
		t.Fatalf("hub assignment must not grant namespace send: allowed=%v err=%v", allowed, err)
	}
}

func TestRoleAssignmentAtBlobContainerScope(t *testing.T) {
	st := openStore(t)
	sub := config.DefaultSubscriptionID
	if err := st.UpsertResourceGroup(sub, "rg-lab", "eastus"); err != nil {
		t.Fatal(err)
	}
	svc := &authorization.Service{
		Store:          st,
		Authz:          &authz.Evaluator{Assignments: st},
		PrincipalFrom:  authn.PrincipalFromContext,
		SubscriptionID: sub,
	}
	mux := http.NewServeMux()
	svc.Mount(mux)
	h := withAuth(st, mux)

	account := "/subscriptions/" + sub + "/resourceGroups/rg-lab/providers/Microsoft.Storage/storageAccounts/acctlab"
	containerScope := account + "/blobServices/default/containers/receipts"
	otherScope := account + "/blobServices/default/containers/archive"
	name := testRoleAssignmentName(5)
	path := containerScope + "/providers/Microsoft.Authorization/roleAssignments/" + name + "?api-version=2022-04-01"
	body := `{"properties":{"roleDefinitionId":"` + authz.RoleStorageBlobDataContributor + `","principalId":"sp-container-writer","principalType":"ServicePrincipal"}}`

	putReq := httptest.NewRequest(http.MethodPut, path, strings.NewReader(body))
	putReq.Header.Set("Authorization", "Bearer "+rootToken)
	putReq.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, putReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("put container assignment status=%d body=%s", rec.Code, rec.Body.String())
	}
	var ra map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &ra); err != nil {
		t.Fatal(err)
	}
	props, _ := ra["properties"].(map[string]any)
	if ra["name"] != name || props["scope"] != containerScope {
		t.Fatalf("assignment response = %#v", ra)
	}
	id := containerScope + "/providers/Microsoft.Authorization/roleAssignments/" + name
	stored, ok, err := st.GetRoleAssignment(id)
	if err != nil {
		t.Fatal(err)
	}
	if !ok || stored.Scope != containerScope || stored.PrincipalID != "sp-container-writer" {
		t.Fatalf("stored = %#v ok=%v", stored, ok)
	}

	getReq := httptest.NewRequest(http.MethodGet, path, nil)
	getReq.Header.Set("Authorization", "Bearer "+rootToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, getReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("get container assignment status=%d body=%s", rec.Code, rec.Body.String())
	}

	listReq := httptest.NewRequest(http.MethodGet, containerScope+"/providers/Microsoft.Authorization/roleAssignments?api-version=2022-04-01", nil)
	listReq.Header.Set("Authorization", "Bearer "+rootToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, listReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("list container assignments status=%d body=%s", rec.Code, rec.Body.String())
	}
	var list struct {
		Value []struct {
			Name string `json:"name"`
		} `json:"value"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Value) != 1 || list.Value[0].Name != name {
		t.Fatalf("container list = %#v", list.Value)
	}

	ev := &authz.Evaluator{Assignments: st}
	for _, action := range []string{
		"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read",
		"Microsoft.Storage/storageAccounts/blobServices/containers/blobs/write",
	} {
		if allowed, err := ev.Evaluate("sp-container-writer", false, action, containerScope); err != nil || !allowed {
			t.Fatalf("container assignment must allow %s: allowed=%v err=%v", action, allowed, err)
		}
		if allowed, err := ev.Evaluate("sp-container-writer", false, action, otherScope); err != nil || allowed {
			t.Fatalf("container assignment must deny other container %s: allowed=%v err=%v", action, allowed, err)
		}
	}

	deleteReq := httptest.NewRequest(http.MethodDelete, path, nil)
	deleteReq.Header.Set("Authorization", "Bearer "+rootToken)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, deleteReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete container assignment status=%d body=%s", rec.Code, rec.Body.String())
	}
	if _, ok, err := st.GetRoleAssignment(id); err != nil || ok {
		t.Fatalf("deleted container assignment still stored ok=%v err=%v", ok, err)
	}
	if allowed, err := ev.Evaluate("sp-container-writer", false, "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read", containerScope); err != nil || allowed {
		t.Fatalf("deleted container assignment must deny: allowed=%v err=%v", allowed, err)
	}
}
