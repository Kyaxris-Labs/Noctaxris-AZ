package storage_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/entra"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/storage"
)

func TestBlobGetUsesAccountScopeNotContainerAssignment(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if err := st.EnsureRoot(config.DefaultTenantID, config.DefaultSubscriptionID, "root"); err != nil {
		t.Fatal(err)
	}
	const (
		sub     = "sub"
		rg      = "rg"
		account = "acctscope"
	)
	if _, err := st.UpsertStorageAccount(sub, rg, account, "eastus", "127.0.0.1:4599"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutBlob(account, "archive", "note.txt", []byte("archive-bytes"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutBlob(account, "logs", "note.txt", []byte("logs-bytes"), "text/plain"); err != nil {
		t.Fatal(err)
	}

	accountScope := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.Storage/storageAccounts/" + account
	containerScope := accountScope + "/blobServices/default/containers/archive"
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-container", Scope: containerScope, RoleDefinitionID: authz.RoleStorageBlobDataReader,
		PrincipalID: "sp-container", PrincipalType: "ServicePrincipal",
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertRoleAssignment(authz.Assignment{
		ID: "ra-account", Scope: accountScope, RoleDefinitionID: authz.RoleStorageBlobDataReader,
		PrincipalID: "sp-account", PrincipalType: "ServicePrincipal",
	}); err != nil {
		t.Fatal(err)
	}

	es := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	h := &storage.Handler{
		Store:      st,
		Auth:       &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token", Tokens: st, JWT: es},
		Authz:      &authz.Evaluator{Assignments: st},
		ListenAddr: "127.0.0.1:4599",
	}
	mux := http.NewServeMux()
	h.Register(mux)

	containerTok, _, err := es.MintAccessToken("sp-container", authn.AudienceStorage)
	if err != nil {
		t.Fatal(err)
	}
	accountTok, _, err := es.MintAccessToken("sp-account", authn.AudienceStorage)
	if err != nil {
		t.Fatal(err)
	}

	archivePath := "/blob/" + account + "/archive/note.txt"
	logsPath := "/blob/" + account + "/logs/note.txt"

	denied := serve(mux, http.MethodGet, archivePath, containerTok, "")
	if denied.Code != http.StatusForbidden || strings.Contains(denied.Body.String(), "archive-bytes") {
		t.Fatalf("container assignment blob get %d %s", denied.Code, denied.Body.String())
	}

	allowed := serve(mux, http.MethodGet, archivePath, accountTok, "")
	if allowed.Code != http.StatusOK || allowed.Body.String() != "archive-bytes" {
		t.Fatalf("account assignment archive get %d %s", allowed.Code, allowed.Body.String())
	}
	other := serve(mux, http.MethodGet, logsPath, accountTok, "")
	if other.Code != http.StatusOK || other.Body.String() != "logs-bytes" {
		t.Fatalf("account assignment other container get %d %s", other.Code, other.Body.String())
	}
}
