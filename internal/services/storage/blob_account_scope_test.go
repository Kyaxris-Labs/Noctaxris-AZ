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

func TestBlobContainerScopedDataRoles(t *testing.T) {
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
	for _, container := range []string{"receipts", "archive"} {
		if err := st.CreateContainer(account, container); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.PutBlob(account, "archive", "note.txt", []byte("archive-bytes"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutBlob(account, "receipts", "note.txt", []byte("receipt-bytes"), "text/plain"); err != nil {
		t.Fatal(err)
	}

	accountScope := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.Storage/storageAccounts/" + account
	receiptScope := accountScope + "/blobServices/default/containers/receipts"
	assign := func(id, scope, role, principal string) {
		t.Helper()
		if err := st.UpsertRoleAssignment(authz.Assignment{
			ID: id, Scope: scope, RoleDefinitionID: role,
			PrincipalID: principal, PrincipalType: "ServicePrincipal",
		}); err != nil {
			t.Fatal(err)
		}
	}
	assign("ra-container-contrib", receiptScope, authz.RoleStorageBlobDataContributor, "sp-container")
	assign("ra-container-reader", receiptScope, authz.RoleStorageBlobDataReader, "sp-container-reader")
	assign("ra-account-reader", accountScope, authz.RoleStorageBlobDataReader, "sp-account-reader")
	assign("ra-account-contrib", accountScope, authz.RoleStorageBlobDataContributor, "sp-account-contrib")

	es := &entra.Service{Store: st, TenantID: config.DefaultTenantID, PublicBase: "http://127.0.0.1:4599"}
	h := &storage.Handler{
		Store:      st,
		Auth:       &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token", Tokens: st, JWT: es},
		Authz:      &authz.Evaluator{Assignments: st},
		ListenAddr: "127.0.0.1:4599",
	}
	mux := http.NewServeMux()
	h.Register(mux)

	mint := func(principal string) string {
		t.Helper()
		tok, _, err := es.MintAccessToken(principal, authn.AudienceStorage)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	containerTok := mint("sp-container")
	containerReaderTok := mint("sp-container-reader")
	accountReaderTok := mint("sp-account-reader")
	accountContribTok := mint("sp-account-contrib")

	// Container-scoped Contributor works on receipts only.
	okList := serve(mux, http.MethodGet, "/blob/"+account+"/receipts", containerTok, "")
	if okList.Code != http.StatusOK || !strings.Contains(okList.Body.String(), "note.txt") {
		t.Fatalf("container list blobs %d %s", okList.Code, okList.Body.String())
	}
	okGet := serve(mux, http.MethodGet, "/blob/"+account+"/receipts/note.txt", containerTok, "")
	if okGet.Code != http.StatusOK || okGet.Body.String() != "receipt-bytes" {
		t.Fatalf("container get blob %d %s", okGet.Code, okGet.Body.String())
	}
	okPut := serve(mux, http.MethodPut, "/blob/"+account+"/receipts/new.txt", containerTok, "new-bytes")
	if okPut.Code != http.StatusCreated {
		t.Fatalf("container put blob %d %s", okPut.Code, okPut.Body.String())
	}
	okDelBlob := serve(mux, http.MethodDelete, "/blob/"+account+"/receipts/new.txt", containerTok, "")
	if okDelBlob.Code != http.StatusAccepted {
		t.Fatalf("container delete blob %d %s", okDelBlob.Code, okDelBlob.Body.String())
	}
	okPutContainer := serve(mux, http.MethodPut, "/blob/"+account+"/receipts", containerTok, "")
	if okPutContainer.Code != http.StatusCreated {
		t.Fatalf("container create %d %s", okPutContainer.Code, okPutContainer.Body.String())
	}

	denyArchiveList := serve(mux, http.MethodGet, "/blob/"+account+"/archive", containerTok, "")
	if denyArchiveList.Code != http.StatusForbidden || strings.Contains(denyArchiveList.Body.String(), "note.txt") {
		t.Fatalf("archive list blobs must deny %d %s", denyArchiveList.Code, denyArchiveList.Body.String())
	}
	denyArchiveGet := serve(mux, http.MethodGet, "/blob/"+account+"/archive/note.txt", containerTok, "")
	if denyArchiveGet.Code != http.StatusForbidden || strings.Contains(denyArchiveGet.Body.String(), "archive-bytes") {
		t.Fatalf("archive get blob must deny %d %s", denyArchiveGet.Code, denyArchiveGet.Body.String())
	}
	denyArchivePut := serve(mux, http.MethodPut, "/blob/"+account+"/archive/evil.txt", containerTok, "x")
	if denyArchivePut.Code != http.StatusForbidden {
		t.Fatalf("archive put blob must deny %d %s", denyArchivePut.Code, denyArchivePut.Body.String())
	}
	denyListContainers := serve(mux, http.MethodGet, "/blob/"+account, containerTok, "")
	if denyListContainers.Code != http.StatusForbidden || strings.Contains(denyListContainers.Body.String(), "receipts") {
		t.Fatalf("container assignment must not list containers %d %s", denyListContainers.Code, denyListContainers.Body.String())
	}

	// Container-scoped Reader reads receipts but cannot write or see archive.
	readerGet := serve(mux, http.MethodGet, "/blob/"+account+"/receipts/note.txt", containerReaderTok, "")
	if readerGet.Code != http.StatusOK || readerGet.Body.String() != "receipt-bytes" {
		t.Fatalf("container reader get %d %s", readerGet.Code, readerGet.Body.String())
	}
	readerPut := serve(mux, http.MethodPut, "/blob/"+account+"/receipts/nope.txt", containerReaderTok, "x")
	if readerPut.Code != http.StatusForbidden {
		t.Fatalf("container reader put must deny %d %s", readerPut.Code, readerPut.Body.String())
	}
	readerArchive := serve(mux, http.MethodGet, "/blob/"+account+"/archive/note.txt", containerReaderTok, "")
	if readerArchive.Code != http.StatusForbidden || strings.Contains(readerArchive.Body.String(), "archive-bytes") {
		t.Fatalf("container reader archive must deny %d %s", readerArchive.Code, readerArchive.Body.String())
	}
	readerListContainers := serve(mux, http.MethodGet, "/blob/"+account, containerReaderTok, "")
	if readerListContainers.Code != http.StatusForbidden {
		t.Fatalf("container reader must not list containers %d %s", readerListContainers.Code, readerListContainers.Body.String())
	}

	// Account-scoped Reader inherits into every container and lists containers.
	acctList := serve(mux, http.MethodGet, "/blob/"+account, accountReaderTok, "")
	if acctList.Code != http.StatusOK || !strings.Contains(acctList.Body.String(), "receipts") || !strings.Contains(acctList.Body.String(), "archive") {
		t.Fatalf("account reader list containers %d %s", acctList.Code, acctList.Body.String())
	}
	for _, path := range []string{"/blob/" + account + "/receipts/note.txt", "/blob/" + account + "/archive/note.txt"} {
		res := serve(mux, http.MethodGet, path, accountReaderTok, "")
		if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "-bytes") {
			t.Fatalf("account reader get %s %d %s", path, res.Code, res.Body.String())
		}
	}
	acctReaderPut := serve(mux, http.MethodPut, "/blob/"+account+"/receipts/x.txt", accountReaderTok, "x")
	if acctReaderPut.Code != http.StatusForbidden {
		t.Fatalf("account reader put must deny %d %s", acctReaderPut.Code, acctReaderPut.Body.String())
	}

	// Account-scoped Contributor works for all containers and list containers.
	acctContribList := serve(mux, http.MethodGet, "/blob/"+account, accountContribTok, "")
	if acctContribList.Code != http.StatusOK {
		t.Fatalf("account contributor list containers %d %s", acctContribList.Code, acctContribList.Body.String())
	}
	for _, path := range []string{"/blob/" + account + "/receipts/note.txt", "/blob/" + account + "/archive/note.txt"} {
		res := serve(mux, http.MethodGet, path, accountContribTok, "")
		if res.Code != http.StatusOK {
			t.Fatalf("account contributor get %s %d %s", path, res.Code, res.Body.String())
		}
	}
	contribPut := serve(mux, http.MethodPut, "/blob/"+account+"/archive/new.txt", accountContribTok, "archive-new")
	if contribPut.Code != http.StatusCreated {
		t.Fatalf("account contributor put %d %s", contribPut.Code, contribPut.Body.String())
	}
	contribDel := serve(mux, http.MethodDelete, "/blob/"+account+"/archive/new.txt", accountContribTok, "")
	if contribDel.Code != http.StatusAccepted {
		t.Fatalf("account contributor delete blob %d %s", contribDel.Code, contribDel.Body.String())
	}

	// Container-scoped Contributor can delete its own container.
	okDelContainer := serve(mux, http.MethodDelete, "/blob/"+account+"/receipts", containerTok, "")
	if okDelContainer.Code != http.StatusAccepted {
		t.Fatalf("container delete %d %s", okDelContainer.Code, okDelContainer.Body.String())
	}
	denyDelArchive := serve(mux, http.MethodDelete, "/blob/"+account+"/archive", containerTok, "")
	if denyDelArchive.Code != http.StatusForbidden {
		t.Fatalf("archive delete container must deny %d %s", denyDelArchive.Code, denyDelArchive.Body.String())
	}
}
