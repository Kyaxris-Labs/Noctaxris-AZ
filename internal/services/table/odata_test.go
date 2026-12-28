package table_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/table"
)

func newODataTableServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	st := openStore(t)
	t.Cleanup(func() { _ = st.Close() })
	key, err := st.UpsertStorageAccount("sub", "rg", "acct1", "eastus", "127.0.0.1:4599")
	if err != nil {
		t.Fatal(err)
	}
	h := &table.Handler{Store: st, Auth: &authn.Authenticator{RootClientID: "root", RootAccessToken: "root-token"}}
	mux := http.NewServeMux()
	h.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, key
}

func odataDo(t *testing.T, srv *httptest.Server, key, method, path, body string, headers map[string]string) (*http.Response, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("x-ms-version", "2019-02-02")
	req.Header.Set("Accept", "application/json;odata=minimalmetadata")
	req.Header.Set("x-ms-date", "Mon, 28 Dec 2026 09:00:00 GMT")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if key != "" {
		signSharedKey(req, "acct1", key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, raw
}

func TestStandardTableODataCRUDAndQuery(t *testing.T) {
	srv, key := newODataTableServer(t)

	// List empty tables.
	res, raw := odataDo(t, srv, key, http.MethodGet, "/table/acct1/Tables", "", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("empty table list status=%d body=%s", res.StatusCode, raw)
	}
	var list struct {
		Metadata string `json:"odata.metadata"`
		Value    []struct {
			TableName string `json:"TableName"`
		} `json:"value"`
	}
	if err := json.Unmarshal(raw, &list); err != nil || list.Metadata == "" || len(list.Value) != 0 {
		t.Fatalf("empty table list body=%s err=%v", raw, err)
	}

	// Create table.
	res, raw = odataDo(t, srv, key, http.MethodPost, "/table/acct1/Tables", `{"TableName":"orders"}`, nil)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create table status=%d body=%s", res.StatusCode, raw)
	}
	var created map[string]any
	if err := json.Unmarshal(raw, &created); err != nil || created["TableName"] != "orders" {
		t.Fatalf("create table body=%s err=%v", raw, err)
	}
	res, raw = odataDo(t, srv, key, http.MethodPost, "/table/acct1/Tables", `{"TableName":"orders"}`, nil)
	if res.StatusCode != http.StatusConflict || !strings.Contains(string(raw), `"TableAlreadyExists"`) {
		t.Fatalf("duplicate create table status=%d body=%s", res.StatusCode, raw)
	}
	// Prefer return-no-content returns 204.
	res, raw = odataDo(t, srv, key, http.MethodPost, "/table/acct1/Tables", `{"TableName":"orders2"}`, map[string]string{"Prefer": "return-no-content"})
	if res.StatusCode != http.StatusNoContent || res.Header.Get("Preference-Applied") != "return-no-content" {
		t.Fatalf("create table no-content status=%d headers=%v body=%s", res.StatusCode, res.Header, raw)
	}

	// List tables now includes both.
	res, raw = odataDo(t, srv, key, http.MethodGet, "/table/acct1/Tables", "", nil)
	if err := json.Unmarshal(raw, &list); err != nil || len(list.Value) != 2 {
		t.Fatalf("table list after create status=%d body=%s err=%v", res.StatusCode, raw, err)
	}

	// Insert entity with Python-style @odata.type annotations.
	entityBody := `{"PartitionKey":"p1","RowKey":"r1","Name@odata.type":"Edm.String","Name":"Ada","Count":42,"Code@odata.type":"Edm.Int64","Code":"9007199254740993"}`
	res, raw = odataDo(t, srv, key, http.MethodPost, "/table/acct1/orders", entityBody, nil)
	if res.StatusCode != http.StatusCreated || res.Header.Get("ETag") == "" {
		t.Fatalf("insert entity status=%d etag=%q body=%s", res.StatusCode, res.Header.Get("ETag"), raw)
	}
	var inserted map[string]any
	if err := json.Unmarshal(raw, &inserted); err != nil || inserted["PartitionKey"] != "p1" || inserted["Name"] != "Ada" {
		t.Fatalf("insert entity body=%s err=%v", raw, err)
	}
	res, raw = odataDo(t, srv, key, http.MethodPost, "/table/acct1/orders", entityBody, nil)
	if res.StatusCode != http.StatusConflict || !strings.Contains(string(raw), `"EntityAlreadyExists"`) {
		t.Fatalf("duplicate entity status=%d body=%s", res.StatusCode, raw)
	}

	// Get entity via OData key path.
	entityPath := "/table/acct1/orders(PartitionKey='p1',RowKey='r1')"
	res, raw = odataDo(t, srv, key, http.MethodGet, entityPath, "", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("get entity status=%d body=%s", res.StatusCode, raw)
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got["PartitionKey"] != "p1" || got["RowKey"] != "r1" || got["Name"] != "Ada" || got["Count"] != float64(42) ||
		got["Code@odata.type"] != "Edm.Int64" || got["Code"] != "9007199254740993" {
		t.Fatalf("get entity body=%s", raw)
	}
	if got["odata.etag"] == nil || res.Header.Get("ETag") == "" {
		t.Fatalf("get entity etag header=%q body=%s", res.Header.Get("ETag"), raw)
	}

	// Query entities with OData path, filter and $top.
	qpath := "/table/acct1/orders()?$filter=" + url.QueryEscape("PartitionKey eq 'p1' and Count eq 42") + "&$top=5"
	res, raw = odataDo(t, srv, key, http.MethodGet, qpath, "", nil)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("query entities status=%d body=%s", res.StatusCode, raw)
	}
	var feed struct {
		Metadata string           `json:"odata.metadata"`
		Value    []map[string]any `json:"value"`
	}
	if err := json.Unmarshal(raw, &feed); err != nil || feed.Metadata == "" || len(feed.Value) != 1 || feed.Value[0]["Name"] != "Ada" {
		t.Fatalf("query entities body=%s err=%v", raw, err)
	}

	// Merge entity (PATCH) keeps existing properties.
	res, raw = odataDo(t, srv, key, http.MethodPatch, entityPath, `{"Age":41}`, map[string]string{"If-Match": "*"})
	if res.StatusCode != http.StatusNoContent || res.Header.Get("ETag") == "" {
		t.Fatalf("merge entity status=%d body=%s", res.StatusCode, raw)
	}
	res, raw = odataDo(t, srv, key, http.MethodGet, entityPath, "", nil)
	_ = json.Unmarshal(raw, &got)
	if got["Name"] != "Ada" || got["Age"] != float64(41) {
		t.Fatalf("merge entity result=%s", raw)
	}

	// Wrong If-Match fails with 412.
	res, _ = odataDo(t, srv, key, http.MethodPatch, entityPath, `{"Age":99}`, map[string]string{"If-Match": `W/"stale"`})
	if res.StatusCode != http.StatusPreconditionFailed {
		t.Fatalf("stale merge status=%d", res.StatusCode)
	}

	// Replace entity (PUT) drops unlisted properties.
	res, raw = odataDo(t, srv, key, http.MethodPut, entityPath, `{"Name":"Replaced"}`, map[string]string{"If-Match": "*"})
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("replace entity status=%d body=%s", res.StatusCode, raw)
	}
	res, raw = odataDo(t, srv, key, http.MethodGet, entityPath, "", nil)
	got = map[string]any{}
	_ = json.Unmarshal(raw, &got)
	if got["Name"] != "Replaced" || got["Age"] != nil || got["Count"] != nil {
		t.Fatalf("replace entity result=%s", raw)
	}

	// Delete entity and table.
	res, raw = odataDo(t, srv, key, http.MethodDelete, entityPath, "", map[string]string{"If-Match": "*"})
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete entity status=%d body=%s", res.StatusCode, raw)
	}
	res, _ = odataDo(t, srv, key, http.MethodGet, entityPath, "", nil)
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("get deleted entity status=%d", res.StatusCode)
	}
	res, raw = odataDo(t, srv, key, http.MethodDelete, "/table/acct1/Tables('orders')", "", nil)
	if res.StatusCode != http.StatusNoContent {
		t.Fatalf("delete table status=%d body=%s", res.StatusCode, raw)
	}
	res, raw = odataDo(t, srv, key, http.MethodGet, "/table/acct1/orders()", "", nil)
	if res.StatusCode != http.StatusNotFound || !strings.Contains(string(raw), `"TableNotFound"`) {
		t.Fatalf("query deleted table status=%d body=%s", res.StatusCode, raw)
	}
}

func TestStandardTableODataSASAuthAndTopLevelEntity(t *testing.T) {
	srv, key := newODataTableServer(t)
	res, raw := odataDo(t, srv, key, http.MethodPost, "/table/acct1/Tables", `{"TableName":"orders"}`, nil)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("create table status=%d body=%s", res.StatusCode, raw)
	}
	res, raw = odataDo(t, srv, key, http.MethodPost, "/table/acct1/orders", `{"PartitionKey":"p1","RowKey":"r1","Name":"Ada"}`, nil)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("insert entity status=%d body=%s", res.StatusCode, raw)
	}

	// Table service SAS with tn binding authorizes OData entity paths.
	entityURL := srv.URL + "/table/acct1/orders(PartitionKey='p1',RowKey='r1')"
	sasReq, _ := http.NewRequest(http.MethodGet, entityURL, nil)
	sasReq.Header.Set("x-ms-version", "2019-02-02")
	sasReq.Header.Set("Accept", "application/json;odata=minimalmetadata")
	sasReq.Header.Set("x-ms-date", "Mon, 28 Dec 2026 09:00:00 GMT")
	signTableSAS(sasReq, key, "r", "2099-01-01T00:00:00Z", "orders")
	sasRes, err := http.DefaultClient.Do(sasReq)
	if err != nil {
		t.Fatal(err)
	}
	sasRaw, _ := io.ReadAll(sasRes.Body)
	sasRes.Body.Close()
	if sasRes.StatusCode != http.StatusOK || !strings.Contains(string(sasRaw), `"Name":"Ada"`) {
		t.Fatalf("table SAS OData get status=%d body=%s", sasRes.StatusCode, sasRaw)
	}
	// Wrong table binding is rejected.
	badReq, _ := http.NewRequest(http.MethodGet, entityURL, nil)
	badReq.Header = sasReq.Header.Clone()
	badQuery := sasReq.URL.Query()
	badQuery.Set("tn", "other")
	badReq.URL.RawQuery = badQuery.Encode()
	badRes, err := http.DefaultClient.Do(badReq)
	if err != nil {
		t.Fatal(err)
	}
	badRes.Body.Close()
	if badRes.StatusCode != http.StatusForbidden {
		t.Fatalf("table SAS wrong tn status=%d", badRes.StatusCode)
	}

	// Quoted OData key values are decoded (and escaped single quotes handled).
	res, raw = odataDo(t, srv, key, http.MethodPost, "/table/acct1/orders", `{"PartitionKey":"O'Brien","RowKey":"r2","Name":"Bob"}`, nil)
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("insert quoted key status=%d body=%s", res.StatusCode, raw)
	}
	quotedPath := "/table/acct1/orders(PartitionKey='O''Brien',RowKey='r2')"
	res, raw = odataDo(t, srv, key, http.MethodGet, quotedPath, "", nil)
	if res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"Name":"Bob"`) {
		t.Fatalf("get quoted key status=%d body=%s", res.StatusCode, raw)
	}
}

func signTableSAS(r *http.Request, accountKey, sp, se, tn string) {
	q := r.URL.Query()
	q.Set("sp", sp)
	q.Set("se", se)
	q.Set("sv", "2019-02-02")
	if tn != "" {
		q.Set("tn", tn)
	}
	r.URL.RawQuery = q.Encode()
	sts := authn.StorageSASStringToSign(r)
	if sts == "" {
		// Store an invalid signature; the request must then fail closed.
		q.Set("sig", "invalid")
		r.URL.RawQuery = q.Encode()
		return
	}
	raw, err := base64.StdEncoding.DecodeString(accountKey)
	if err != nil {
		raw = []byte(accountKey)
	}
	mac := hmac.New(sha256.New, raw)
	_, _ = mac.Write([]byte(sts))
	q.Set("sig", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
	r.URL.RawQuery = q.Encode()
}
