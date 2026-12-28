package authn_test

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	jose "github.com/go-jose/go-jose/v4"
)

type tokenStore struct {
	id  string
	ok  bool
	err error
}

func (t tokenStore) LookupAccessToken(string, time.Time) (string, bool, error) {
	return t.id, t.ok, t.err
}

type jwtOK struct{ id string }

func (j jwtOK) VerifyAccessToken(string, time.Time) (string, bool, error) {
	return j.id, true, nil
}

func TestAuthenticateRootTokenAndPublicPaths(t *testing.T) {
	a := &authn.Authenticator{RootClientID: "root-id", RootAccessToken: "root-tok"}
	p, err := a.AuthenticateToken("root-tok")
	if err != nil || !p.IsRoot || p.ID != "root-id" {
		t.Fatalf("%+v %v", p, err)
	}
	a2 := &authn.Authenticator{RootAccessToken: "root-tok"}
	p, err = a2.AuthenticateToken("root-tok")
	if err != nil || p.ID != "root" {
		t.Fatalf("%+v %v", p, err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer root-tok")
	p, err = a.AuthenticateRequest(req)
	if err != nil || !p.IsRoot {
		t.Fatal(err)
	}
	if _, err := a.AuthenticateRequest(httptest.NewRequest(http.MethodGet, "/", nil)); err != authn.ErrUnauthenticated {
		t.Fatal(err)
	}
	bad := httptest.NewRequest(http.MethodGet, "/", nil)
	bad.Header.Set("Authorization", "Bearer ")
	if _, err := a.AuthenticateRequest(bad); err != authn.ErrUnauthenticated {
		t.Fatal(err)
	}
	if _, err := a.AuthenticateToken("nope"); err != authn.ErrUnauthenticated {
		t.Fatal(err)
	}

	for _, path := range []string{
		"/_noctaxris-az/health",
		"/_noctaxris-az/ready",
		"/_noctaxris-az/version",
		"/_lab/health",
		"/_lab/ready",
		"/_lab/version",
		"/metadata/identity/oauth2/token",
		"/device",
		"/tenant/oauth2/v2.0/token",
		"/tenant/oauth2/token",
		"/common/oauth2/v2.0/token",
		"/common/oauth2/v2.0/devicecode",
		"/tenant/v2.0/.well-known/openid-configuration",
		"/tenant/.well-known/openid-configuration",
		"/tenant/discovery/v2.0/keys",
		"/common/discovery/instance",
		"/tenant/discovery/instance",
		"/_noctaxris-az/oidc-lab/.well-known/openid-configuration",
		"/_noctaxris-az/oidc-lab/keys",
		"/_noctaxris-az/oidc-lab/token",
		"/_lab/oidc-lab/.well-known/openid-configuration",
		"/_lab/oidc-lab/keys",
		"/_lab/oidc-lab/token",
	} {
		if !authn.IsPublicPath(path) {
			t.Fatalf("expected public %s", path)
		}
	}
	if authn.IsPublicPath("/subscriptions/x") {
		t.Fatal("private path")
	}
	if authn.IsPublicPath("/provisioningwebservice.svc") {
		t.Fatal("soap is not public")
	}
	if authn.HashToken("a") == authn.HashToken("b") {
		t.Fatal("hash collision")
	}
}

func TestAuthenticateTokenLookupAndJWT(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	a := &authn.Authenticator{
		Tokens: tokenStore{id: "user1", ok: true},
		Now:    func() time.Time { return now },
	}
	p, err := a.AuthenticateToken("opaque")
	if err != nil || p.IsRoot || p.ID != "user1" {
		t.Fatalf("%+v %v", p, err)
	}

	a = &authn.Authenticator{JWT: jwtOK{id: "jwt-user"}, Now: func() time.Time { return now }}
	p, err = a.AuthenticateToken("jwt")
	if err != nil || p.ID != "jwt-user" {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestJWTEncodeVerifyAndClaims(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tok, err := authn.EncodeRS256JWT(key, "kid1", map[string]any{
		"oid": "oid-1",
		"exp": float64(now.Add(time.Hour).Unix()),
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := authn.VerifyRS256JWT(&key.PublicKey, tok, now)
	if err != nil || claims["oid"] != "oid-1" {
		t.Fatalf("%v %v", claims, err)
	}
	if authn.PrincipalFromJWTClaims(claims) != "oid-1" {
		t.Fatal(authn.PrincipalFromJWTClaims(claims))
	}
	if authn.PrincipalFromJWTClaims(map[string]any{"sub": "s"}) != "s" {
		t.Fatal("sub")
	}
	if authn.PrincipalFromJWTClaims(map[string]any{"appid": "a"}) != "a" {
		t.Fatal("appid")
	}
	if authn.PrincipalFromJWTClaims(map[string]any{"azp": "z"}) != "z" {
		t.Fatal("azp")
	}
	if authn.PrincipalFromJWTClaims(map[string]any{}) != "" {
		t.Fatal("empty")
	}

	expired, err := authn.EncodeRS256JWT(key, "kid1", map[string]any{"exp": float64(now.Add(-time.Hour).Unix())})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authn.VerifyRS256JWT(&key.PublicKey, expired, now); err == nil {
		t.Fatal("expected expired")
	}
	if _, err := authn.VerifyRS256JWT(&key.PublicKey, "a.b", now); err == nil {
		t.Fatal("expected invalid")
	}

	// alg=none compact JWT must fail closed under the RSA allow-list parse.
	noneTok := "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJvaWQiOiJ4In0."
	if _, err := authn.VerifyRS256JWT(&key.PublicKey, noneTok, now); err == nil {
		t.Fatal("expected alg=none reject")
	}
}

func signTestJWT(t *testing.T, alg jose.SignatureAlgorithm, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	jwk := jose.JSONWebKey{Key: key, KeyID: "kid1", Algorithm: string(alg), Use: "sig"}
	opts := (&jose.SignerOptions{}).WithType("JWT")
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: &jwk}, opts)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func compactTokenWithAlg(alg string) string {
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(`{"alg":"`+alg+`","typ":"JWT"}`)) + "." +
		enc.EncodeToString([]byte(`{"oid":"x"}`)) + "." +
		enc.EncodeToString([]byte("signature"))
}

func TestJWTVerifyPS256ClientAssertionAndRejectsWeakAlgs(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	psTok := signTestJWT(t, jose.PS256, key, map[string]any{
		"oid": "ps256-user",
		"exp": float64(now.Add(time.Hour).Unix()),
	})
	claims, err := authn.VerifyRS256JWT(&key.PublicKey, psTok, now)
	if err != nil || claims["oid"] != "ps256-user" {
		t.Fatalf("PS256 verify claims=%v err=%v", claims, err)
	}
	expired := signTestJWT(t, jose.PS256, key, map[string]any{
		"oid": "ps256-user",
		"exp": float64(now.Add(-time.Hour).Unix()),
	})
	if _, err := authn.VerifyRS256JWT(&key.PublicKey, expired, now); err == nil {
		t.Fatal("expected expired PS256 reject")
	}
	// Weak, unknown, and none algorithms stay outside the allow-list.
	for _, alg := range []string{"none", "HS256", "RS512", "PS512", "ES256"} {
		tok := compactTokenWithAlg(alg)
		if alg == "none" {
			tok = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJvaWQiOiJ4In0."
		}
		if _, err := authn.VerifyRS256JWT(&key.PublicKey, tok, now); err == nil {
			t.Fatalf("expected alg=%s reject", alg)
		}
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authn.VerifyRS256JWT(&other.PublicKey, psTok, now); err == nil {
		t.Fatal("expected wrong-key PS256 reject")
	}
}

func hmacSHA256B64(key, sts string) string {
	mac := hmac.New(sha256.New, []byte(key))
	_, _ = mac.Write([]byte(sts))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func TestSharedKeyAndSAS(t *testing.T) {
	acct, sig, ok := authn.ParseSharedKeyAuthorization("SharedKey acct:sigvalue")
	if !ok || acct != "acct" || sig != "sigvalue" {
		t.Fatalf("%q %q %v", acct, sig, ok)
	}
	if _, _, ok := authn.ParseSharedKeyAuthorization("Bearer x"); ok {
		t.Fatal("not shared key")
	}
	if _, _, ok := authn.ParseSharedKeyAuthorization("SharedKey noseparator"); ok {
		t.Fatal("bad shared key")
	}
	req := httptest.NewRequest(http.MethodGet, "/blob/acct/c/b", nil)
	sts := authn.StorageStringToSign(req)
	wantBlob := "GET" + strings.Repeat("\n", 12) + "/acct/blob/acct/c/b"
	if sts != wantBlob {
		t.Fatalf("blob sts\n got %q\nwant %q", sts, wantBlob)
	}
	req.Header.Set("Content-Type", "text/plain")
	req.Header.Set("x-ms-date", "Thu, 01 Jan 2026 00:00:00 GMT")
	req.Header.Set("x-ms-version", "2020-10-02")
	sts = authn.StorageStringToSign(req)
	wantSTS := strings.Join([]string{
		"GET", "", "", "", "", "text/plain", "", "", "", "", "", "",
	}, "\n") + "\n" +
		"x-ms-date:Thu, 01 Jan 2026 00:00:00 GMT\nx-ms-version:2020-10-02\n" +
		"/acct/blob/acct/c/b"
	if sts != wantSTS {
		t.Fatalf("standard sts\n got %q\nwant %q", sts, wantSTS)
	}
	// Standard Blob Shared Key canonicalizes query parameters (sorted, decoded).
	qReq := httptest.NewRequest(http.MethodGet, "/blob/acct/c/b?comp=list&prefix=a%20b&restype=container", nil)
	qSTS := authn.StorageStringToSign(qReq)
	if !strings.HasSuffix(qSTS, "/acct/blob/acct/c/b\ncomp:list\nprefix:a b\nrestype:container") {
		t.Fatalf("query canonicalization: %q", qSTS)
	}
	// Host-style requests rewritten to /blob/{account}/... canonicalize to the
	// Host-style resource path (/account/container/blob), not the lab prefix.
	hostReq := httptest.NewRequest(http.MethodGet, "/blob/acct/c/b", nil)
	hostReq.Host = "acct.blob.core.windows.net"
	hostSTS := authn.StorageStringToSign(hostReq)
	if hostSTS != "GET"+strings.Repeat("\n", 12)+"/acct/c/b" {
		t.Fatalf("host-style sts: %q", hostSTS)
	}
	// Table service uses the 5-line Shared Key format with x-ms-date as Date.
	tblReq := httptest.NewRequest(http.MethodPut, "/table/acct/Tables", nil)
	tblReq.Header.Set("Content-MD5", "abc")
	tblReq.Header.Set("Content-Type", "application/json")
	tblReq.Header.Set("x-ms-date", "Thu, 01 Jan 2026 00:00:00 GMT")
	tblSTS := authn.StorageStringToSign(tblReq)
	wantTbl := "PUT\nabc\napplication/json\nThu, 01 Jan 2026 00:00:00 GMT\n/acct/table/acct/Tables"
	if tblSTS != wantTbl {
		t.Fatalf("table sts\n got %q\nwant %q", tblSTS, wantTbl)
	}
	tblCompReq := httptest.NewRequest(http.MethodGet, "/table/acct/tbl?comp=list&$top=1", nil)
	if got := authn.StorageStringToSign(tblCompReq); !strings.HasSuffix(got, "\n/acct/table/acct/tbl?comp=list") {
		t.Fatalf("table comp canonicalization: %q", got)
	}
	if !authn.VerifyStorageSharedKey("not-base64-key", "hello", hmacSHA256B64("not-base64-key", "hello")) {
		t.Fatal("raw key verify")
	}
	b64key := base64.StdEncoding.EncodeToString([]byte("testkey"))
	mac := hmac.New(sha256.New, []byte("testkey"))
	_, _ = mac.Write([]byte(sts))
	want := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if !authn.VerifyStorageSharedKey(b64key, sts, want) {
		t.Fatal("b64 key verify")
	}
	sasReq := httptest.NewRequest(http.MethodGet, "/blob/acct/c/b?sig=abc&se=2026-06-02T00:00:00Z&sv=2020-12-06&sp=r&sr=b", nil)
	if !authn.HasSAS(sasReq) {
		t.Fatal("sas")
	}
	if authn.HasSAS(httptest.NewRequest(http.MethodGet, "/", nil)) {
		t.Fatal("no sas")
	}
	if authn.VerifyStorageSAS("not-base64-key", sasReq, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatal("presence is not a verified SAS")
	}

	ctx := authn.WithPrincipal(context.Background(), authn.Principal{ID: "p", IsRoot: true})
	p, ok := authn.PrincipalFromContext(ctx)
	if !ok || p.ID != "p" || !p.IsRoot {
		t.Fatal(p)
	}
	_, ok = authn.PrincipalFromContext(context.Background())
	if ok {
		t.Fatal("empty ctx")
	}
}

func TestVerifyStorageSASExpiryPermissionsAndHMAC(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	key := base64.StdEncoding.EncodeToString([]byte("sas-account-key"))
	sign := func(req *http.Request) *http.Request {
		t.Helper()
		q := req.URL.Query()
		sts := authn.StorageSASStringToSign(req)
		if sts == "" {
			t.Fatalf("empty SAS string-to-sign for %s", req.URL.String())
		}
		raw, err := base64.StdEncoding.DecodeString(key)
		if err != nil {
			t.Fatal(err)
		}
		mac := hmac.New(sha256.New, raw)
		_, _ = mac.Write([]byte(sts))
		q.Set("sig", base64.StdEncoding.EncodeToString(mac.Sum(nil)))
		req.URL.RawQuery = q.Encode()
		return req
	}
	blobReq := func(method, path, query string) *http.Request {
		return httptest.NewRequest(method, path+"?"+query, nil)
	}

	baseArgs := "sp=r&se=2026-06-02T00:00:00Z&sv=2020-12-06&sr=b"
	valid := sign(blobReq(http.MethodGet, "/blob/acct1/c1/hello.txt", baseArgs))
	if !authn.VerifyStorageSAS(key, valid, now) {
		t.Fatal("valid read SAS")
	}
	if !authn.HasSAS(valid) {
		t.Fatal("HasSAS on verified token")
	}

	expired := sign(blobReq(http.MethodGet, "/blob/acct1/c1/hello.txt", "sp=r&se=2026-06-01T12:00:00Z&sv=2020-12-06&sr=b"))
	if authn.VerifyStorageSAS(key, expired, now) {
		t.Fatal("expiry equal to now must deny")
	}
	past := sign(blobReq(http.MethodGet, "/blob/acct1/c1/hello.txt", "sp=r&se=2020-01-01T00:00:00Z&sv=2020-12-06&sr=b"))
	if authn.VerifyStorageSAS(key, past, now) {
		t.Fatal("elapsed se")
	}

	garbage := httptest.NewRequest(http.MethodGet, "/blob/acct1/c1/hello.txt?sig=x&se=1", nil)
	if !authn.HasSAS(garbage) {
		t.Fatal("garbage still has SAS query shape")
	}
	if authn.VerifyStorageSAS(key, garbage, now) {
		t.Fatal("unparseable se")
	}
	if authn.VerifyStorageSAS("", valid, now) {
		t.Fatal("empty account key")
	}
	if authn.VerifyStorageSAS(key, httptest.NewRequest(http.MethodGet, "/blob/acct1/c1/b?sp=r&se=2026-06-02T00:00:00Z&sv=2020-12-06&sr=b", nil), now) {
		t.Fatal("missing sig")
	}

	write := sign(blobReq(http.MethodPut, "/blob/acct1/c1/hello.txt", "sp=r&se=2026-06-02T00:00:00Z&sv=2020-12-06&sr=b"))
	if authn.VerifyStorageSAS(key, write, now) {
		t.Fatal("sp=r must not allow PUT")
	}

	futureStart := sign(blobReq(http.MethodGet, "/blob/acct1/c1/hello.txt", "sp=r&st=2026-06-03T00:00:00Z&se=2026-06-04T00:00:00Z&sv=2020-12-06&sr=b"))
	if authn.VerifyStorageSAS(key, futureStart, now) {
		t.Fatal("st in the future")
	}

	badSig := sign(blobReq(http.MethodGet, "/blob/acct1/c1/hello.txt", baseArgs))
	q := badSig.URL.Query()
	q.Set("sig", "AAAA")
	badSig.URL.RawQuery = q.Encode()
	if authn.VerifyStorageSAS(key, badSig, now) {
		t.Fatal("garbage sig")
	}

	// Protocol enforcement.
	httpsOnly := sign(blobReq(http.MethodGet, "/blob/acct1/c1/hello.txt", "sp=r&se=2026-06-02T00:00:00Z&sv=2020-12-06&sr=b&spr=https"))
	if authn.VerifyStorageSAS(key, httpsOnly, now) {
		t.Fatal("spr=https must deny plain HTTP")
	}
	bothProto := sign(blobReq(http.MethodGet, "/blob/acct1/c1/hello.txt", "sp=r&se=2026-06-02T00:00:00Z&sv=2020-12-06&sr=b&spr=https,http"))
	if !authn.VerifyStorageSAS(key, bothProto, now) {
		t.Fatal("spr=https,http must allow HTTP")
	}

	// Container SAS scope: signed for /blob/acct1/c1 works for blobs and
	// listing inside that container, but not for a sibling container.
	containerReq := sign(blobReq(http.MethodGet, "/blob/acct1/c1", "sp=rl&se=2026-06-02T00:00:00Z&sv=2020-12-06&sr=c"))
	containerQuery := containerReq.URL.RawQuery
	child := httptest.NewRequest(http.MethodGet, "/blob/acct1/c1/hello.txt?"+containerQuery, nil)
	if !authn.VerifyStorageSAS(key, child, now) {
		t.Fatal("container SAS should authorize child blob read")
	}
	list := httptest.NewRequest(http.MethodGet, "/blob/acct1/c1?restype=container&comp=list&"+containerQuery, nil)
	if !authn.VerifyStorageSAS(key, list, now) {
		t.Fatal("container SAS should authorize blob list with sp=rl")
	}
	other := httptest.NewRequest(http.MethodGet, "/blob/acct1/other/hello.txt?"+containerQuery, nil)
	if authn.VerifyStorageSAS(key, other, now) {
		t.Fatal("container SAS must not cross containers")
	}
	// Blob SAS is bound to the exact blob path.
	blobSasQuery := valid.URL.RawQuery
	otherBlob := httptest.NewRequest(http.MethodGet, "/blob/acct1/c1/other.txt?"+blobSasQuery, nil)
	if authn.VerifyStorageSAS(key, otherBlob, now) {
		t.Fatal("blob SAS must not authorize another blob")
	}
	containerOnly := httptest.NewRequest(http.MethodGet, "/blob/acct1/c1?restype=container&comp=list&"+blobSasQuery, nil)
	if authn.VerifyStorageSAS(key, containerOnly, now) {
		t.Fatal("blob SAS must not authorize container list")
	}

	// Account SAS (with 2020-12-06+ trailing signed encryption scope line).
	signAccount := func(query string) string {
		vals := httptest.NewRequest(http.MethodGet, "/?"+query, nil).URL.Query()
		fields := []string{
			"acct1", vals.Get("sp"), vals.Get("ss"), vals.Get("srt"),
			vals.Get("st"), vals.Get("se"), vals.Get("sip"), vals.Get("spr"),
			vals.Get("sv"), vals.Get("ses"),
		}
		sts := strings.Join(fields, "\n") + "\n"
		raw, _ := base64.StdEncoding.DecodeString(key)
		mac := hmac.New(sha256.New, raw)
		_, _ = mac.Write([]byte(sts))
		return query + "&sig=" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	acctQuery := signAccount("sp=rl&ss=b&srt=sco&se=2026-06-02T00:00:00Z&sv=2022-11-02")
	listContainers := httptest.NewRequest(http.MethodGet, "/blob/acct1?restype=container&comp=list&"+acctQuery, nil)
	if !authn.VerifyStorageSAS(key, listContainers, now) {
		t.Fatal("account SAS should authorize list containers")
	}
	blobRead := httptest.NewRequest(http.MethodGet, "/blob/acct1/c1/hello.txt?"+acctQuery, nil)
	if !authn.VerifyStorageSAS(key, blobRead, now) {
		t.Fatal("account SAS should authorize object read")
	}
	writeDenied := httptest.NewRequest(http.MethodPut, "/blob/acct1/c1/new.txt?"+acctQuery, nil)
	if authn.VerifyStorageSAS(key, writeDenied, now) {
		t.Fatal("account SAS sp=rl must deny object write")
	}
	wrongService := httptest.NewRequest(http.MethodGet, "/blob/acct1/c1/hello.txt?"+signAccount("sp=rl&ss=q&srt=sco&se=2026-06-02T00:00:00Z&sv=2022-11-02"), nil)
	if authn.VerifyStorageSAS(key, wrongService, now) {
		t.Fatal("account SAS ss=q must deny blob")
	}

	// Queue service SAS.
	queuePeek := sign(httptest.NewRequest(http.MethodGet, "/queue/acct1/q1?peekonly=true&sp=r&se=2026-06-02T00:00:00Z&sv=2022-11-02", nil))
	if !authn.VerifyStorageSAS(key, queuePeek, now) {
		t.Fatal("queue peek SAS")
	}
	queueAdd := sign(httptest.NewRequest(http.MethodPost, "/queue/acct1/q1?sp=a&se=2026-06-02T00:00:00Z&sv=2022-11-02", nil))
	if !authn.VerifyStorageSAS(key, queueAdd, now) {
		t.Fatal("queue add SAS")
	}
	queueAddDenied := httptest.NewRequest(http.MethodPost, "/queue/acct1/q1?"+queuePeek.URL.RawQuery, nil)
	if authn.VerifyStorageSAS(key, queueAddDenied, now) {
		t.Fatal("queue peek SAS must deny add")
	}
	queueOther := httptest.NewRequest(http.MethodGet, "/queue/acct1/other?peekonly=true&"+queuePeek.URL.RawQuery, nil)
	if authn.VerifyStorageSAS(key, queueOther, now) {
		t.Fatal("queue SAS must not cross queues")
	}

	// Table service SAS canonicalizes the table name lowercase and validates tn.
	tableReq := sign(httptest.NewRequest(http.MethodGet, "/table/acct1/Tbl/p/r?sp=r&se=2026-06-02T00:00:00Z&sv=2019-02-02&tn=tbl", nil))
	if !authn.VerifyStorageSAS(key, tableReq, now) {
		t.Fatal("table query SAS")
	}
	tableDenied := httptest.NewRequest(http.MethodPost, "/table/acct1/Tbl?sp=r&se=2026-06-02T00:00:00Z&sv=2019-02-02&tn=tbl&sig="+tableReq.URL.Query().Get("sig"), nil)
	if authn.VerifyStorageSAS(key, tableDenied, now) {
		t.Fatal("table sp=r must deny insert")
	}
	tableTN := httptest.NewRequest(http.MethodGet, "/table/acct1/Tbl/p/r?sp=r&se=2026-06-02T00:00:00Z&sv=2019-02-02&tn=other&sig="+tableReq.URL.Query().Get("sig"), nil)
	if authn.VerifyStorageSAS(key, tableTN, now) {
		t.Fatal("table SAS tn mismatch must deny")
	}

	// Legacy custom lab SAS (sp/st/se/path, no sv) is no longer accepted.
	legacySTS := "sp=r\n\n2026-06-02T00:00:00Z\n/blob/acct1/c1/hello.txt"
	raw, _ := base64.StdEncoding.DecodeString(key)
	mac := hmac.New(sha256.New, raw)
	_, _ = mac.Write([]byte(legacySTS))
	legacy := httptest.NewRequest(http.MethodGet, "/blob/acct1/c1/hello.txt?sp=r&se=2026-06-02T00:00:00Z&sig="+base64.StdEncoding.EncodeToString(mac.Sum(nil)), nil)
	if authn.VerifyStorageSAS(key, legacy, now) {
		t.Fatal("legacy custom SAS must be rejected")
	}

	if !authn.SASPermits("l", http.MethodGet, "/blob/acct1/c1") {
		t.Fatal("list")
	}
	if authn.SASPermits("", http.MethodGet, "/blob/acct1/c1/b") {
		t.Fatal("empty sp")
	}
	if _, ok := authn.ParseSASExpiry("1"); ok {
		t.Fatal("unix-like se is not a Storage timestamp")
	}
}

func TestAudienceAllowAndHashLookup(t *testing.T) {
	graph := authn.Principal{ID: "u", Audiences: []string{authn.AudienceGraph}, Issuer: "http://127.0.0.1:4599/tid/v2.0"}
	if !graph.AllowsGraph() || graph.AllowsARM() {
		t.Fatal("graph aud")
	}
	arm := authn.Principal{ID: "u", Audiences: []string{authn.AudienceARM + "/"}, Issuer: "http://127.0.0.1:4599/tid/v2.0"}
	if !arm.AllowsARM() || arm.AllowsGraph() {
		t.Fatal("arm aud")
	}
	iss := "http://127.0.0.1:4599/tid/v2.0"
	issuerAud := authn.Principal{ID: "u", Audiences: []string{iss}, Issuer: iss}
	if issuerAud.AllowsGraph() || issuerAud.AllowsARM() {
		t.Fatal("issuer as aud")
	}
	if (authn.Principal{ID: "u"}).AllowsGraph() || (authn.Principal{ID: "u"}).AllowsARM() {
		t.Fatal("empty aud")
	}
	if !(authn.Principal{ID: "root", IsRoot: true}).AllowsGraph() || !(authn.Principal{ID: "root", IsRoot: true}).AllowsARM() {
		t.Fatal("root")
	}
	vault := authn.Principal{ID: "u", Audiences: []string{authn.AudienceVault}}
	if !vault.AllowsVault() || vault.AllowsAppConfig() || vault.AllowsCosmos() {
		t.Fatal("vault aud")
	}
	cfg := authn.Principal{ID: "u", Audiences: []string{authn.AudienceAppConfig}}
	if !cfg.AllowsAppConfig() || cfg.AllowsARM() {
		t.Fatal("appconfig aud")
	}
	cosmos := authn.Principal{ID: "u", Audiences: []string{authn.AudienceARM}}
	if !cosmos.AllowsCosmos() || cosmos.AllowsAppConfig() {
		t.Fatal("cosmos accepts ARM theatre")
	}

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tok, err := authn.EncodeRS256JWT(key, "kid1", map[string]any{
		"aud": authn.AudienceARM,
		"iss": "http://127.0.0.1:4599/tid/v2.0",
		"oid": "user1",
		"exp": float64(now.Add(time.Hour).Unix()),
	})
	if err != nil {
		t.Fatal(err)
	}
	a := &authn.Authenticator{Tokens: tokenStore{id: "user1", ok: true}}
	p, err := a.AuthenticateToken(tok)
	if err != nil || p.ID != "user1" {
		t.Fatalf("%+v %v", p, err)
	}
	if !p.AllowsARM() || p.AllowsGraph() {
		t.Fatalf("hash lookup skipped aud: %+v", p)
	}
	reg := authn.Principal{ID: "u", Audiences: []string{authn.AudienceACR}}
	if !reg.AllowsRegistry() || reg.AllowsARM() || reg.AllowsGraph() {
		t.Fatal("acr aud")
	}
	if !(authn.Principal{ID: "opaque"}).AllowsRegistry() {
		t.Fatal("opaque hashed token")
	}
	if (authn.Principal{ID: "u", Audiences: []string{authn.AudienceGraph}}).AllowsRegistry() {
		t.Fatal("graph must not registry")
	}
	if !authn.IsRegistryDataPath("/v2/") || !authn.IsRegistryDataPath("/v2") || !authn.IsRegistryDataPath("/oauth2/token") {
		t.Fatal("registry data path")
	}
	if authn.IsRegistryDataPath("/subscriptions/x") || authn.IsPublicPath("/v2/") {
		t.Fatal("v2 is challenge-handled, not directory public")
	}
	if _, err := a.AuthenticateToken("not.a.jwt"); err != authn.ErrUnauthenticated {
		t.Fatalf("unparseable jwt on hash hit: %v", err)
	}
}
