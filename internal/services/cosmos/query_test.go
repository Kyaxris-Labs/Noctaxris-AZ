package cosmos_test

import (
	"encoding/json"
	"io"
	"math"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/services/cosmos"
)

var cosmosQueryDocSet = []string{
	`{"id":"d1","name":"Alice","age":30,"score":9.5,"active":true,"tags":["admin","ops"],"address":{"city":"Seattle","zip":null},"store_code":"A","amount":10,"meta":{"tier":1}}`,
	`{"id":"d2","name":"bob","age":25,"score":7.25,"active":false,"tags":[],"address":{"city":"Portland"},"store_code":"A","amount":20}`,
	`{"id":"d3","name":"Charlie","age":22,"score":5,"active":true,"tags":["user"],"store_code":"B","amount":30}`,
	`{"id":"d4","name":"alice","age":35,"score":null,"active":false,"tags":["admin"],"address":{"city":"Austin"},"store_code":"B","amount":40}`,
	`{"id":"d5","name":"Eve","active":true,"tags":[],"address":{"city":"Denver","zip":"98101"},"store_code":"A","amount":50,"score":3,"meta":{"tier":2}}`,
}

func evalCosmosQueryTest(t *testing.T, query string, params []any) []json.RawMessage {
	t.Helper()
	out, err := cosmos.EvaluateCosmosQuery(cosmosQueryDocSet, query, params)
	if err != nil {
		t.Fatalf("query %q returned error: %v", query, err)
	}
	return out
}

func requireCosmosQueryError(t *testing.T, query string, params []any) error {
	t.Helper()
	out, err := cosmos.EvaluateCosmosQuery(cosmosQueryDocSet, query, params)
	if err == nil {
		t.Fatalf("query %q unexpectedly succeeded with %d rows: %s", query, len(out), joinRaw(out))
	}
	return err
}

func joinRaw(rows []json.RawMessage) string {
	parts := make([]string, len(rows))
	for i, r := range rows {
		parts[i] = string(r)
	}
	return strings.Join(parts, ",")
}

func decodeCosmosMaps(t *testing.T, rows []json.RawMessage) []map[string]any {
	t.Helper()
	out := make([]map[string]any, 0, len(rows))
	for _, raw := range rows {
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("decode map %s: %v", raw, err)
		}
		out = append(out, m)
	}
	return out
}

func decodeCosmosScalars(t *testing.T, rows []json.RawMessage) []any {
	t.Helper()
	out := make([]any, 0, len(rows))
	for _, raw := range rows {
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			t.Fatalf("decode scalar %s: %v", raw, err)
		}
		out = append(out, v)
	}
	return out
}

func cosmosQueryIDs(t *testing.T, query string, params []any) []string {
	t.Helper()
	rows := decodeCosmosMaps(t, evalCosmosQueryTest(t, query, params))
	ids := make([]string, 0, len(rows))
	for _, m := range rows {
		id, _ := m["id"].(string)
		ids = append(ids, id)
	}
	return ids
}

func assertStringSlice(t *testing.T, name string, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %#v, want %#v", name, got, want)
	}
}

func TestCosmosQueryArithmeticAndPrecedence(t *testing.T) {
	rows := decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT c.id,
		c.amount + 5 AS plus,
		(c.amount + 5) * 2 AS paren,
		c.amount + 2 * 3 AS prec,
		c.amount - 5 AS minus,
		c.amount * 2 AS times,
		c.amount / 4 AS div,
		c.amount % 3 AS mod,
		-c.amount AS neg,
		+5 AS pos,
		c.amount / 0 AS dz
		FROM c WHERE c.id = 'd1'`, nil))
	if len(rows) != 1 {
		t.Fatalf("rows = %#v", rows)
	}
	want := map[string]any{
		"id":    "d1",
		"plus":  float64(15),
		"paren": float64(30),
		"prec":  float64(16),
		"minus": float64(5),
		"times": float64(20),
		"div":   float64(2.5),
		"mod":   float64(1),
		"neg":   float64(-10),
		"pos":   float64(5),
	}
	if !reflect.DeepEqual(rows[0], want) {
		t.Fatalf("row = %#v, want %#v", rows[0], want)
	}
	ids := cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.amount + 10 >= 30 ORDER BY c.id`, nil)
	assertStringSlice(t, "arithmetic filter ids", ids, []string{"d2", "d3", "d4", "d5"})
}

func TestCosmosQueryBooleanLogicAndConditions(t *testing.T) {
	ids := cosmosQueryIDs(t, `SELECT c.id FROM c WHERE (c.active = true OR c.id = 'd4') AND NOT c.store_code = 'B' ORDER BY c.id`, nil)
	assertStringSlice(t, "logic ids", ids, []string{"d1", "d5"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.active ORDER BY c.id`, nil)
	assertStringSlice(t, "boolean literal condition", ids, []string{"d1", "d3", "d5"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE NOT (c.active) AND c.id IN ('d2','d4','d1') ORDER BY c.id`, nil)
	assertStringSlice(t, "not parenthesized", ids, []string{"d2", "d4"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE NOT (c.age > 26) ORDER BY c.id`, nil)
	assertStringSlice(t, "not undefined excluded", ids, []string{"d2", "d3"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.active = true AND (c.store_code = 'A' OR c.amount >= 40) ORDER BY c.id`, nil)
	assertStringSlice(t, "nested or", ids, []string{"d1", "d5"})

	rows := decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT c.id, IIF(c.age >= 26, 'senior', 'junior') AS band FROM c WHERE c.id IN ('d1','d2') ORDER BY c.id`, nil))
	wantBands := []map[string]any{
		{"id": "d1", "band": "senior"},
		{"id": "d2", "band": "junior"},
	}
	if !reflect.DeepEqual(rows, wantBands) {
		t.Fatalf("iif rows = %#v", rows)
	}
	rows = decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT IIF(c.age > 26, 'old', 'young') AS band FROM c WHERE c.id = 'd5'`, nil))
	if len(rows) != 1 || rows[0]["band"] != "young" {
		t.Fatalf("iif undefined condition = %#v", rows)
	}
}

func TestCosmosQueryScalarFunctions(t *testing.T) {
	rows := decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT
		LENGTH(c.name) AS len,
		CONCAT(c.name, '-', c.store_code) AS cat,
		SUBSTRING(c.name, 1, 3) AS sub,
		SUBSTRING(c.name, 2) AS sub2,
		TRIM('  hi  ') AS tr,
		LTRIM('xxhi', 'x') AS ltr,
		RTRIM('hixx', 'x') AS rtr,
		TRIM('##hi##', '#') AS trc,
		REPLACE('foo-bar-foo', 'foo', 'baz') AS rep,
		REVERSE('abc') AS rev,
		INDEX_OF('hello', 'll') AS idx,
		INDEX_OF('hello', 'z') AS idxMiss,
		LEFT('hello', 2) AS lf,
		RIGHT('hello', 2) AS rt,
		LOWER('MiXeD') AS lo,
		UPPER('MiXeD') AS up,
		STRINGEQUALS('abc', 'ABC') AS seq,
		STRINGEQUALS('abc', 'ABC', true) AS seqIgnore,
		LIKE('abc%def', 'abc!%def', '!') AS likeEsc,
		ABS(-5) AS abs,
		CEILING(2.1) AS ceil,
		FLOOR(2.9) AS floor,
		ROUND(2.4) AS roundDown,
		ROUND(2.5) AS roundUp,
		SQRT(9) AS sqrt,
		POWER(2, 10) AS pow,
		SIGN(-3) AS sign,
		TOSTRING(c.age) AS ts,
		TOSTRING(true) AS tsb,
		TONUMBER('42.5') AS tn,
		TONUMBER(true) AS tnb,
		TOBOOL('true') AS tb,
		TOBOOL(0) AS tbf,
		IS_PRIMITIVE('x') AS prim,
		IS_FINITE_NUMBER(1.5) AS fin
		FROM c WHERE c.id = 'd1'`, nil))
	if len(rows) != 1 {
		t.Fatalf("rows = %#v", rows)
	}
	want := map[string]any{
		"len":       float64(5),
		"cat":       "Alice-A",
		"sub":       "lic",
		"sub2":      "ice",
		"tr":        "hi",
		"ltr":       "hi",
		"rtr":       "hi",
		"trc":       "hi",
		"rep":       "baz-bar-baz",
		"rev":       "cba",
		"idx":       float64(2),
		"idxMiss":   float64(-1),
		"lf":        "he",
		"rt":        "lo",
		"lo":        "mixed",
		"up":        "MIXED",
		"seq":       false,
		"seqIgnore": true,
		"likeEsc":   true,
		"abs":       float64(5),
		"ceil":      float64(3),
		"floor":     float64(2),
		"roundDown": float64(2),
		"roundUp":   float64(3),
		"sqrt":      float64(3),
		"pow":       float64(1024),
		"sign":      float64(-1),
		"ts":        "30",
		"tsb":       "true",
		"tn":        float64(42.5),
		"tnb":       float64(1),
		"tb":        true,
		"tbf":       false,
		"prim":      true,
		"fin":       true,
	}
	if !reflect.DeepEqual(rows[0], want) {
		t.Fatalf("function row = %#v, want %#v", rows[0], want)
	}
}

func TestCosmosQueryTypeFunctionsAndNullSemantics(t *testing.T) {
	rows := decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT
		IS_NULL(c.address.zip) AS nullzip,
		IS_NULL(c.missing) AS nullmissing,
		IS_DEFINED(c.address) AS defaddr,
		IS_DEFINED(c.missing) AS defmissing,
		IS_NUMBER(c.age) AS num,
		IS_STRING(c.name) AS str,
		IS_BOOL(c.active) AS bo,
		IS_ARRAY(c.tags) AS arr,
		IS_OBJECT(c.address) AS obj,
		IS_OBJECT(c.tags) AS objfalse,
		ARRAY_LENGTH(c.tags) AS alen,
		ARRAY_LENGTH(c.missing) AS amiss
		FROM c WHERE c.id = 'd1'`, nil))
	if len(rows) != 1 {
		t.Fatalf("rows = %#v", rows)
	}
	want := map[string]any{
		"nullzip":     true,
		"nullmissing": true,
		"defaddr":     true,
		"defmissing":  false,
		"num":         true,
		"str":         true,
		"bo":          true,
		"arr":         true,
		"obj":         true,
		"objfalse":    false,
		"alen":        float64(2),
	}
	if !reflect.DeepEqual(rows[0], want) {
		t.Fatalf("type row = %#v, want %#v", rows[0], want)
	}

	ids := cosmosQueryIDs(t, `SELECT c.id FROM c WHERE NOT IS_DEFINED(c.address) ORDER BY c.id`, nil)
	assertStringSlice(t, "undefined address", ids, []string{"d3"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE IS_NULL(c.address.zip) ORDER BY c.id`, nil)
	assertStringSlice(t, "is_null zip", ids, []string{"d1", "d2", "d3", "d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.age IS NULL ORDER BY c.id`, nil)
	assertStringSlice(t, "is null age", ids, []string{"d5"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.age IS NOT NULL ORDER BY c.id`, nil)
	assertStringSlice(t, "is not null age", ids, []string{"d1", "d2", "d3", "d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.age != 25 ORDER BY c.id`, nil)
	assertStringSlice(t, "neq skips missing", ids, []string{"d1", "d3", "d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.score > 5 ORDER BY c.id`, nil)
	assertStringSlice(t, "gt skips null", ids, []string{"d1", "d2"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.name = 'alice'`, nil)
	assertStringSlice(t, "case sensitive name", ids, []string{"d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.Name = 'Alice'`, nil)
	assertStringSlice(t, "case sensitive missing key", ids, []string{})
	rows = decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT c.Id AS id FROM c WHERE c.id = 'd1'`, nil))
	if len(rows) != 1 || len(rows[0]) != 0 {
		t.Fatalf("missing projection key = %#v", rows)
	}
}

func TestCosmosQueryWherePredicates(t *testing.T) {
	ids := cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.age BETWEEN 26 AND 35 ORDER BY c.id`, nil)
	assertStringSlice(t, "between", ids, []string{"d1", "d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.age NOT BETWEEN 26 AND 35 ORDER BY c.id`, nil)
	assertStringSlice(t, "not between", ids, []string{"d2", "d3"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.name IN (LOWER('alice'), 'bob') ORDER BY c.id`, nil)
	assertStringSlice(t, "in expressions", ids, []string{"d2", "d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.name NOT IN (LOWER('alice'), 'bob') ORDER BY c.id`, nil)
	assertStringSlice(t, "not in expressions", ids, []string{"d1", "d3", "d5"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.amount IN (10, 20 + 20, 50) ORDER BY c.id`, nil)
	assertStringSlice(t, "in arithmetic", ids, []string{"d1", "d4", "d5"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.store_code IN (@a, @b) ORDER BY c.id`,
		[]any{map[string]any{"name": "@a", "value": "B"}, map[string]any{"name": "@b", "value": "Z"}})
	assertStringSlice(t, "in params", ids, []string{"d3", "d4"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE LIKE(c.name, 'A%') ORDER BY c.id`, nil)
	assertStringSlice(t, "like prefix case", ids, []string{"d1"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE LIKE(c.name, 'a%') ORDER BY c.id`, nil)
	assertStringSlice(t, "like lowercase", ids, []string{"d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE NOT (LIKE(c.name, '%e')) ORDER BY c.id`, nil)
	assertStringSlice(t, "not like suffix", ids, []string{"d2"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE LIKE(c.name, '___') ORDER BY c.id`, nil)
	assertStringSlice(t, "like underscores", ids, []string{"d2", "d5"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE ARRAY_CONTAINS(c.tags, 'admin') ORDER BY c.id`, nil)
	assertStringSlice(t, "array contains", ids, []string{"d1", "d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE NOT ARRAY_CONTAINS(c.tags, 'admin') ORDER BY c.id`, nil)
	assertStringSlice(t, "not array contains", ids, []string{"d2", "d3", "d5"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE CONTAINS(c.name, 'li') ORDER BY c.id`, nil)
	assertStringSlice(t, "contains", ids, []string{"d1", "d3", "d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE STARTSWITH(LOWER(c.name), 'a') ORDER BY c.id`, nil)
	assertStringSlice(t, "startswith lower", ids, []string{"d1", "d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE ENDSWITH(c.name, 'e') ORDER BY c.id`, nil)
	assertStringSlice(t, "endswith", ids, []string{"d1", "d3", "d4", "d5"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.age BETWEEN 20 AND 30 AND c.active = true ORDER BY c.id`, nil)
	assertStringSlice(t, "between and chained", ids, []string{"d1", "d3"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.tags[0] = 'admin' ORDER BY c.id`, nil)
	assertStringSlice(t, "array index", ids, []string{"d1", "d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c["store_code"] = 'B' ORDER BY c.id`, nil)
	assertStringSlice(t, "bracket property accessor", ids, []string{"d3", "d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c WHERE c.meta.tier = 2`, nil)
	assertStringSlice(t, "nested path", ids, []string{"d5"})
}

func TestCosmosQueryProjectionsValueDistinctAndTop(t *testing.T) {
	rows := decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT c.id AS itemId, c.amount * 2 AS doubled FROM c WHERE c.id = 'd1'`, nil))
	want := []map[string]any{{"itemId": "d1", "doubled": float64(20)}}
	if !reflect.DeepEqual(rows, want) {
		t.Fatalf("alias projection = %#v", rows)
	}

	rows = decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT c AS doc FROM c WHERE c.id = 'd1'`, nil))
	if len(rows) != 1 || rows[0]["doc"] == nil {
		t.Fatalf("root document alias = %#v", rows)
	}

	rows = decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT c FROM c WHERE c.id = 'd1'`, nil))
	if len(rows) != 1 || rows[0]["id"] != "d1" {
		t.Fatalf("bare alias projection = %#v", rows)
	}

	scalars := decodeCosmosScalars(t, evalCosmosQueryTest(t, `SELECT VALUE c.name FROM c WHERE c.store_code = 'A' ORDER BY c.id`, nil))
	if !reflect.DeepEqual(scalars, []any{"Alice", "bob", "Eve"}) {
		t.Fatalf("value projection = %#v", scalars)
	}
	scalars = decodeCosmosScalars(t, evalCosmosQueryTest(t, `SELECT VALUE c.amount * 2 FROM c WHERE c.id = 'd1'`, nil))
	if !reflect.DeepEqual(scalars, []any{float64(20)}) {
		t.Fatalf("value arithmetic = %#v", scalars)
	}

	scalars = decodeCosmosScalars(t, evalCosmosQueryTest(t, `SELECT DISTINCT VALUE c.store_code FROM c ORDER BY c.store_code`, nil))
	if !reflect.DeepEqual(scalars, []any{"A", "B"}) {
		t.Fatalf("distinct value = %#v", scalars)
	}
	rows = decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT DISTINCT c.store_code AS s FROM c ORDER BY c.store_code`, nil))
	wantDistinct := []map[string]any{{"s": "A"}, {"s": "B"}}
	if !reflect.DeepEqual(rows, wantDistinct) {
		t.Fatalf("distinct projection = %#v", rows)
	}
	allDistinct := evalCosmosQueryTest(t, `SELECT DISTINCT * FROM c WHERE c.store_code = 'A'`, nil)
	if len(allDistinct) != 3 {
		t.Fatalf("distinct docs = %d", len(allDistinct))
	}

	ids := cosmosQueryIDs(t, `SELECT TOP @n c.id FROM c WHERE c.store_code = 'A' ORDER BY c.amount DESC`,
		[]any{map[string]any{"name": "@n", "value": float64(2)}})
	assertStringSlice(t, "top param", ids, []string{"d5", "d2"})
	if rows := evalCosmosQueryTest(t, `SELECT TOP 0 * FROM c`, nil); len(rows) != 0 {
		t.Fatalf("top 0 = %#v", rows)
	}
	ids = cosmosQueryIDs(t, `SELECT TOP 2 c.id FROM c ORDER BY c.amount DESC`, nil)
	assertStringSlice(t, "top order", ids, []string{"d5", "d4"})
}

func TestCosmosQueryOrderByOffsetLimit(t *testing.T) {
	ids := cosmosQueryIDs(t, `SELECT c.id FROM c ORDER BY c.store_code ASC, c.amount DESC`, nil)
	assertStringSlice(t, "multi key order", ids, []string{"d5", "d2", "d1", "d4", "d3"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c ORDER BY c.age ASC`, nil)
	assertStringSlice(t, "missing first asc", ids, []string{"d5", "d3", "d2", "d1", "d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c ORDER BY c.age DESC`, nil)
	assertStringSlice(t, "missing last desc", ids, []string{"d4", "d1", "d2", "d3", "d5"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c ORDER BY c.score ASC`, nil)
	assertStringSlice(t, "null first asc", ids, []string{"d4", "d5", "d3", "d2", "d1"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c ORDER BY c.score DESC`, nil)
	assertStringSlice(t, "null last desc", ids, []string{"d1", "d2", "d3", "d5", "d4"})

	ids = cosmosQueryIDs(t, `SELECT c.id FROM c ORDER BY c.amount ASC OFFSET 1 LIMIT 2`, nil)
	assertStringSlice(t, "offset limit asc", ids, []string{"d2", "d3"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c ORDER BY c.amount DESC OFFSET 0 LIMIT 3`, nil)
	assertStringSlice(t, "offset zero limit desc", ids, []string{"d5", "d4", "d3"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c ORDER BY c.amount ASC OFFSET @o LIMIT @l`,
		[]any{map[string]any{"name": "@o", "value": float64(2)}, map[string]any{"name": "@l", "value": float64(2)}})
	assertStringSlice(t, "param offset limit", ids, []string{"d3", "d4"})
	ids = cosmosQueryIDs(t, `SELECT c.id FROM c OFFSET 1 LIMIT 2`, nil)
	assertStringSlice(t, "offset limit without order", ids, []string{"d2", "d3"})
	if rows := evalCosmosQueryTest(t, `SELECT c.id FROM c OFFSET 10 LIMIT 2`, nil); len(rows) != 0 {
		t.Fatalf("offset beyond = %#v", rows)
	}
	if rows := evalCosmosQueryTest(t, `SELECT c.id FROM c OFFSET 0 LIMIT 0`, nil); len(rows) != 0 {
		t.Fatalf("limit zero = %#v", rows)
	}
}

func TestCosmosQueryAggregates(t *testing.T) {
	rows := decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT COUNT(1) AS cnt, SUM(c.amount) AS total,
		AVG(c.amount) AS avg, MIN(c.amount) AS min, MAX(c.amount) AS max
		FROM c WHERE c.store_code = 'A'`, nil))
	if len(rows) != 1 {
		t.Fatalf("aggregate rows = %#v", rows)
	}
	row := rows[0]
	if row["cnt"] != float64(3) || row["total"] != float64(80) ||
		row["min"] != float64(10) || row["max"] != float64(50) {
		t.Fatalf("aggregate row = %#v", row)
	}
	avg, ok := row["avg"].(float64)
	if !ok || math.Abs(avg-80.0/3.0) > 1e-9 {
		t.Fatalf("avg = %#v", row["avg"])
	}

	assertScalar := func(query string, want string) {
		t.Helper()
		out := evalCosmosQueryTest(t, query, nil)
		if len(out) != 1 || string(out[0]) != want {
			t.Fatalf("%q = %s, want %s", query, joinRaw(out), want)
		}
	}
	assertScalar(`SELECT VALUE SUM(c.amount) FROM c`, `150`)
	assertScalar(`SELECT VALUE COUNT(*) FROM c`, `5`)
	assertScalar(`SELECT VALUE COUNT(c.score) FROM c`, `4`)
	assertScalar(`SELECT VALUE COUNT(DISTINCT c.store_code) FROM c`, `2`)
	assertScalar(`SELECT VALUE COUNT(DISTINCT c.active) FROM c`, `2`)
	assertScalar(`SELECT VALUE AVG(c.amount) FROM c WHERE c.store_code = 'Z'`, `null`)
	assertScalar(`SELECT VALUE SUM(c.amount) FROM c WHERE c.store_code = 'Z'`, `0`)
	assertScalar(`SELECT VALUE MIN(c.amount) FROM c WHERE c.store_code = 'Z'`, `null`)
	assertScalar(`SELECT VALUE MIN(c.name) FROM c`, `"Alice"`)
	assertScalar(`SELECT VALUE MAX(c.name) FROM c`, `"bob"`)

	rows = decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT COUNT(1) FROM c`, nil))
	if len(rows) != 1 || rows[0]["$1"] != float64(5) {
		t.Fatalf("default aggregate alias = %#v", rows)
	}
	rows = decodeCosmosMaps(t, evalCosmosQueryTest(t, `SELECT COUNT(*) AS total FROM c`, nil))
	if len(rows) != 1 || rows[0]["total"] != float64(5) {
		t.Fatalf("aggregate alias = %#v", rows)
	}
	if rows := evalCosmosQueryTest(t, `SELECT VALUE COUNT(1) FROM c OFFSET 1 LIMIT 1`, nil); len(rows) != 0 {
		t.Fatalf("aggregate offset = %#v", rows)
	}
	scalar := decodeCosmosScalars(t, evalCosmosQueryTest(t, `SELECT VALUE COUNT(1) FROM c OFFSET 0 LIMIT 1`, nil))
	if !reflect.DeepEqual(scalar, []any{float64(5)}) {
		t.Fatalf("aggregate offset zero = %#v", scalar)
	}
}

func TestCosmosQueryErrorsForInvalidSyntaxAndUnsupportedClauses(t *testing.T) {
	queries := []string{
		`SELECT FROM c`,
		`SELECT * c`,
		`SELECT * FROM`,
		`SELECT * FROM c WHERE`,
		`SELECT * FROM c WHERE c.id = `,
		`SELECT * FROM c WHERE c.id = 'unterminated`,
		`SELECT * FROM c WHERE (c.id = 'd1'`,
		`SELECT * FROM c WHERE c.id = 'd1')`,
		`SELECT * FROM c WHERE c.id = 'd1' garbage`,
		`SELECT * FROM c WHERE c.id IN ()`,
		`SELECT * FROM c WHERE c.id IN ('d1',)`,
		`SELECT * FROM c WHERE c.age BETWEEN 1 OR c.age = 2`,
		`SELECT * FROM c WHERE c.age IS 5`,
		`SELECT * FROM c WHERE LOWER(c.name, 1) = 'x'`,
		`SELECT * FROM c WHERE UNKNOWN_FN(c.id) = 'x'`,
		`SELECT * FROM c WHERE ABS() > 1`,
		`SELECT * FROM c WHERE REPLACE(c.name, 'a') = 'x'`,
		`SELECT * FROM c WHERE IIF(c.active, 1) > 0`,
		`SELECT * FROM c WHERE ARRAY_LENGTH(c.tags, 1) = 2`,
		`SELECT COUNT() FROM c`,
		`SELECT SUM(*) FROM c`,
		`SELECT COUNT(DISTINCT *) FROM c`,
		`SELECT COUNT(1), c.id FROM c`,
		`SELECT VALUE c.id, c.name FROM c`,
		`SELECT * FROM c WHERE EXISTS(SELECT VALUE 1 FROM c.tags)`,
		`SELECT * FROM c JOIN t IN c.tags`,
		`SELECT * FROM c JOIN`,
		`SELECT * FROM c GROUP BY c.store_code`,
		`SELECT * FROM c ORDER BY`,
		`SELECT * FROM c ORDER BY c.id ASC,`,
		`SELECT * FROM c ORDER BY ASC`,
		`SELECT * FROM c OFFSET 1`,
		`SELECT * FROM c LIMIT 2`,
		`SELECT TOP 1 * FROM c OFFSET 0 LIMIT 1`,
		`SELECT TOP -1 * FROM c`,
		`SELECT TOP 1.5 * FROM c`,
		`SELECT * FROM c WHERE c.age > 1e`,
		`SELECT * FROM c WHERE c.age > 1.`,
		`SELECT * FROM c WHERE c.id = @missing`,
		`SELECT * FROM c WHERE c.id = 'd1' ; SELECT * FROM c`,
		`SELECT * FROM c ORDER BY c.id OFFSET @bad LIMIT 1`,
	}
	for _, q := range queries {
		requireCosmosQueryError(t, q, nil)
	}
	requireCosmosQueryError(t, `SELECT TOP @n * FROM c`, []any{map[string]any{"name": "@n", "value": float64(-1)}})
	requireCosmosQueryError(t, `SELECT TOP @n * FROM c`, []any{map[string]any{"name": "@n", "value": "two"}})
	requireCosmosQueryError(t, `SELECT * FROM c ORDER BY c.id OFFSET @o LIMIT 1`,
		[]any{map[string]any{"name": "@o", "value": float64(1.5)}})
	requireCosmosQueryError(t, `SELECT * FROM c ORDER BY c.id OFFSET 0 LIMIT @l`,
		[]any{map[string]any{"name": "@l", "value": "two"}})
}

func TestCosmosQueryHandlerReturnsBadRequestForQueryErrors(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	key, err := st.UpsertCosmosAccount("sub", "rg", "cdb", "eastus")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCosmosDatabase("cdb", "db1"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateCosmosContainer("cdb", "db1", "c1", "/id"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertCosmosItem("cdb", "db1", "c1", "d1", "d1", `{"id":"d1","value":1}`); err != nil {
		t.Fatal(err)
	}
	h := &cosmos.Handler{Store: st, Auth: &authn.Authenticator{RootClientID: "root", RootAccessToken: "tok"}}
	srv := newCosmosTestServer(t, h)
	postQuery := func(query string) (int, string) {
		t.Helper()
		body := `{"query":` + mustJSONString(t, query) + `}`
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/cosmos/cdb/dbs/db1/colls/c1/docs", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/query+json")
		req.Header.Set("x-ms-documentdb-isquery", "true")
		req.Header.Set("x-ms-cosmos-account-key", key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(raw)
	}
	for _, q := range []string{
		`SELECT * FROM c GROUP BY c.id`,
		`SELECT * FROM c WHERE LOWER(c.id, 1) = 'd1'`,
		`SELECT * FROM c WHERE`,
	} {
		code, body := postQuery(q)
		if code != http.StatusBadRequest || !strings.Contains(body, "BadRequest") {
			t.Fatalf("query %q status=%d body=%s", q, code, body)
		}
	}
	code, body := postQuery(`SELECT c.id FROM c WHERE c.value + 1 = 2`)
	if code != http.StatusOK || !strings.Contains(body, `"d1"`) || !strings.Contains(body, `"_count":1`) {
		t.Fatalf("valid query status=%d body=%s", code, body)
	}
}

func mustJSONString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
