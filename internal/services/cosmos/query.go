package cosmos

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

type qToken struct {
	kind string // ident, string, number, param, op, punct
	text string
	num  float64
}

func tokenizeQuery(query string) ([]qToken, error) {
	var out []qToken
	i := 0
	for i < len(query) {
		c := query[i]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' {
			i++
			continue
		}
		if c == '\'' || c == '"' {
			quote := c
			i++
			var b strings.Builder
			closed := false
			for i < len(query) {
				ch := query[i]
				if ch == '\\' && i+1 < len(query) {
					esc := query[i+1]
					switch esc {
					case 'n':
						b.WriteByte('\n')
					case 't':
						b.WriteByte('\t')
					case 'r':
						b.WriteByte('\r')
					case 'b':
						b.WriteByte('\b')
					case 'f':
						b.WriteByte('\f')
					default:
						b.WriteByte(esc)
					}
					i += 2
					continue
				}
				if ch == quote {
					if i+1 < len(query) && query[i+1] == quote {
						b.WriteByte(quote)
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				b.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, errors.New("unterminated string literal")
			}
			out = append(out, qToken{kind: "string", text: b.String()})
			continue
		}
		if c == '@' {
			j := i + 1
			for j < len(query) && isQueryIdentChar(query[j]) {
				j++
			}
			if j == i+1 {
				return nil, errors.New("invalid parameter token")
			}
			out = append(out, qToken{kind: "param", text: strings.ToLower(query[i:j])})
			i = j
			continue
		}
		if c >= '0' && c <= '9' {
			start := i
			for i < len(query) && query[i] >= '0' && query[i] <= '9' {
				i++
			}
			if i < len(query) && query[i] == '.' {
				if i+1 >= len(query) || query[i+1] < '0' || query[i+1] > '9' {
					return nil, errors.New("invalid number literal")
				}
				i++
				for i < len(query) && query[i] >= '0' && query[i] <= '9' {
					i++
				}
			}
			if i < len(query) && (query[i] == 'e' || query[i] == 'E') {
				i++
				if i < len(query) && (query[i] == '+' || query[i] == '-') {
					i++
				}
				expStart := i
				for i < len(query) && query[i] >= '0' && query[i] <= '9' {
					i++
				}
				if i == expStart {
					return nil, errors.New("invalid number literal")
				}
			}
			if i < len(query) && (isQueryIdentStart(query[i]) || query[i] == '.') {
				return nil, errors.New("invalid number literal")
			}
			raw := query[start:i]
			n, err := strconv.ParseFloat(raw, 64)
			if err != nil {
				return nil, err
			}
			out = append(out, qToken{kind: "number", text: raw, num: n})
			continue
		}
		if isQueryIdentStart(c) {
			j := i + 1
			for j < len(query) && isQueryIdentChar(query[j]) {
				j++
			}
			out = append(out, qToken{kind: "ident", text: query[i:j]})
			i = j
			continue
		}
		if i+1 < len(query) {
			two := query[i : i+2]
			if two == "<=" || two == ">=" || two == "<>" || two == "!=" {
				out = append(out, qToken{kind: "op", text: two})
				i += 2
				continue
			}
		}
		switch c {
		case '=', '<', '>', '+', '-', '*', '/', '%':
			out = append(out, qToken{kind: "op", text: string(c)})
		case '(', ')', ',', '.', '[', ']':
			out = append(out, qToken{kind: "punct", text: string(c)})
		default:
			return nil, errors.New("unexpected character in query")
		}
		i++
	}
	return out, nil
}

func isQueryIdentStart(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$'
}

func isQueryIdentChar(c byte) bool {
	return isQueryIdentStart(c) || (c >= '0' && c <= '9')
}

func tokenUpper(t qToken) string {
	if t.kind != "ident" {
		return ""
	}
	return strings.ToUpper(t.text)
}

type qParamValue struct {
	value any
}

type qResult struct {
	val     any
	defined bool
}

func qDefined(v any) qResult { return qResult{val: v, defined: true} }
func qUndefined() qResult    { return qResult{} }
func qTruth(r qResult) (bool, bool) {
	if !r.defined {
		return false, false
	}
	b, ok := r.val.(bool)
	if !ok {
		return false, false
	}
	return b, true
}

type qEvalCtx struct {
	params map[string]qParamValue
	alias  string
}

type qExpr interface {
	eval(doc map[string]any, ctx *qEvalCtx) qResult
}

type qLiteralExpr struct {
	value any
}

func (e qLiteralExpr) eval(map[string]any, *qEvalCtx) qResult {
	return qDefined(e.value)
}

type qParamExpr struct {
	name string
}

func (e qParamExpr) eval(_ map[string]any, ctx *qEvalCtx) qResult {
	p, ok := ctx.params[e.name]
	if !ok {
		return qUndefined()
	}
	return qDefined(p.value)
}

type qPathStep struct {
	key     string
	index   int
	isIndex bool
}

type qPathExpr struct {
	root  string
	steps []qPathStep
}

func pathRootIsAlias(root, alias string) bool {
	if strings.EqualFold(root, alias) || strings.EqualFold(root, "c") || strings.EqualFold(root, "root") {
		return true
	}
	return false
}

func (e qPathExpr) eval(doc map[string]any, ctx *qEvalCtx) qResult {
	var cur any
	alias := ctx.alias
	if alias == "" {
		alias = "c"
	}
	if pathRootIsAlias(e.root, alias) {
		cur = doc
	} else {
		if doc == nil {
			return qUndefined()
		}
		v, ok := doc[e.root]
		if !ok {
			return qUndefined()
		}
		cur = v
	}
	for _, st := range e.steps {
		if st.isIndex {
			arr, ok := cur.([]any)
			if !ok || st.index < 0 || st.index >= len(arr) {
				return qUndefined()
			}
			cur = arr[st.index]
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return qUndefined()
		}
		v, ok := m[st.key]
		if !ok {
			return qUndefined()
		}
		cur = v
	}
	return qDefined(cur)
}

func (e qPathExpr) defaultAlias() string {
	if len(e.steps) == 0 {
		return e.root
	}
	last := e.steps[len(e.steps)-1]
	if last.isIndex {
		return ""
	}
	return last.key
}

type qUnaryExpr struct {
	op      string
	operand qExpr
}

func (e qUnaryExpr) eval(doc map[string]any, ctx *qEvalCtx) qResult {
	r := e.operand.eval(doc, ctx)
	if !r.defined || r.val == nil {
		return qUndefined()
	}
	n, ok := qNumber(r.val)
	if !ok {
		return qUndefined()
	}
	switch e.op {
	case "-":
		return qDefined(-n)
	case "+":
		return qDefined(n)
	}
	return qUndefined()
}

type qBinaryExpr struct {
	op          string
	left, right qExpr
}

func (e qBinaryExpr) eval(doc map[string]any, ctx *qEvalCtx) qResult {
	l := e.left.eval(doc, ctx)
	r := e.right.eval(doc, ctx)
	if !l.defined || !r.defined || l.val == nil || r.val == nil {
		return qUndefined()
	}
	ln, lok := qNumber(l.val)
	rn, rok := qNumber(r.val)
	if !lok || !rok {
		return qUndefined()
	}
	var result float64
	switch e.op {
	case "+":
		result = ln + rn
	case "-":
		result = ln - rn
	case "*":
		result = ln * rn
	case "/":
		if rn == 0 {
			return qUndefined()
		}
		result = ln / rn
	case "%":
		if rn == 0 {
			return qUndefined()
		}
		result = math.Mod(ln, rn)
	default:
		return qUndefined()
	}
	if math.IsNaN(result) || math.IsInf(result, 0) {
		return qUndefined()
	}
	return qDefined(result)
}

type qCompareExpr struct {
	op          string
	left, right qExpr
}

func qNumber(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case float32:
		return float64(t), true
	case int:
		return float64(t), true
	case int32:
		return float64(t), true
	case int64:
		return float64(t), true
	case uint:
		return float64(t), true
	case uint64:
		return float64(t), true
	case json.Number:
		f, err := t.Float64()
		return f, err == nil
	}
	return 0, false
}

func qEqual(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if an, ok := qNumber(a); ok {
		if bn, ok := qNumber(b); ok {
			return an == bn
		}
	}
	if ab, ok := a.(bool); ok {
		if bb, ok := b.(bool); ok {
			return ab == bb
		}
	}
	if as, ok := a.(string); ok {
		if bs, ok := b.(string); ok {
			return as == bs
		}
	}
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

func qOrderCompare(a, b any) (int, bool) {
	if an, ok := qNumber(a); ok {
		if bn, ok := qNumber(b); ok {
			switch {
			case an < bn:
				return -1, true
			case an > bn:
				return 1, true
			default:
				return 0, true
			}
		}
		return 0, false
	}
	if as, ok := a.(string); ok {
		if bs, ok := b.(string); ok {
			return strings.Compare(as, bs), true
		}
		return 0, false
	}
	if ab, ok := a.(bool); ok {
		if bb, ok := b.(bool); ok {
			switch {
			case ab == bb:
				return 0, true
			case !ab:
				return -1, true
			default:
				return 1, true
			}
		}
		return 0, false
	}
	return 0, false
}

func qOrderTypeRank(v any) int {
	switch v.(type) {
	case nil:
		return 0
	case bool:
		return 1
	case float64, float32, int, int32, int64, uint, uint64, json.Number:
		if _, ok := qNumber(v); ok {
			return 2
		}
		return -1
	case string:
		return 3
	case []any:
		return 4
	case map[string]any:
		return 5
	default:
		return -1
	}
}

func qOrderByCompare(a, b any) (int, bool) {
	ra, rb := qOrderTypeRank(a), qOrderTypeRank(b)
	if ra < 0 || rb < 0 {
		return 0, false
	}
	if ra != rb {
		if ra < rb {
			return -1, true
		}
		return 1, true
	}
	switch ra {
	case 0:
		return 0, true
	case 1:
		ab, _ := a.(bool)
		bb, _ := b.(bool)
		switch {
		case ab == bb:
			return 0, true
		case !ab:
			return -1, true
		default:
			return 1, true
		}
	case 2:
		an, _ := qNumber(a)
		bn, _ := qNumber(b)
		switch {
		case an < bn:
			return -1, true
		case an > bn:
			return 1, true
		default:
			return 0, true
		}
	case 3:
		as, _ := a.(string)
		bs, _ := b.(string)
		return strings.Compare(as, bs), true
	default:
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		return bytes.Compare(ja, jb), true
	}
}

func (e qCompareExpr) eval(doc map[string]any, ctx *qEvalCtx) qResult {
	l := e.left.eval(doc, ctx)
	r := e.right.eval(doc, ctx)
	if !l.defined || !r.defined {
		return qUndefined()
	}
	switch e.op {
	case "=":
		return qDefined(qEqual(l.val, r.val))
	case "!=", "<>":
		return qDefined(!qEqual(l.val, r.val))
	case "<", "<=", ">", ">=":
		cmp, ok := qOrderCompare(l.val, r.val)
		if !ok {
			return qUndefined()
		}
		switch e.op {
		case "<":
			return qDefined(cmp < 0)
		case "<=":
			return qDefined(cmp <= 0)
		case ">":
			return qDefined(cmp > 0)
		case ">=":
			return qDefined(cmp >= 0)
		}
	}
	return qUndefined()
}

type qLogicalExpr struct {
	op          string
	left, right qExpr
}

func (e qLogicalExpr) eval(doc map[string]any, ctx *qEvalCtx) qResult {
	l, ldef := qTruth(e.left.eval(doc, ctx))
	if e.op == "AND" {
		if ldef && !l {
			return qDefined(false)
		}
		r, rdef := qTruth(e.right.eval(doc, ctx))
		if rdef && !r {
			return qDefined(false)
		}
		if ldef && rdef && l && r {
			return qDefined(true)
		}
		return qUndefined()
	}
	if ldef && l {
		return qDefined(true)
	}
	r, rdef := qTruth(e.right.eval(doc, ctx))
	if rdef && r {
		return qDefined(true)
	}
	if ldef && rdef && !l && !r {
		return qDefined(false)
	}
	return qUndefined()
}

type qNotExpr struct {
	operand qExpr
}

func (e qNotExpr) eval(doc map[string]any, ctx *qEvalCtx) qResult {
	b, def := qTruth(e.operand.eval(doc, ctx))
	if !def {
		return qUndefined()
	}
	return qDefined(!b)
}

type qBetweenExpr struct {
	expr      qExpr
	low, high qExpr
	negate    bool
}

func (e qBetweenExpr) eval(doc map[string]any, ctx *qEvalCtx) qResult {
	x := e.expr.eval(doc, ctx)
	lo := e.low.eval(doc, ctx)
	hi := e.high.eval(doc, ctx)
	if !x.defined || !lo.defined || !hi.defined {
		return qUndefined()
	}
	cmpLo, okLo := qOrderCompare(x.val, lo.val)
	cmpHi, okHi := qOrderCompare(x.val, hi.val)
	if !okLo || !okHi {
		return qUndefined()
	}
	inRange := cmpLo >= 0 && cmpHi <= 0
	if e.negate {
		inRange = !inRange
	}
	return qDefined(inRange)
}

type qInExpr struct {
	lhs    qExpr
	values []qExpr
	negate bool
}

func (e qInExpr) eval(doc map[string]any, ctx *qEvalCtx) qResult {
	l := e.lhs.eval(doc, ctx)
	if !l.defined {
		return qUndefined()
	}
	found := false
	unknown := false
	for _, v := range e.values {
		r := v.eval(doc, ctx)
		if !r.defined {
			unknown = true
			continue
		}
		if qEqual(l.val, r.val) {
			found = true
			break
		}
	}
	if found {
		if e.negate {
			return qDefined(false)
		}
		return qDefined(true)
	}
	if unknown {
		return qUndefined()
	}
	if e.negate {
		return qDefined(true)
	}
	return qDefined(false)
}

type qIsNullExpr struct {
	expr   qExpr
	negate bool
}

func (e qIsNullExpr) eval(doc map[string]any, ctx *qEvalCtx) qResult {
	r := e.expr.eval(doc, ctx)
	isNull := !r.defined || r.val == nil
	if e.negate {
		return qDefined(!isNull)
	}
	return qDefined(isNull)
}

type qFuncSpec struct {
	min, max int // max < 0 means variadic
}

var qFuncSpecs = map[string]qFuncSpec{
	"LOWER":            {1, 1},
	"UPPER":            {1, 1},
	"LENGTH":           {1, 1},
	"CONCAT":           {1, -1},
	"SUBSTRING":        {2, 3},
	"TRIM":             {1, 2},
	"LTRIM":            {1, 2},
	"RTRIM":            {1, 2},
	"REPLACE":          {3, 3},
	"REVERSE":          {1, 1},
	"INDEX_OF":         {2, 2},
	"LEFT":             {2, 2},
	"RIGHT":            {2, 2},
	"STRINGEQUALS":     {2, 3},
	"CONTAINS":         {2, 2},
	"STARTSWITH":       {2, 2},
	"ENDSWITH":         {2, 2},
	"LIKE":             {2, 3},
	"ARRAY_CONTAINS":   {2, 3},
	"IS_DEFINED":       {1, 1},
	"IS_NULL":          {1, 1},
	"IS_NUMBER":        {1, 1},
	"IS_STRING":        {1, 1},
	"IS_BOOL":          {1, 1},
	"IS_ARRAY":         {1, 1},
	"IS_OBJECT":        {1, 1},
	"IS_PRIMITIVE":     {1, 1},
	"IS_FINITE_NUMBER": {1, 1},
	"ARRAY_LENGTH":     {1, 1},
	"TOSTRING":         {1, 1},
	"TONUMBER":         {1, 1},
	"TOBOOL":           {1, 1},
	"ABS":              {1, 1},
	"CEILING":          {1, 1},
	"FLOOR":            {1, 1},
	"ROUND":            {1, 1},
	"TRUNC":            {1, 1},
	"SQRT":             {1, 1},
	"SQUARE":           {1, 1},
	"POWER":            {2, 2},
	"EXP":              {1, 1},
	"LOG":              {1, 1},
	"LOG10":            {1, 1},
	"SIGN":             {1, 1},
	"PI":               {0, 0},
	"IIF":              {3, 3},
}

func checkQFuncArity(name string, argc int) error {
	spec, ok := qFuncSpecs[name]
	if !ok {
		return fmt.Errorf("unknown function %s", name)
	}
	if argc < spec.min || (spec.max >= 0 && argc > spec.max) {
		if spec.min == spec.max {
			return fmt.Errorf("function %s expects %d argument(s), got %d", name, spec.min, argc)
		}
		if spec.max < 0 {
			return fmt.Errorf("function %s expects at least %d argument(s), got %d", name, spec.min, argc)
		}
		return fmt.Errorf("function %s expects %d to %d arguments, got %d", name, spec.min, spec.max, argc)
	}
	return nil
}

type qFuncExpr struct {
	name string
	args []qExpr
}

func (e qFuncExpr) eval(doc map[string]any, ctx *qEvalCtx) qResult {
	if e.name == "IIF" {
		cond, def := qTruth(e.args[0].eval(doc, ctx))
		if def && cond {
			return e.args[1].eval(doc, ctx)
		}
		return e.args[2].eval(doc, ctx)
	}
	args := make([]qResult, len(e.args))
	for i, arg := range e.args {
		args[i] = arg.eval(doc, ctx)
	}
	argString := func(i int) (string, bool) {
		if i >= len(args) || !args[i].defined {
			return "", false
		}
		s, ok := args[i].val.(string)
		return s, ok
	}
	argNumber := func(i int) (float64, bool) {
		if i >= len(args) || !args[i].defined || args[i].val == nil {
			return 0, false
		}
		n, ok := qNumber(args[i].val)
		if !ok || math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return n, true
	}
	argInt := func(i int) (int, bool) {
		n, ok := argNumber(i)
		if !ok || math.Trunc(n) != n || n > float64(math.MaxInt32) || n < float64(math.MinInt32) {
			return 0, false
		}
		return int(n), true
	}

	switch e.name {
	case "IS_DEFINED":
		return qDefined(args[0].defined)
	case "IS_NULL":
		return qDefined(!args[0].defined || args[0].val == nil)
	case "IS_NUMBER":
		return qDefined(args[0].defined && args[0].val != nil && func() bool {
			_, ok := qNumber(args[0].val)
			return ok
		}())
	case "IS_STRING":
		_, ok := args[0].val.(string)
		return qDefined(args[0].defined && ok)
	case "IS_BOOL":
		_, ok := args[0].val.(bool)
		return qDefined(args[0].defined && ok)
	case "IS_ARRAY":
		_, ok := args[0].val.([]any)
		return qDefined(args[0].defined && ok)
	case "IS_OBJECT":
		_, ok := args[0].val.(map[string]any)
		return qDefined(args[0].defined && ok)
	case "IS_PRIMITIVE":
		if !args[0].defined {
			return qDefined(false)
		}
		if args[0].val == nil {
			return qDefined(true)
		}
		switch args[0].val.(type) {
		case string, bool, float64, float32, int, int32, int64, uint, uint64, json.Number:
			return qDefined(true)
		default:
			return qDefined(false)
		}
	case "IS_FINITE_NUMBER":
		if !args[0].defined || args[0].val == nil {
			return qDefined(false)
		}
		n, ok := qNumber(args[0].val)
		return qDefined(ok && !math.IsNaN(n) && !math.IsInf(n, 0))
	case "LOWER", "UPPER":
		s, ok := argString(0)
		if !ok {
			return qUndefined()
		}
		if e.name == "LOWER" {
			return qDefined(strings.ToLower(s))
		}
		return qDefined(strings.ToUpper(s))
	case "LENGTH":
		s, ok := argString(0)
		if !ok {
			return qUndefined()
		}
		return qDefined(float64(utf8.RuneCountInString(s)))
	case "CONCAT":
		var b strings.Builder
		for i := range args {
			s, ok := argString(i)
			if !ok {
				return qUndefined()
			}
			b.WriteString(s)
		}
		return qDefined(b.String())
	case "SUBSTRING":
		s, ok := argString(0)
		if !ok {
			return qUndefined()
		}
		start, ok := argInt(1)
		if !ok {
			return qUndefined()
		}
		runes := []rune(s)
		if start < 0 || start > len(runes) {
			return qUndefined()
		}
		end := len(runes)
		if len(args) == 3 {
			length, ok := argInt(2)
			if !ok || length < 0 {
				return qUndefined()
			}
			end = start + length
			if end > len(runes) {
				end = len(runes)
			}
		}
		return qDefined(string(runes[start:end]))
	case "TRIM", "LTRIM", "RTRIM":
		s, ok := argString(0)
		if !ok {
			return qUndefined()
		}
		if len(args) == 2 {
			cutset, ok := argString(1)
			if !ok {
				return qUndefined()
			}
			switch e.name {
			case "TRIM":
				return qDefined(strings.Trim(s, cutset))
			case "LTRIM":
				return qDefined(strings.TrimLeft(s, cutset))
			default:
				return qDefined(strings.TrimRight(s, cutset))
			}
		}
		switch e.name {
		case "TRIM":
			return qDefined(strings.TrimSpace(s))
		case "LTRIM":
			return qDefined(strings.TrimLeftFunc(s, unicode.IsSpace))
		default:
			return qDefined(strings.TrimRightFunc(s, unicode.IsSpace))
		}
	case "REPLACE":
		s, ok1 := argString(0)
		find, ok2 := argString(1)
		repl, ok3 := argString(2)
		if !ok1 || !ok2 || !ok3 {
			return qUndefined()
		}
		return qDefined(strings.ReplaceAll(s, find, repl))
	case "REVERSE":
		s, ok := argString(0)
		if !ok {
			return qUndefined()
		}
		runes := []rune(s)
		for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
			runes[i], runes[j] = runes[j], runes[i]
		}
		return qDefined(string(runes))
	case "INDEX_OF":
		s, ok1 := argString(0)
		sub, ok2 := argString(1)
		if !ok1 || !ok2 {
			return qUndefined()
		}
		if sub == "" {
			return qDefined(float64(0))
		}
		hay := []rune(s)
		needle := []rune(sub)
		for i := 0; i+len(needle) <= len(hay); i++ {
			match := true
			for j := range needle {
				if hay[i+j] != needle[j] {
					match = false
					break
				}
			}
			if match {
				return qDefined(float64(i))
			}
		}
		return qDefined(float64(-1))
	case "LEFT", "RIGHT":
		s, ok := argString(0)
		if !ok {
			return qUndefined()
		}
		n, ok := argInt(1)
		if !ok || n < 0 {
			return qUndefined()
		}
		runes := []rune(s)
		if n > len(runes) {
			n = len(runes)
		}
		if e.name == "LEFT" {
			return qDefined(string(runes[:n]))
		}
		return qDefined(string(runes[len(runes)-n:]))
	case "STRINGEQUALS":
		a, ok1 := argString(0)
		b, ok2 := argString(1)
		if !ok1 || !ok2 {
			return qUndefined()
		}
		ignoreCase := false
		if len(args) == 3 {
			if !args[2].defined {
				return qUndefined()
			}
			v, ok := args[2].val.(bool)
			if !ok {
				return qUndefined()
			}
			ignoreCase = v
		}
		if ignoreCase {
			return qDefined(strings.EqualFold(a, b))
		}
		return qDefined(a == b)
	case "CONTAINS", "STARTSWITH", "ENDSWITH":
		a, ok1 := argString(0)
		b, ok2 := argString(1)
		if !ok1 || !ok2 {
			return qUndefined()
		}
		switch e.name {
		case "CONTAINS":
			return qDefined(strings.Contains(a, b))
		case "STARTSWITH":
			return qDefined(strings.HasPrefix(a, b))
		default:
			return qDefined(strings.HasSuffix(a, b))
		}
	case "LIKE":
		a, ok1 := argString(0)
		pattern, ok2 := argString(1)
		if !ok1 || !ok2 {
			return qUndefined()
		}
		escape := ""
		if len(args) == 3 {
			esc, ok := argString(2)
			if !ok || utf8.RuneCountInString(esc) > 1 {
				return qUndefined()
			}
			escape = esc
		}
		return qDefined(likeMatchEscape(a, pattern, escape))
	case "ARRAY_CONTAINS":
		if !args[0].defined {
			return qUndefined()
		}
		arr, ok := args[0].val.([]any)
		if !ok {
			return qUndefined()
		}
		if !args[1].defined {
			return qUndefined()
		}
		partial := false
		if len(args) == 3 {
			if !args[2].defined {
				return qUndefined()
			}
			v, ok := args[2].val.(bool)
			if !ok {
				return qUndefined()
			}
			partial = v
		}
		for _, item := range arr {
			if partial {
				if qPartialMatch(item, args[1].val) {
					return qDefined(true)
				}
			} else if qEqual(item, args[1].val) {
				return qDefined(true)
			}
		}
		return qDefined(false)
	case "ARRAY_LENGTH":
		if !args[0].defined {
			return qUndefined()
		}
		arr, ok := args[0].val.([]any)
		if !ok {
			return qUndefined()
		}
		return qDefined(float64(len(arr)))
	case "TOSTRING":
		if !args[0].defined {
			return qUndefined()
		}
		v := args[0].val
		switch t := v.(type) {
		case string:
			return qDefined(t)
		case bool:
			return qDefined(strconv.FormatBool(t))
		case nil:
			return qDefined("null")
		default:
			if n, ok := qNumber(v); ok && !math.IsNaN(n) && !math.IsInf(n, 0) {
				return qDefined(strconv.FormatFloat(n, 'f', -1, 64))
			}
			return qUndefined()
		}
	case "TONUMBER":
		if !args[0].defined || args[0].val == nil {
			return qUndefined()
		}
		switch t := args[0].val.(type) {
		case string:
			f, err := strconv.ParseFloat(strings.TrimSpace(t), 64)
			if err != nil || math.IsNaN(f) || math.IsInf(f, 0) {
				return qUndefined()
			}
			return qDefined(f)
		case bool:
			if t {
				return qDefined(float64(1))
			}
			return qDefined(float64(0))
		default:
			if n, ok := qNumber(t); ok && !math.IsNaN(n) && !math.IsInf(n, 0) {
				return qDefined(n)
			}
			return qUndefined()
		}
	case "TOBOOL":
		if !args[0].defined || args[0].val == nil {
			return qUndefined()
		}
		switch t := args[0].val.(type) {
		case bool:
			return qDefined(t)
		case string:
			switch strings.ToLower(strings.TrimSpace(t)) {
			case "true":
				return qDefined(true)
			case "false":
				return qDefined(false)
			default:
				return qUndefined()
			}
		default:
			if n, ok := qNumber(t); ok && !math.IsNaN(n) && !math.IsInf(n, 0) {
				return qDefined(n != 0)
			}
			return qUndefined()
		}
	case "ABS", "CEILING", "FLOOR", "ROUND", "TRUNC", "SQRT", "SIGN", "SQUARE", "EXP", "LOG", "LOG10":
		n, ok := argNumber(0)
		if !ok {
			return qUndefined()
		}
		var result float64
		switch e.name {
		case "ABS":
			result = math.Abs(n)
		case "CEILING":
			result = math.Ceil(n)
		case "FLOOR":
			result = math.Floor(n)
		case "ROUND":
			result = math.Round(n)
		case "TRUNC":
			result = math.Trunc(n)
		case "SQRT":
			if n < 0 {
				return qUndefined()
			}
			result = math.Sqrt(n)
		case "SIGN":
			switch {
			case n > 0:
				result = 1
			case n < 0:
				result = -1
			default:
				result = 0
			}
		case "SQUARE":
			result = n * n
		case "EXP":
			result = math.Exp(n)
		case "LOG":
			if n <= 0 {
				return qUndefined()
			}
			result = math.Log(n)
		case "LOG10":
			if n <= 0 {
				return qUndefined()
			}
			result = math.Log10(n)
		}
		if math.IsNaN(result) || math.IsInf(result, 0) {
			return qUndefined()
		}
		return qDefined(result)
	case "POWER":
		base, ok1 := argNumber(0)
		exp, ok2 := argNumber(1)
		if !ok1 || !ok2 {
			return qUndefined()
		}
		result := math.Pow(base, exp)
		if math.IsNaN(result) || math.IsInf(result, 0) {
			return qUndefined()
		}
		return qDefined(result)
	case "PI":
		return qDefined(math.Pi)
	}
	return qUndefined()
}

func qPartialMatch(item, needle any) bool {
	nm, ok := needle.(map[string]any)
	if !ok {
		return qEqual(item, needle)
	}
	im, ok := item.(map[string]any)
	if !ok {
		return false
	}
	for k, nv := range nm {
		iv, exists := im[k]
		if !exists || !qPartialMatch(iv, nv) {
			return false
		}
	}
	return true
}

func likeMatch(value, pattern string) bool {
	return likeMatchEscape(value, pattern, "")
}

func likeMatchEscape(value, pattern, escape string) bool {
	var b strings.Builder
	b.WriteString("(?s)^")
	runes := []rune(pattern)
	escRune := rune(0)
	if escape != "" {
		escRunes := []rune(escape)
		if len(escRunes) == 1 {
			escRune = escRunes[0]
		}
	}
	for i := 0; i < len(runes); i++ {
		ch := runes[i]
		if escRune != 0 && ch == escRune {
			if i+1 >= len(runes) {
				return false
			}
			i++
			b.WriteString(regexp.QuoteMeta(string(runes[i])))
			continue
		}
		switch ch {
		case '%':
			b.WriteString(".*")
		case '_':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	return err == nil && re.MatchString(value)
}

type qExprParser struct {
	tokens     []qToken
	pos        int
	usedParams map[string]struct{}
}

func (p *qExprParser) peek() (qToken, bool) {
	if p.pos >= len(p.tokens) {
		return qToken{}, false
	}
	return p.tokens[p.pos], true
}

func (p *qExprParser) matchKeyword(kw string) bool {
	if t, ok := p.peek(); ok && tokenUpper(t) == kw {
		p.pos++
		return true
	}
	return false
}

func (p *qExprParser) matchText(text string) bool {
	if t, ok := p.peek(); ok && t.text == text {
		p.pos++
		return true
	}
	return false
}

func isComparisonOp(op string) bool {
	switch op {
	case "=", "!=", "<>", "<", "<=", ">", ">=":
		return true
	}
	return false
}

func (p *qExprParser) parseOr() (qExpr, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.matchKeyword("OR") {
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = qLogicalExpr{op: "OR", left: left, right: right}
	}
	return left, nil
}

func (p *qExprParser) parseAnd() (qExpr, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.matchKeyword("AND") {
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = qLogicalExpr{op: "AND", left: left, right: right}
	}
	return left, nil
}

func (p *qExprParser) parseNot() (qExpr, error) {
	if p.matchKeyword("NOT") {
		inner, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return qNotExpr{operand: inner}, nil
	}
	return p.parseComparison()
}

func (p *qExprParser) parseComparison() (qExpr, error) {
	left, err := p.parseAdditive()
	if err != nil {
		return nil, err
	}
	if p.matchKeyword("IN") {
		values, err := p.parseInList()
		if err != nil {
			return nil, err
		}
		return qInExpr{lhs: left, values: values}, nil
	}
	if p.matchKeyword("NOT") {
		if p.matchKeyword("IN") {
			values, err := p.parseInList()
			if err != nil {
				return nil, err
			}
			return qInExpr{lhs: left, values: values, negate: true}, nil
		}
		if p.matchKeyword("BETWEEN") {
			return p.parseBetween(left, true)
		}
		return nil, errors.New("expected IN or BETWEEN after NOT")
	}
	if p.matchKeyword("BETWEEN") {
		return p.parseBetween(left, false)
	}
	if p.matchKeyword("IS") {
		negate := p.matchKeyword("NOT")
		if !p.matchKeyword("NULL") {
			return nil, errors.New("expected NULL after IS")
		}
		return qIsNullExpr{expr: left, negate: negate}, nil
	}
	if tok, ok := p.peek(); ok && tok.kind == "op" && isComparisonOp(tok.text) {
		p.pos++
		right, err := p.parseAdditive()
		if err != nil {
			return nil, err
		}
		return qCompareExpr{op: tok.text, left: left, right: right}, nil
	}
	return left, nil
}

func (p *qExprParser) parseBetween(left qExpr, negate bool) (qExpr, error) {
	low, err := p.parseAdditive()
	if err != nil {
		return nil, err
	}
	if !p.matchKeyword("AND") {
		return nil, errors.New("expected AND in BETWEEN expression")
	}
	high, err := p.parseAdditive()
	if err != nil {
		return nil, err
	}
	return qBetweenExpr{expr: left, low: low, high: high, negate: negate}, nil
}

func (p *qExprParser) parseInList() ([]qExpr, error) {
	if !p.matchText("(") {
		return nil, errors.New("expected '(' after IN")
	}
	if p.matchText(")") {
		return nil, errors.New("empty IN list")
	}
	var values []qExpr
	for {
		v, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		values = append(values, v)
		if p.matchText(",") {
			if tok, ok := p.peek(); ok && tok.text == ")" {
				return nil, errors.New("empty IN value")
			}
			continue
		}
		if p.matchText(")") {
			break
		}
		return nil, errors.New("expected ',' or ')' in IN list")
	}
	return values, nil
}

func (p *qExprParser) parseAdditive() (qExpr, error) {
	left, err := p.parseMultiplicative()
	if err != nil {
		return nil, err
	}
	for {
		tok, ok := p.peek()
		if !ok || tok.kind != "op" || (tok.text != "+" && tok.text != "-") {
			break
		}
		p.pos++
		right, err := p.parseMultiplicative()
		if err != nil {
			return nil, err
		}
		left = qBinaryExpr{op: tok.text, left: left, right: right}
	}
	return left, nil
}

func (p *qExprParser) parseMultiplicative() (qExpr, error) {
	left, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for {
		tok, ok := p.peek()
		if !ok || tok.kind != "op" || (tok.text != "*" && tok.text != "/" && tok.text != "%") {
			break
		}
		p.pos++
		right, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		left = qBinaryExpr{op: tok.text, left: left, right: right}
	}
	return left, nil
}

func (p *qExprParser) parseUnary() (qExpr, error) {
	if tok, ok := p.peek(); ok && tok.kind == "op" && (tok.text == "-" || tok.text == "+") {
		p.pos++
		inner, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return qUnaryExpr{op: tok.text, operand: inner}, nil
	}
	return p.parsePrimary()
}

func (p *qExprParser) parsePrimary() (qExpr, error) {
	t, ok := p.peek()
	if !ok {
		return nil, errors.New("missing expression")
	}
	switch t.kind {
	case "string":
		p.pos++
		return qLiteralExpr{value: t.text}, nil
	case "number":
		p.pos++
		return qLiteralExpr{value: t.num}, nil
	case "param":
		p.pos++
		if p.usedParams != nil {
			p.usedParams[t.text] = struct{}{}
		}
		return qParamExpr{name: t.text}, nil
	case "ident":
		upper := strings.ToUpper(t.text)
		if nxt, ok := p.peekNext(); ok && nxt.text == "(" {
			p.pos += 2 // function name and '('
			var args []qExpr
			if p.matchText(")") {
				// zero-argument function call
			} else {
				for {
					arg, err := p.parseOr()
					if err != nil {
						return nil, err
					}
					args = append(args, arg)
					if p.matchText(",") {
						if tok, ok := p.peek(); ok && tok.text == ")" {
							return nil, errors.New("empty function argument")
						}
						continue
					}
					if p.matchText(")") {
						break
					}
					return nil, errors.New("expected ',' or ')' in function call")
				}
			}
			if err := checkQFuncArity(upper, len(args)); err != nil {
				return nil, err
			}
			return qFuncExpr{name: upper, args: args}, nil
		}
		switch upper {
		case "TRUE":
			p.pos++
			return qLiteralExpr{value: true}, nil
		case "FALSE":
			p.pos++
			return qLiteralExpr{value: false}, nil
		case "NULL":
			p.pos++
			return qLiteralExpr{value: nil}, nil
		}
		root := t.text
		p.pos++
		var steps []qPathStep
		for {
			if p.matchText(".") {
				nxt, ok := p.peek()
				if !ok || nxt.kind != "ident" {
					return nil, errors.New("expected property name after '.'")
				}
				steps = append(steps, qPathStep{key: nxt.text})
				p.pos++
				continue
			}
			if p.matchText("[") {
				nxt, ok := p.peek()
				if !ok {
					return nil, errors.New("unterminated property accessor")
				}
				switch nxt.kind {
				case "string":
					steps = append(steps, qPathStep{key: nxt.text})
					p.pos++
				case "number":
					if nxt.num < 0 || math.Trunc(nxt.num) != nxt.num || nxt.num > float64(math.MaxInt32) {
						return nil, errors.New("array index must be a non-negative integer")
					}
					steps = append(steps, qPathStep{index: int(nxt.num), isIndex: true})
					p.pos++
				default:
					return nil, errors.New("invalid property accessor")
				}
				if !p.matchText("]") {
					return nil, errors.New("expected ']'")
				}
				continue
			}
			break
		}
		return qPathExpr{root: root, steps: steps}, nil
	case "punct":
		if t.text == "(" {
			p.pos++
			inner, err := p.parseOr()
			if err != nil {
				return nil, err
			}
			if !p.matchText(")") {
				return nil, errors.New("unbalanced parentheses")
			}
			return inner, nil
		}
	}
	return nil, fmt.Errorf("unexpected token %q in expression", t.text)
}

func (p *qExprParser) peekNext() (qToken, bool) {
	if p.pos+1 >= len(p.tokens) {
		return qToken{}, false
	}
	return p.tokens[p.pos+1], true
}

func parseExprTokens(tokens []qToken, used map[string]struct{}) (qExpr, error) {
	if len(tokens) == 0 {
		return nil, errors.New("missing expression")
	}
	p := &qExprParser{tokens: tokens, usedParams: used}
	expr, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(tokens) {
		return nil, fmt.Errorf("unexpected token %q in expression", tokens[p.pos].text)
	}
	return expr, nil
}

type qProjection struct {
	expr     qExpr
	alias    string
	bareRoot bool
}

type qAggregateSpec struct {
	op       string
	arg      qExpr
	countAll bool
	distinct bool
	alias    string
}

type qOrderSpec struct {
	expr qExpr
	desc bool
}

type cosmosParsedQuery struct {
	valueMode   bool
	selectAll   bool
	projections []qProjection
	aggregates  []qAggregateSpec
	filter      qExpr
	topExpr     qExpr
	distinct    bool
	orderBy     []qOrderSpec
	offsetExpr  qExpr
	limitExpr   qExpr
	usedParams  map[string]struct{}
	alias       string
}

type qQueryParser struct {
	tokens     []qToken
	pos        int
	usedParams map[string]struct{}
}

func (p *qQueryParser) matchKeyword(kw string) bool {
	if p.pos < len(p.tokens) && tokenUpper(p.tokens[p.pos]) == kw {
		p.pos++
		return true
	}
	return false
}

func isQueryKeyword(s string) bool {
	switch strings.ToUpper(s) {
	case "VALUE", "FROM", "WHERE", "ORDER", "GROUP", "AS", "DISTINCT", "TOP", "OFFSET", "LIMIT", "BY", "ASC", "DESC":
		return true
	}
	return false
}

func isQueryClauseKeyword(s string) bool {
	switch s {
	case "WHERE", "ORDER", "GROUP", "OFFSET", "LIMIT", "JOIN":
		return true
	}
	return false
}

func isAggregateOp(op string) bool {
	switch op {
	case "COUNT", "SUM", "AVG", "MIN", "MAX":
		return true
	}
	return false
}

func splitQueryList(tokens []qToken) [][]qToken {
	var out [][]qToken
	depthParen, depthBracket := 0, 0
	start := 0
	for i, tok := range tokens {
		switch tok.text {
		case "(":
			depthParen++
		case ")":
			if depthParen > 0 {
				depthParen--
			}
		case "[":
			depthBracket++
		case "]":
			if depthBracket > 0 {
				depthBracket--
			}
		case ",":
			if depthParen == 0 && depthBracket == 0 {
				out = append(out, tokens[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, tokens[start:])
	return out
}

func splitProjectionAlias(item []qToken) ([]qToken, string, bool, error) {
	depthParen, depthBracket := 0, 0
	for k := 0; k < len(item); k++ {
		tok := item[k]
		switch tok.text {
		case "(":
			depthParen++
		case ")":
			if depthParen > 0 {
				depthParen--
			}
		case "[":
			depthBracket++
		case "]":
			if depthBracket > 0 {
				depthBracket--
			}
		}
		if depthParen == 0 && depthBracket == 0 && tok.kind == "ident" && tokenUpper(tok) == "AS" &&
			(k == 0 || item[k-1].text != ".") {
			if k == 0 {
				return nil, "", false, errors.New("empty projection")
			}
			if k+2 != len(item) || item[k+1].kind != "ident" {
				return nil, "", false, errors.New("invalid projection alias")
			}
			return item[:k], item[k+1].text, true, nil
		}
	}
	return item, "", false, nil
}

func parseAggregateItem(exprTokens []qToken, used map[string]struct{}) (qAggregateSpec, bool, error) {
	if len(exprTokens) < 2 || exprTokens[0].kind != "ident" || exprTokens[1].text != "(" {
		return qAggregateSpec{}, false, nil
	}
	op := strings.ToUpper(exprTokens[0].text)
	if !isAggregateOp(op) {
		return qAggregateSpec{}, false, nil
	}
	depth := 0
	closeIdx := -1
	for j := 1; j < len(exprTokens); j++ {
		switch exprTokens[j].text {
		case "(":
			depth++
		case ")":
			depth--
			if depth == 0 {
				closeIdx = j
			}
		}
		if closeIdx >= 0 {
			break
		}
	}
	if closeIdx < 0 {
		return qAggregateSpec{}, true, errors.New("invalid aggregate expression")
	}
	if closeIdx != len(exprTokens)-1 {
		return qAggregateSpec{}, true, errors.New("unsupported aggregate expression")
	}
	inner := exprTokens[2:closeIdx]
	if len(inner) == 0 {
		return qAggregateSpec{}, true, fmt.Errorf("aggregate %s requires an argument", op)
	}
	distinct := false
	if inner[0].kind == "ident" && tokenUpper(inner[0]) == "DISTINCT" {
		distinct = true
		inner = inner[1:]
		if len(inner) == 0 {
			return qAggregateSpec{}, true, fmt.Errorf("aggregate %s requires an expression after DISTINCT", op)
		}
	}
	if op == "COUNT" && len(inner) == 1 && inner[0].text == "*" {
		if distinct {
			return qAggregateSpec{}, true, errors.New("COUNT(DISTINCT *) is not supported")
		}
		return qAggregateSpec{op: op, countAll: true}, true, nil
	}
	if op == "COUNT" && !distinct && len(inner) == 1 && inner[0].kind == "number" && inner[0].num == 1 {
		return qAggregateSpec{op: op, countAll: true}, true, nil
	}
	if len(inner) == 1 && inner[0].text == "*" {
		return qAggregateSpec{}, true, fmt.Errorf("invalid aggregate argument '*' for %s", op)
	}
	arg, err := parseExprTokens(inner, used)
	if err != nil {
		return qAggregateSpec{}, true, err
	}
	return qAggregateSpec{op: op, arg: arg, distinct: distinct}, true, nil
}

func parseSelectList(out *cosmosParsedQuery, selectTokens []qToken) error {
	if len(selectTokens) == 0 {
		return errors.New("missing select list")
	}
	if len(selectTokens) == 1 && selectTokens[0].text == "*" {
		out.selectAll = true
		return nil
	}
	items := splitQueryList(selectTokens)
	var projections []qProjection
	var aggregates []qAggregateSpec
	unnamedProj := 0
	for _, item := range items {
		if len(item) == 0 {
			return errors.New("empty projection")
		}
		exprTokens, alias, explicitAlias, err := splitProjectionAlias(item)
		if err != nil {
			return err
		}
		if len(exprTokens) == 0 {
			return errors.New("empty projection")
		}
		agg, isAgg, err := parseAggregateItem(exprTokens, out.usedParams)
		if err != nil {
			return err
		}
		if isAgg {
			agg.alias = alias
			aggregates = append(aggregates, agg)
			continue
		}
		expr, err := parseExprTokens(exprTokens, out.usedParams)
		if err != nil {
			return err
		}
		bareRoot := false
		if !explicitAlias && len(exprTokens) == 1 && exprTokens[0].kind == "ident" {
			if pe, ok := expr.(qPathExpr); ok && len(pe.steps) == 0 {
				bareRoot = true
			}
		}
		if alias == "" {
			if pe, ok := expr.(qPathExpr); ok {
				alias = pe.defaultAlias()
			}
			if alias == "" {
				unnamedProj++
				alias = "$" + strconv.Itoa(unnamedProj)
			}
		}
		projections = append(projections, qProjection{expr: expr, alias: alias, bareRoot: bareRoot})
	}
	if len(aggregates) > 0 && len(projections) > 0 {
		return errors.New("cannot mix aggregate and non-aggregate expressions without GROUP BY")
	}
	if len(aggregates) > 0 {
		for i := range aggregates {
			if aggregates[i].alias == "" {
				aggregates[i].alias = "$" + strconv.Itoa(i+1)
			}
		}
		out.aggregates = aggregates
		return nil
	}
	out.projections = projections
	return nil
}

func parseTopValue(tokens []qToken, pos *int, used map[string]struct{}) (qExpr, error) {
	if *pos >= len(tokens) {
		return nil, errors.New("TOP requires a non-negative integer or parameter")
	}
	tok := tokens[*pos]
	switch {
	case tok.kind == "number":
		if tok.num < 0 || math.Trunc(tok.num) != tok.num || tok.num > float64(math.MaxInt32) {
			return nil, errors.New("TOP requires a non-negative integer")
		}
		*pos++
		return qLiteralExpr{value: tok.num}, nil
	case tok.kind == "param":
		*pos++
		if used != nil {
			used[tok.text] = struct{}{}
		}
		return qParamExpr{name: tok.text}, nil
	case tok.text == "(":
		depth := 0
		end := -1
		for j := *pos; j < len(tokens); j++ {
			if tokens[j].text == "(" {
				depth++
			} else if tokens[j].text == ")" {
				depth--
				if depth == 0 {
					end = j
					break
				}
			}
		}
		if end < 0 {
			return nil, errors.New("unbalanced parentheses in TOP")
		}
		inner := tokens[*pos+1 : end]
		expr, err := parseExprTokens(inner, used)
		if err != nil {
			return nil, err
		}
		*pos = end + 1
		return expr, nil
	default:
		return nil, errors.New("TOP requires a non-negative integer or parameter")
	}
}

func parseCosmosQuery(query string) (*cosmosParsedQuery, error) {
	trimmed := strings.TrimSpace(query)
	trimmed = strings.TrimSpace(strings.TrimSuffix(trimmed, ";"))
	tokens, err := tokenizeQuery(trimmed)
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return &cosmosParsedQuery{selectAll: true, usedParams: map[string]struct{}{}}, nil
	}
	if tokenUpper(tokens[0]) != "SELECT" {
		return nil, errors.New("query must start with SELECT")
	}
	out := &cosmosParsedQuery{usedParams: map[string]struct{}{}}
	i := 1
	for i < len(tokens) {
		switch tokenUpper(tokens[i]) {
		case "VALUE":
			if out.valueMode {
				return nil, errors.New("duplicate VALUE modifier")
			}
			out.valueMode = true
			i++
		case "DISTINCT":
			if out.distinct {
				return nil, errors.New("duplicate DISTINCT modifier")
			}
			out.distinct = true
			i++
		case "TOP":
			if out.topExpr != nil {
				return nil, errors.New("duplicate TOP modifier")
			}
			i++
			topExpr, err := parseTopValue(tokens, &i, out.usedParams)
			if err != nil {
				return nil, err
			}
			out.topExpr = topExpr
		default:
			goto modifiersDone
		}
	}
modifiersDone:
	fromIdx := -1
	depthParen, depthBracket := 0, 0
	for j := i; j < len(tokens); j++ {
		tok := tokens[j]
		switch tok.text {
		case "(":
			depthParen++
		case ")":
			if depthParen > 0 {
				depthParen--
			}
		case "[":
			depthBracket++
		case "]":
			if depthBracket > 0 {
				depthBracket--
			}
		}
		if depthParen == 0 && depthBracket == 0 && tokenUpper(tok) == "FROM" &&
			(j == 0 || tokens[j-1].text != ".") {
			fromIdx = j
			break
		}
	}
	if fromIdx < 0 {
		return nil, errors.New("missing FROM clause")
	}
	if err := parseSelectList(out, tokens[i:fromIdx]); err != nil {
		return nil, err
	}
	p := &qQueryParser{tokens: tokens, pos: fromIdx, usedParams: out.usedParams}
	p.pos++ // FROM
	if p.pos >= len(tokens) {
		return nil, errors.New("missing FROM source")
	}
	srcTok := tokens[p.pos]
	if srcTok.kind != "ident" || isQueryClauseKeyword(tokenUpper(srcTok)) || tokenUpper(srcTok) == "AS" ||
		tokenUpper(srcTok) == "FROM" || tokenUpper(srcTok) == "SELECT" {
		return nil, errors.New("missing FROM source")
	}
	source := srcTok.text
	p.pos++
	out.alias = source
	if p.matchKeyword("AS") {
		if p.pos >= len(tokens) || tokens[p.pos].kind != "ident" || isQueryClauseKeyword(tokenUpper(tokens[p.pos])) {
			return nil, errors.New("expected alias after AS in FROM")
		}
		out.alias = tokens[p.pos].text
		p.pos++
	} else if p.pos < len(tokens) && tokens[p.pos].kind == "ident" && !isQueryClauseKeyword(tokenUpper(tokens[p.pos])) {
		if tokenUpper(tokens[p.pos]) != "AS" {
			out.alias = tokens[p.pos].text
			p.pos++
		}
	}
	if len(out.projections) == 1 && len(out.aggregates) == 0 && !out.selectAll && out.projections[0].bareRoot {
		if pe, ok := out.projections[0].expr.(qPathExpr); ok && len(pe.steps) == 0 &&
			pathRootIsAlias(pe.root, out.alias) {
			out.selectAll = true
			out.projections = nil
		}
	}
	if out.valueMode && len(out.aggregates) > 1 {
		return nil, errors.New("SELECT VALUE requires a single expression")
	}
	if out.valueMode && len(out.projections) > 1 {
		return nil, errors.New("SELECT VALUE requires a single expression")
	}
	for p.pos < len(tokens) {
		tok := tokens[p.pos]
		if tok.kind != "ident" {
			return nil, fmt.Errorf("unexpected token %q", tok.text)
		}
		switch tokenUpper(tok) {
		case "WHERE":
			if out.filter != nil {
				return nil, errors.New("duplicate WHERE clause")
			}
			if len(out.orderBy) > 0 || out.offsetExpr != nil {
				return nil, errors.New("WHERE must precede ORDER BY and OFFSET/LIMIT")
			}
			p.pos++
			if p.pos >= len(tokens) {
				return nil, errors.New("empty WHERE clause")
			}
			ep := &qExprParser{tokens: tokens, pos: p.pos, usedParams: out.usedParams}
			expr, err := ep.parseOr()
			if err != nil {
				return nil, err
			}
			out.filter = expr
			p.pos = ep.pos
		case "ORDER":
			if len(out.orderBy) > 0 {
				return nil, errors.New("duplicate ORDER BY clause")
			}
			if out.offsetExpr != nil {
				return nil, errors.New("ORDER BY must precede OFFSET/LIMIT")
			}
			p.pos++
			if !p.matchKeyword("BY") {
				return nil, errors.New("expected BY after ORDER")
			}
			for {
				if p.pos >= len(tokens) {
					return nil, errors.New("missing ORDER BY expression")
				}
				startTok := tokens[p.pos]
				if tokenUpper(startTok) == "ASC" || tokenUpper(startTok) == "DESC" ||
					tokenUpper(startTok) == "BY" || (startTok.kind == "ident" && isQueryClauseKeyword(tokenUpper(startTok))) {
					return nil, errors.New("missing ORDER BY expression")
				}
				ep := &qExprParser{tokens: tokens, pos: p.pos, usedParams: out.usedParams}
				expr, err := ep.parseOr()
				if err != nil {
					return nil, err
				}
				if ep.pos == p.pos {
					return nil, errors.New("missing ORDER BY expression")
				}
				p.pos = ep.pos
				desc := false
				if p.matchKeyword("DESC") {
					desc = true
				} else {
					p.matchKeyword("ASC")
				}
				out.orderBy = append(out.orderBy, qOrderSpec{expr: expr, desc: desc})
				if p.pos < len(tokens) && tokens[p.pos].text == "," {
					p.pos++
					continue
				}
				break
			}
		case "OFFSET":
			if out.offsetExpr != nil || out.limitExpr != nil {
				return nil, errors.New("duplicate OFFSET/LIMIT clause")
			}
			p.pos++
			if p.pos >= len(tokens) {
				return nil, errors.New("missing OFFSET value")
			}
			offParser := &qExprParser{tokens: tokens, pos: p.pos, usedParams: out.usedParams}
			offExpr, err := offParser.parseOr()
			if err != nil {
				return nil, err
			}
			if offParser.pos == p.pos {
				return nil, errors.New("missing OFFSET value")
			}
			p.pos = offParser.pos
			if !p.matchKeyword("LIMIT") {
				return nil, errors.New("OFFSET requires LIMIT")
			}
			if p.pos >= len(tokens) {
				return nil, errors.New("missing LIMIT value")
			}
			limitParser := &qExprParser{tokens: tokens, pos: p.pos, usedParams: out.usedParams}
			limExpr, err := limitParser.parseOr()
			if err != nil {
				return nil, err
			}
			if limitParser.pos == p.pos {
				return nil, errors.New("missing LIMIT value")
			}
			p.pos = limitParser.pos
			out.offsetExpr = offExpr
			out.limitExpr = limExpr
		case "LIMIT":
			return nil, errors.New("LIMIT requires OFFSET")
		case "GROUP":
			return nil, errors.New("GROUP BY is not supported")
		default:
			return nil, errors.New("unsupported query clause")
		}
	}
	return out, nil
}

func parseCosmosQueryParams(raw []any) map[string]qParamValue {
	out := map[string]qParamValue{}
	for _, p := range raw {
		m, ok := p.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			continue
		}
		out[name] = qParamValue{value: m["value"]}
	}
	return out
}

func qEvalCount(expr qExpr, ctx *qEvalCtx, name string) (int, error) {
	r := expr.eval(nil, ctx)
	if !r.defined || r.val == nil {
		return 0, fmt.Errorf("%s requires a non-negative integer", name)
	}
	n, ok := qNumber(r.val)
	if !ok || math.IsNaN(n) || math.IsInf(n, 0) || math.Trunc(n) != n || n < 0 || n > float64(math.MaxInt32) {
		return 0, fmt.Errorf("%s requires a non-negative integer", name)
	}
	return int(n), nil
}

func qWhereMatch(r qResult) bool {
	if !r.defined {
		return false
	}
	b, ok := r.val.(bool)
	return ok && b
}

func qCanonicalRaw(raw string) string {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return raw
	}
	b, err := json.Marshal(v)
	if err != nil {
		return raw
	}
	return string(b)
}

func qNormalizeValue(v any) any {
	switch t := v.(type) {
	case json.Number:
		if n, err := t.Float64(); err == nil && !math.IsNaN(n) && !math.IsInf(n, 0) {
			return n
		}
		return t
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, vv := range t {
			out[k] = qNormalizeValue(vv)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, vv := range t {
			out[i] = qNormalizeValue(vv)
		}
		return out
	default:
		return v
	}
}

func qCanonicalValue(v any) string {
	if n, ok := qNumber(v); ok {
		return "n:" + strconv.FormatFloat(n, 'g', -1, 64)
	}
	b, err := json.Marshal(qNormalizeValue(v))
	if err != nil {
		return fmt.Sprintf("%#v", v)
	}
	return "v:" + string(b)
}

func evalQAggregate(spec qAggregateSpec, docs []map[string]any, ctx *qEvalCtx) any {
	if spec.countAll {
		return len(docs)
	}
	values := make([]any, 0, len(docs))
	seen := map[string]struct{}{}
	for _, doc := range docs {
		r := spec.arg.eval(doc, ctx)
		if !r.defined {
			continue
		}
		if spec.op == "COUNT" && r.val == nil {
			continue
		}
		if spec.distinct {
			key := qCanonicalValue(r.val)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
		}
		values = append(values, r.val)
	}
	switch spec.op {
	case "COUNT":
		return len(values)
	case "SUM":
		sum := 0.0
		for _, v := range values {
			if n, ok := qNumber(v); ok {
				sum += n
			}
		}
		return sum
	case "AVG":
		sum := 0.0
		count := 0
		for _, v := range values {
			if n, ok := qNumber(v); ok {
				sum += n
				count++
			}
		}
		if count == 0 {
			return nil
		}
		return sum / float64(count)
	case "MIN", "MAX":
		var best any
		haveBest := false
		for _, v := range values {
			if v == nil {
				continue
			}
			if !haveBest {
				best = v
				haveBest = true
				continue
			}
			cmp, ok := qOrderByCompare(v, best)
			if !ok {
				continue
			}
			if spec.op == "MIN" && cmp < 0 {
				best = v
			} else if spec.op == "MAX" && cmp > 0 {
				best = v
			}
		}
		if !haveBest {
			return nil
		}
		return best
	}
	return nil
}

func qApplyWindow(rows []json.RawMessage, top, offset, limit int, hasPaging bool) []json.RawMessage {
	if top == 0 {
		return []json.RawMessage{}
	}
	start := 0
	maxRows := -1
	if hasPaging {
		start = offset
		maxRows = limit
	} else if top > 0 {
		maxRows = top
	}
	if maxRows == 0 {
		return []json.RawMessage{}
	}
	if start >= len(rows) {
		return []json.RawMessage{}
	}
	if start > 0 {
		rows = rows[start:]
	}
	if maxRows >= 0 && len(rows) > maxRows {
		rows = rows[:maxRows]
	}
	if rows == nil {
		rows = []json.RawMessage{}
	}
	return rows
}

// EvaluateCosmosQuery runs a Cosmos DB SQL query over the supplied JSON
// documents. It supports SELECT */VALUE projections with AS aliases, DISTINCT,
// WHERE conditions (comparison, logical, IN/NOT IN, BETWEEN, IS NULL,
// IS_DEFINED, LIKE/CONTAINS/STARTSWITH/ENDSWITH, ARRAY_CONTAINS), scalar
// functions (string, numeric, type checks, conversions, IIF), parameterized
// values, arithmetic, ORDER BY (multi-key ASC/DESC), TOP/OFFSET/LIMIT, and
// COUNT/SUM/AVG/MIN/MAX aggregates including COUNT(DISTINCT ...).
func EvaluateCosmosQuery(rawDocs []string, query string, rawParams []any) ([]json.RawMessage, error) {
	parsed, err := parseCosmosQuery(query)
	if err != nil {
		return nil, err
	}
	params := parseCosmosQueryParams(rawParams)
	for name := range parsed.usedParams {
		if _, ok := params[name]; !ok {
			return nil, fmt.Errorf("missing query parameter %s", name)
		}
	}
	ctx := &qEvalCtx{params: params, alias: parsed.alias}
	if ctx.alias == "" {
		ctx.alias = "c"
	}
	top := -1
	if parsed.topExpr != nil {
		n, err := qEvalCount(parsed.topExpr, ctx, "TOP")
		if err != nil {
			return nil, err
		}
		top = n
	}
	offset := 0
	limit := -1
	hasPaging := false
	if parsed.offsetExpr != nil {
		hasPaging = true
		offset, err = qEvalCount(parsed.offsetExpr, ctx, "OFFSET")
		if err != nil {
			return nil, err
		}
		limit, err = qEvalCount(parsed.limitExpr, ctx, "LIMIT")
		if err != nil {
			return nil, err
		}
	}
	if top >= 0 && hasPaging {
		return nil, errors.New("TOP cannot be combined with OFFSET/LIMIT")
	}
	docs := make([]map[string]any, 0, len(rawDocs))
	rawByIndex := make([]string, 0, len(rawDocs))
	for _, raw := range rawDocs {
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			continue
		}
		if parsed.filter != nil && !qWhereMatch(parsed.filter.eval(doc, ctx)) {
			continue
		}
		docs = append(docs, doc)
		rawByIndex = append(rawByIndex, raw)
	}
	if len(parsed.orderBy) > 0 && len(docs) > 1 {
		order := make([]int, len(docs))
		for i := range order {
			order[i] = i
		}
		sort.SliceStable(order, func(x, y int) bool {
			ia, ib := order[x], order[y]
			for _, spec := range parsed.orderBy {
				a := spec.expr.eval(docs[ia], ctx)
				b := spec.expr.eval(docs[ib], ctx)
				if !a.defined || !b.defined {
					if a.defined == b.defined {
						continue
					}
					if spec.desc {
						return a.defined
					}
					return !a.defined
				}
				cmp, ok := qOrderByCompare(a.val, b.val)
				if !ok || cmp == 0 {
					continue
				}
				if spec.desc {
					return cmp > 0
				}
				return cmp < 0
			}
			return false
		})
		sortedDocs := make([]map[string]any, len(docs))
		sortedRaw := make([]string, len(rawByIndex))
		for i, idx := range order {
			sortedDocs[i] = docs[idx]
			sortedRaw[i] = rawByIndex[idx]
		}
		docs = sortedDocs
		rawByIndex = sortedRaw
	}
	if len(parsed.aggregates) > 0 {
		row := make(map[string]any, len(parsed.aggregates))
		var singleVal any
		for i, spec := range parsed.aggregates {
			val := evalQAggregate(spec, docs, ctx)
			if parsed.valueMode {
				if i == 0 {
					singleVal = val
				}
			} else {
				row[spec.alias] = val
			}
		}
		var payload any
		if parsed.valueMode {
			payload = singleVal
		} else {
			payload = row
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		return qApplyWindow([]json.RawMessage{b}, top, offset, limit, hasPaging), nil
	}
	if top == 0 {
		return []json.RawMessage{}, nil
	}
	out := make([]json.RawMessage, 0, len(docs))
	if parsed.selectAll {
		seen := map[string]struct{}{}
		for _, raw := range rawByIndex {
			if parsed.distinct {
				key := qCanonicalRaw(raw)
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
			}
			out = append(out, json.RawMessage(raw))
		}
		return qApplyWindow(out, top, offset, limit, hasPaging), nil
	}
	seen := map[string]struct{}{}
	for _, doc := range docs {
		var b []byte
		if parsed.valueMode {
			if len(parsed.projections) != 1 {
				return nil, errors.New("SELECT VALUE requires a single expression")
			}
			r := parsed.projections[0].expr.eval(doc, ctx)
			if !r.defined {
				continue
			}
			var err error
			b, err = json.Marshal(r.val)
			if err != nil {
				return nil, err
			}
		} else {
			proj := map[string]any{}
			for _, p := range parsed.projections {
				r := p.expr.eval(doc, ctx)
				if r.defined {
					proj[p.alias] = r.val
				}
			}
			var err error
			b, err = json.Marshal(proj)
			if err != nil {
				return nil, err
			}
		}
		if parsed.distinct {
			key := string(b)
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
		}
		out = append(out, b)
	}
	return qApplyWindow(out, top, offset, limit, hasPaging), nil
}
