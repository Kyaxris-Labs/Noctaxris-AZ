package cosmos

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"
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
					b.WriteByte(query[i+1])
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
		if (c >= '0' && c <= '9') || (c == '-' && i+1 < len(query) && query[i+1] >= '0' && query[i+1] <= '9') {
			j := i
			if query[j] == '-' {
				j++
			}
			for j < len(query) && ((query[j] >= '0' && query[j] <= '9') || query[j] == '.' || query[j] == 'e' || query[j] == 'E' || query[j] == '+' || query[j] == '-') {
				j++
			}
			n, err := strconv.ParseFloat(query[i:j], 64)
			if err != nil {
				return nil, err
			}
			out = append(out, qToken{kind: "number", text: query[i:j], num: n})
			i = j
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
		case '=', '<', '>':
			out = append(out, qToken{kind: "op", text: string(c)})
		case '(', ')', ',', '.', '*', '[', ']', '+', '-', '/':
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

type qValueExpr interface {
	eval(doc map[string]any, params map[string]qParamValue) (any, bool)
}

type qParamValue struct {
	value any
}

type qLiteralExpr struct {
	value any
}

func (e qLiteralExpr) eval(map[string]any, map[string]qParamValue) (any, bool) {
	return e.value, true
}

type qPathExpr struct {
	root string
	path []string
}

func (e qPathExpr) eval(doc map[string]any, params map[string]qParamValue) (any, bool) {
	var cur any = doc
	segments := e.path
	if e.root != "" && !strings.EqualFold(e.root, "c") && !strings.EqualFold(e.root, "root") {
		segments = append([]string{e.root}, e.path...)
	}
	for _, seg := range segments {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = m[seg]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

type qParamExpr struct {
	name string
}

func (e qParamExpr) eval(_ map[string]any, params map[string]qParamValue) (any, bool) {
	p, ok := params[e.name]
	if !ok {
		return nil, false
	}
	return p.value, true
}

func parseQueryValueExpr(tokens []qToken) (qValueExpr, error) {
	if len(tokens) == 0 {
		return nil, errors.New("missing expression")
	}
	t := tokens[0]
	switch t.kind {
	case "string":
		return qLiteralExpr{value: t.text}, nil
	case "number":
		return qLiteralExpr{value: t.num}, nil
	case "param":
		return qParamExpr{name: t.text}, nil
	case "ident":
		upper := strings.ToUpper(t.text)
		switch upper {
		case "TRUE":
			return qLiteralExpr{value: true}, nil
		case "FALSE":
			return qLiteralExpr{value: false}, nil
		case "NULL":
			return qLiteralExpr{value: nil}, nil
		case "LOWER", "UPPER":
			if len(tokens) < 4 || tokens[1].text != "(" || tokens[len(tokens)-1].text != ")" {
				return nil, errors.New("invalid function call")
			}
			inner, err := parseQueryValueExpr(tokens[2 : len(tokens)-1])
			if err != nil {
				return nil, err
			}
			return qFuncExpr{name: upper, arg: inner}, nil
		}
		expr := qPathExpr{root: t.text}
		i := 1
		for i < len(tokens) {
			if tokens[i].text == "." && i+1 < len(tokens) && tokens[i+1].kind == "ident" {
				expr.path = append(expr.path, tokens[i+1].text)
				i += 2
				continue
			}
			if tokens[i].text == "[" && i+2 < len(tokens) && tokens[i+1].kind == "string" && tokens[i+2].text == "]" {
				expr.path = append(expr.path, tokens[i+1].text)
				i += 3
				continue
			}
			return nil, errors.New("unsupported expression")
		}
		return expr, nil
	}
	return nil, errors.New("unsupported expression")
}

type qFuncExpr struct {
	name string
	arg  qValueExpr
}

func (e qFuncExpr) eval(doc map[string]any, params map[string]qParamValue) (any, bool) {
	v, ok := e.arg.eval(doc, params)
	if !ok {
		return nil, false
	}
	if s, ok := v.(string); ok {
		if e.name == "LOWER" {
			return strings.ToLower(s), true
		}
		if e.name == "UPPER" {
			return strings.ToUpper(s), true
		}
	}
	return nil, false
}

type qCondition interface {
	eval(doc map[string]any, params map[string]qParamValue) bool
}

type qCompareCond struct {
	op       string
	lhs, rhs qValueExpr
}

func qNumber(v any) (float64, bool) {
	switch t := v.(type) {
	case float64:
		return t, true
	case float32:
		return float64(t), true
	case int:
		return float64(t), true
	case int64:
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
	}
	if as, ok := a.(string); ok {
		if bs, ok := b.(string); ok {
			return strings.Compare(as, bs), true
		}
	}
	return 0, false
}

func (c qCompareCond) eval(doc map[string]any, params map[string]qParamValue) bool {
	l, lok := c.lhs.eval(doc, params)
	r, rok := c.rhs.eval(doc, params)
	if c.op == "IS_NULL" || c.op == "IS_NOT_NULL" {
		isNull := !lok || l == nil
		if c.op == "IS_NOT_NULL" {
			return !isNull
		}
		return isNull
	}
	if !lok || !rok {
		return false
	}
	switch c.op {
	case "=":
		return qEqual(l, r)
	case "!=", "<>":
		return !qEqual(l, r)
	case "<", "<=", ">", ">=":
		cmp, ok := qOrderCompare(l, r)
		if !ok {
			return false
		}
		switch c.op {
		case "<":
			return cmp < 0
		case "<=":
			return cmp <= 0
		case ">":
			return cmp > 0
		case ">=":
			return cmp >= 0
		}
	}
	return false
}

type qAndCond struct{ l, r qCondition }

func (c qAndCond) eval(doc map[string]any, params map[string]qParamValue) bool {
	return c.l.eval(doc, params) && c.r.eval(doc, params)
}

type qOrCond struct{ l, r qCondition }

func (c qOrCond) eval(doc map[string]any, params map[string]qParamValue) bool {
	return c.l.eval(doc, params) || c.r.eval(doc, params)
}

type qNotCond struct{ inner qCondition }

func (c qNotCond) eval(doc map[string]any, params map[string]qParamValue) bool {
	return !c.inner.eval(doc, params)
}

type qInCond struct {
	lhs    qValueExpr
	values []qValueExpr
	negate bool
}

func (c qInCond) eval(doc map[string]any, params map[string]qParamValue) bool {
	lv, ok := c.lhs.eval(doc, params)
	if !ok {
		return false
	}
	found := false
	for _, rhs := range c.values {
		if rv, ok := rhs.eval(doc, params); ok && qEqual(lv, rv) {
			found = true
			break
		}
	}
	if c.negate {
		return !found
	}
	return found
}

type qFuncCond struct {
	name string
	args []qValueExpr
}

func (c qFuncCond) eval(doc map[string]any, params map[string]qParamValue) bool {
	vals := make([]any, len(c.args))
	present := make([]bool, len(c.args))
	for i, arg := range c.args {
		vals[i], present[i] = arg.eval(doc, params)
	}
	switch c.name {
	case "IS_DEFINED":
		return len(vals) == 1 && present[0]
	case "CONTAINS":
		if len(vals) != 2 || !present[0] || !present[1] {
			return false
		}
		a, aok := vals[0].(string)
		b, bok := vals[1].(string)
		return aok && bok && strings.Contains(a, b)
	case "STARTSWITH":
		if len(vals) != 2 || !present[0] || !present[1] {
			return false
		}
		a, aok := vals[0].(string)
		b, bok := vals[1].(string)
		return aok && bok && strings.HasPrefix(a, b)
	case "ENDSWITH":
		if len(vals) != 2 || !present[0] || !present[1] {
			return false
		}
		a, aok := vals[0].(string)
		b, bok := vals[1].(string)
		return aok && bok && strings.HasSuffix(a, b)
	case "LIKE":
		if len(vals) != 2 || !present[0] || !present[1] {
			return false
		}
		a, aok := vals[0].(string)
		pattern, bok := vals[1].(string)
		if !aok || !bok {
			return false
		}
		return likeMatch(a, pattern)
	case "ARRAY_CONTAINS":
		if len(vals) != 2 || !present[0] || !present[1] {
			return false
		}
		arr, aok := vals[0].([]any)
		if !aok {
			return false
		}
		for _, item := range arr {
			if qEqual(item, vals[1]) {
				return true
			}
		}
		return false
	}
	return false
}

func likeMatch(value, pattern string) bool {
	var b strings.Builder
	b.WriteString("(?s)^")
	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '%':
			b.WriteString(".*")
		case '_':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(pattern[i])))
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	return err == nil && re.MatchString(value)
}

type qValueBoolCond struct{ expr qValueExpr }

func (c qValueBoolCond) eval(doc map[string]any, params map[string]qParamValue) bool {
	v, ok := c.expr.eval(doc, params)
	if !ok {
		return false
	}
	b, _ := v.(bool)
	return b
}

type qCondParser struct {
	tokens []qToken
	pos    int
}

func (p *qCondParser) peek() (qToken, bool) {
	if p.pos >= len(p.tokens) {
		return qToken{}, false
	}
	return p.tokens[p.pos], true
}

func (p *qCondParser) matchKeyword(kw string) bool {
	if t, ok := p.peek(); ok && tokenUpper(t) == kw {
		p.pos++
		return true
	}
	return false
}

func (p *qCondParser) parse() (qCondition, error) {
	if len(p.tokens) == 0 {
		return nil, errors.New("empty where clause")
	}
	cond, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.tokens) {
		return nil, errors.New("unexpected tokens after where clause")
	}
	return cond, nil
}

func (p *qCondParser) parseOr() (qCondition, error) {
	left, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.matchKeyword("OR") {
		right, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		left = qOrCond{l: left, r: right}
	}
	return left, nil
}

func (p *qCondParser) parseAnd() (qCondition, error) {
	left, err := p.parseNot()
	if err != nil {
		return nil, err
	}
	for p.matchKeyword("AND") {
		right, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		left = qAndCond{l: left, r: right}
	}
	return left, nil
}

func (p *qCondParser) parseNot() (qCondition, error) {
	if p.matchKeyword("NOT") {
		inner, err := p.parseNot()
		if err != nil {
			return nil, err
		}
		return qNotCond{inner: inner}, nil
	}
	return p.parsePrimary()
}

func isQueryPredicateFunction(name string) bool {
	switch name {
	case "CONTAINS", "STARTSWITH", "ENDSWITH", "LIKE", "ARRAY_CONTAINS", "IS_DEFINED":
		return true
	}
	return false
}

func (p *qCondParser) parseFunctionPredicate() (qCondition, error) {
	name := tokenUpper(p.tokens[p.pos])
	p.pos++ // function name
	if p.pos >= len(p.tokens) || p.tokens[p.pos].text != "(" {
		return nil, errors.New("invalid function call")
	}
	p.pos++ // '('
	start := p.pos
	depth := 1
	for p.pos < len(p.tokens) && depth > 0 {
		switch p.tokens[p.pos].text {
		case "(":
			depth++
		case ")":
			depth--
		}
		if depth == 0 {
			break
		}
		p.pos++
	}
	if depth != 0 {
		return nil, errors.New("unbalanced function call")
	}
	argTokens := p.tokens[start:p.pos]
	p.pos++ // ')'
	var args []qValueExpr
	if len(argTokens) > 0 {
		for _, item := range splitQueryList(argTokens) {
			if len(item) == 0 {
				return nil, errors.New("empty function argument")
			}
			expr, err := parseQueryValueExpr(item)
			if err != nil {
				return nil, err
			}
			args = append(args, expr)
		}
	}
	return qFuncCond{name: name, args: args}, nil
}

func (p *qCondParser) parseInList() ([]qValueExpr, error) {
	if p.pos >= len(p.tokens) || p.tokens[p.pos].text != "(" {
		return nil, errors.New("expected '(' after IN")
	}
	p.pos++
	start := p.pos
	depth := 1
	for p.pos < len(p.tokens) && depth > 0 {
		switch p.tokens[p.pos].text {
		case "(":
			depth++
		case ")":
			depth--
		}
		if depth == 0 {
			break
		}
		p.pos++
	}
	if depth != 0 {
		return nil, errors.New("unbalanced IN list")
	}
	listTokens := p.tokens[start:p.pos]
	p.pos++
	if len(listTokens) == 0 {
		return nil, errors.New("empty IN list")
	}
	var values []qValueExpr
	for _, item := range splitQueryList(listTokens) {
		if len(item) == 0 {
			return nil, errors.New("empty IN value")
		}
		expr, err := parseQueryValueExpr(item)
		if err != nil {
			return nil, err
		}
		values = append(values, expr)
	}
	return values, nil
}

func (p *qCondParser) parsePrimary() (qCondition, error) {
	t, ok := p.peek()
	if !ok {
		return nil, errors.New("missing condition")
	}
	if t.kind == "ident" && p.pos+1 < len(p.tokens) && p.tokens[p.pos+1].text == "(" &&
		isQueryPredicateFunction(tokenUpper(t)) {
		return p.parseFunctionPredicate()
	}
	if t.text == "(" {
		// Could be a grouped condition; parse until matching ')'.
		depth := 0
		start := p.pos
		var inner []qToken
		for p.pos < len(p.tokens) {
			tok := p.tokens[p.pos]
			if tok.text == "(" {
				depth++
				if depth == 1 {
					p.pos++
					continue
				}
			} else if tok.text == ")" {
				depth--
				if depth == 0 {
					p.pos++
					break
				}
			}
			if depth >= 1 {
				inner = append(inner, tok)
			}
			p.pos++
		}
		if depth != 0 {
			return nil, errors.New("unbalanced parentheses")
		}
		_ = start
		sub := &qCondParser{tokens: inner}
		return sub.parse()
	}
	// Collect lhs expression tokens until operator, IS, or end.
	var lhsTokens []qToken
	depth := 0
	for p.pos < len(p.tokens) {
		tok := p.tokens[p.pos]
		if tok.text == "(" {
			depth++
		} else if tok.text == ")" && depth > 0 {
			depth--
		}
		if depth == 0 {
			if tok.kind == "op" {
				break
			}
			if tokenUpper(tok) == "IS" || tokenUpper(tok) == "IN" {
				break
			}
			if tokenUpper(tok) == "NOT" && p.pos+1 < len(p.tokens) &&
				tokenUpper(p.tokens[p.pos+1]) == "IN" {
				break
			}
			if tok.text == ")" {
				break
			}
		}
		lhsTokens = append(lhsTokens, tok)
		p.pos++
	}
	if len(lhsTokens) == 0 {
		return nil, errors.New("missing left operand")
	}
	lhs, err := parseQueryValueExpr(lhsTokens)
	if err != nil {
		return nil, err
	}
	if p.matchKeyword("IN") {
		values, err := p.parseInList()
		if err != nil {
			return nil, err
		}
		return qInCond{lhs: lhs, values: values}, nil
	}
	if p.matchKeyword("NOT") {
		if !p.matchKeyword("IN") {
			return nil, errors.New("expected IN after NOT")
		}
		values, err := p.parseInList()
		if err != nil {
			return nil, err
		}
		return qInCond{lhs: lhs, values: values, negate: true}, nil
	}
	if p.matchKeyword("IS") {
		negate := p.matchKeyword("NOT")
		if !p.matchKeyword("NULL") {
			return nil, errors.New("expected NULL after IS")
		}
		op := "IS_NULL"
		if negate {
			op = "IS_NOT_NULL"
		}
		return qCompareCond{op: op, lhs: lhs}, nil
	}
	opTok, ok := p.peek()
	if !ok || opTok.kind != "op" {
		// Bare boolean expression, e.g. WHERE c.active OR ...
		cond, err := parseQueryValueExpr(lhsTokens)
		if err != nil {
			return nil, err
		}
		return qValueBoolCond{expr: cond}, nil
	}
	p.pos++
	switch opTok.text {
	case "=", "!=", "<>", "<", "<=", ">", ">=":
	default:
		return nil, errors.New("unsupported operator")
	}
	// Collect RHS tokens until AND/OR or closing paren.
	start := p.pos
	depth = 0
	for p.pos < len(p.tokens) {
		tok := p.tokens[p.pos]
		if tok.text == "(" {
			depth++
		} else if tok.text == ")" {
			if depth == 0 {
				break
			}
			depth--
		}
		if depth == 0 && (tokenUpper(tok) == "AND" || tokenUpper(tok) == "OR") {
			break
		}
		p.pos++
	}
	rhsTokens := p.tokens[start:p.pos]
	if len(rhsTokens) == 0 {
		return nil, errors.New("missing right operand")
	}
	rhs, err := parseQueryValueExpr(rhsTokens)
	if err != nil {
		return nil, err
	}
	return qCompareCond{op: opTok.text, lhs: lhs, rhs: rhs}, nil
}

type qProjection struct {
	expr  qValueExpr
	alias string
}

type qOrderSpec struct {
	expr qValueExpr
	desc bool
}

type cosmosParsedQuery struct {
	valueMode    bool
	selectAll    bool
	projections  []qProjection
	aggregateOp  string
	aggregateArg qValueExpr
	countAll     bool
	aggregateAs  string
	filter       qCondition
	top          int
	distinct     bool
	orderBy      []qOrderSpec
}

func parseCosmosQuery(query string) (*cosmosParsedQuery, error) {
	tokens, err := tokenizeQuery(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(query), ";")))
	if err != nil {
		return nil, err
	}
	if len(tokens) == 0 {
		return &cosmosParsedQuery{selectAll: true}, nil
	}
	if tokenUpper(tokens[0]) != "SELECT" {
		return nil, errors.New("query must start with SELECT")
	}
	out := &cosmosParsedQuery{top: -1}
	i := 1
	for i < len(tokens) {
		switch tokenUpper(tokens[i]) {
		case "VALUE":
			out.valueMode = true
			i++
		case "DISTINCT":
			out.distinct = true
			i++
		case "TOP":
			i++
			if i >= len(tokens) || tokens[i].kind != "number" || tokens[i].num < 0 {
				return nil, errors.New("TOP requires a non-negative integer")
			}
			out.top = int(tokens[i].num)
			i++
		default:
			goto modifiersDone
		}
	}
modifiersDone:
	fromIdx := -1
	depth := 0
	for j := i; j < len(tokens); j++ {
		switch tokens[j].text {
		case "(":
			depth++
		case ")":
			if depth > 0 {
				depth--
			}
		}
		if depth == 0 && tokenUpper(tokens[j]) == "FROM" {
			fromIdx = j
			break
		}
	}
	if fromIdx < 0 {
		return nil, errors.New("missing FROM clause")
	}
	selectTokens := tokens[i:fromIdx]
	if len(selectTokens) == 0 {
		return nil, errors.New("missing select list")
	}
	if len(selectTokens) == 1 && (selectTokens[0].text == "*" ||
		(selectTokens[0].kind == "ident" && !isQueryKeyword(selectTokens[0].text))) {
		out.selectAll = true
	} else if isAggregateSelect(selectTokens) {
		fn := strings.ToUpper(selectTokens[0].text)
		open := 1
		closeIdx := len(selectTokens) - 1
		for closeIdx > open && selectTokens[closeIdx].text != ")" {
			closeIdx--
		}
		if closeIdx <= open || selectTokens[open].text != "(" || selectTokens[closeIdx].text != ")" {
			return nil, errors.New("invalid aggregate expression")
		}
		argTokens := selectTokens[open+1 : closeIdx]
		out.aggregateOp = fn
		if len(argTokens) == 1 && (argTokens[0].text == "*" || (argTokens[0].kind == "number" && argTokens[0].num == 1)) {
			out.countAll = true
		} else if len(argTokens) > 0 {
			arg, err := parseQueryValueExpr(argTokens)
			if err != nil {
				return nil, err
			}
			out.aggregateArg = arg
		}
		if closeIdx+1 < len(selectTokens) {
			rest := selectTokens[closeIdx+1:]
			if len(rest) >= 2 && tokenUpper(rest[0]) == "AS" && rest[1].kind == "ident" {
				out.aggregateAs = rest[1].text
			} else if len(rest) == 1 && rest[0].kind == "ident" {
				out.aggregateAs = rest[0].text
			} else {
				return nil, errors.New("invalid aggregate alias")
			}
		}
		if out.aggregateOp != "COUNT" && out.aggregateArg == nil {
			return nil, errors.New("aggregate requires a field argument")
		}
	} else {
		items := splitQueryList(selectTokens)
		for _, item := range items {
			alias := ""
			exprTokens := item
			for k := 0; k < len(item); k++ {
				if tokenUpper(item[k]) == "AS" && k+1 < len(item) && item[k+1].kind == "ident" {
					alias = item[k+1].text
					exprTokens = item[:k]
					break
				}
			}
			if len(exprTokens) == 0 {
				return nil, errors.New("empty projection")
			}
			expr, err := parseQueryValueExpr(exprTokens)
			if err != nil {
				return nil, err
			}
			if alias == "" {
				if pe, ok := expr.(qPathExpr); ok {
					if len(pe.path) > 0 {
						alias = pe.path[len(pe.path)-1]
					} else {
						alias = pe.root
					}
				} else {
					alias = "$1"
				}
			}
			out.projections = append(out.projections, qProjection{expr: expr, alias: alias})
		}
	}
	// Consume source alias from FROM clause.
	j := fromIdx + 1
	if j >= len(tokens) {
		return nil, errors.New("missing FROM source")
	}
	j++
	if j < len(tokens) && tokenUpper(tokens[j]) == "AS" {
		j += 2
	} else if j < len(tokens) && tokens[j].kind == "ident" && tokenUpper(tokens[j]) != "WHERE" &&
		tokenUpper(tokens[j]) != "ORDER" && tokenUpper(tokens[j]) != "GROUP" {
		j++
	}
	if j < len(tokens) && tokenUpper(tokens[j]) == "WHERE" {
		j++
		start := j
		depth = 0
		for j < len(tokens) {
			tok := tokens[j]
			if tok.text == "(" {
				depth++
			} else if tok.text == ")" && depth > 0 {
				depth--
			}
			if depth == 0 && (tokenUpper(tok) == "ORDER" || tokenUpper(tok) == "GROUP") {
				break
			}
			j++
		}
		condParser := &qCondParser{tokens: tokens[start:j]}
		filter, err := condParser.parse()
		if err != nil {
			return nil, err
		}
		out.filter = filter
	}
	for j < len(tokens) {
		switch tokenUpper(tokens[j]) {
		case "ORDER":
			j++
			if j >= len(tokens) || tokenUpper(tokens[j]) != "BY" {
				return nil, errors.New("expected BY after ORDER")
			}
			j++
			for _, item := range splitQueryList(tokens[j:]) {
				if len(item) == 0 {
					return nil, errors.New("empty ORDER BY expression")
				}
				desc := false
				if last := tokenUpper(item[len(item)-1]); last == "DESC" {
					desc = true
					item = item[:len(item)-1]
				} else if last == "ASC" {
					item = item[:len(item)-1]
				}
				if len(item) == 0 {
					return nil, errors.New("missing ORDER BY expression")
				}
				expr, err := parseQueryValueExpr(item)
				if err != nil {
					return nil, err
				}
				out.orderBy = append(out.orderBy, qOrderSpec{expr: expr, desc: desc})
			}
			j = len(tokens)
		case "GROUP":
			return nil, errors.New("GROUP BY is not supported")
		default:
			return nil, errors.New("unsupported query clause")
		}
	}
	return out, nil
}

func isQueryKeyword(s string) bool {
	switch strings.ToUpper(s) {
	case "VALUE", "FROM", "WHERE", "ORDER", "GROUP", "AS", "DISTINCT", "TOP":
		return true
	}
	return false
}

func isAggregateSelect(tokens []qToken) bool {
	if len(tokens) < 3 || tokens[0].kind != "ident" || tokens[1].text != "(" {
		return false
	}
	switch strings.ToUpper(tokens[0].text) {
	case "COUNT", "SUM", "AVG", "MIN", "MAX":
		return true
	}
	return false
}

func splitQueryList(tokens []qToken) [][]qToken {
	var out [][]qToken
	depth := 0
	start := 0
	for i, tok := range tokens {
		switch tok.text {
		case "(":
			depth++
		case ")":
			if depth > 0 {
				depth--
			}
		case ",":
			if depth == 0 {
				out = append(out, tokens[start:i])
				start = i + 1
			}
		}
	}
	out = append(out, tokens[start:])
	return out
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

// EvaluateCosmosQuery runs a basic Cosmos SQL query over the supplied JSON
// documents. It supports SELECT *, property equality/comparison filters with
// AND/OR/NOT, parameterized values, simple projections, and COUNT/SUM/AVG/MIN/
// MAX aggregates including SELECT VALUE COUNT(1) FROM c.
func EvaluateCosmosQuery(rawDocs []string, query string, rawParams []any) ([]json.RawMessage, error) {
	parsed, err := parseCosmosQuery(query)
	if err != nil {
		return nil, err
	}
	params := parseCosmosQueryParams(rawParams)
	docs := make([]map[string]any, 0, len(rawDocs))
	rawByIndex := make([]string, 0, len(rawDocs))
	for _, raw := range rawDocs {
		dec := json.NewDecoder(strings.NewReader(raw))
		dec.UseNumber()
		var doc map[string]any
		if err := dec.Decode(&doc); err != nil {
			continue
		}
		if parsed.filter != nil && !parsed.filter.eval(doc, params) {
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
				av, aok := spec.expr.eval(docs[ia], params)
				bv, bok := spec.expr.eval(docs[ib], params)
				if !aok || !bok {
					if aok == bok {
						continue
					}
					if spec.desc {
						return !aok
					}
					return aok
				}
				cmp, ok := qOrderCompare(av, bv)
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
	if parsed.aggregateOp != "" {
		if parsed.top == 0 {
			return []json.RawMessage{}, nil
		}
		// A single aggregate row is returned when TOP is absent (top == -1)
		// or positive.
		var agg any
		switch parsed.aggregateOp {
		case "COUNT":
			if parsed.countAll || parsed.aggregateArg == nil {
				agg = len(docs)
			} else {
				count := 0
				for _, doc := range docs {
					if v, ok := parsed.aggregateArg.eval(doc, params); ok && v != nil {
						count++
					}
				}
				agg = count
			}
		case "SUM", "AVG", "MIN", "MAX":
			var vals []float64
			for _, doc := range docs {
				v, ok := parsed.aggregateArg.eval(doc, params)
				if !ok {
					continue
				}
				if n, ok := qNumber(v); ok {
					vals = append(vals, n)
				}
			}
			switch parsed.aggregateOp {
			case "SUM":
				sum := 0.0
				for _, v := range vals {
					sum += v
				}
				agg = sum
			case "AVG":
				if len(vals) > 0 {
					sum := 0.0
					for _, v := range vals {
						sum += v
					}
					agg = sum / float64(len(vals))
				} else {
					agg = nil
				}
			case "MIN":
				if len(vals) > 0 {
					m := vals[0]
					for _, v := range vals[1:] {
						if v < m {
							m = v
						}
					}
					agg = m
				} else {
					agg = nil
				}
			case "MAX":
				if len(vals) > 0 {
					m := vals[0]
					for _, v := range vals[1:] {
						if v > m {
							m = v
						}
					}
					agg = m
				} else {
					agg = nil
				}
			}
		}
		var payload any = agg
		if !parsed.valueMode {
			alias := parsed.aggregateAs
			if alias == "" {
				alias = "$1"
			}
			payload = map[string]any{alias: agg}
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		return []json.RawMessage{b}, nil
	}
	if parsed.top == 0 {
		return []json.RawMessage{}, nil
	}
	out := make([]json.RawMessage, 0, len(docs))
	limit := parsed.top
	if parsed.selectAll {
		seen := map[string]struct{}{}
		for _, raw := range rawByIndex {
			if parsed.distinct {
				key := raw
				var decoded any
				if json.Unmarshal([]byte(raw), &decoded) == nil {
					if canonical, err := json.Marshal(decoded); err == nil {
						key = string(canonical)
					}
				}
				if _, ok := seen[key]; ok {
					continue
				}
				seen[key] = struct{}{}
			}
			out = append(out, json.RawMessage(raw))
			if limit > 0 && len(out) >= limit {
				break
			}
		}
		return out, nil
	}
	seen := map[string]struct{}{}
	for _, doc := range docs {
		var b []byte
		if parsed.valueMode && len(parsed.projections) == 1 {
			v, ok := parsed.projections[0].expr.eval(doc, params)
			if !ok {
				continue
			}
			var err error
			b, err = json.Marshal(v)
			if err != nil {
				return nil, err
			}
		} else {
			proj := map[string]any{}
			for _, p := range parsed.projections {
				if v, ok := p.expr.eval(doc, params); ok {
					proj[p.alias] = v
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
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out, nil
}
