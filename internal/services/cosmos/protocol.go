package cosmos

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

func (h *Handler) withCosmosHeaders(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		activity := strings.TrimSpace(r.Header.Get("x-ms-activity-id"))
		if activity == "" {
			activity = uuid.NewString()
		}
		w.Header().Set("x-ms-activity-id", activity)
		if w.Header().Get("x-ms-request-charge") == "" {
			w.Header().Set("x-ms-request-charge", "1")
		}
		if w.Header().Get("x-ms-serviceversion") == "" {
			w.Header().Set("x-ms-serviceversion", "2.0")
		}
		if w.Header().Get("x-ms-gatewayversion") == "" {
			w.Header().Set("x-ms-gatewayversion", "2.0")
		}
		next(w, r)
	}
}

func cosmosError(w http.ResponseWriter, status int, code, message string) {
	cosmosJSON(w, status, map[string]any{"code": code, "message": message})
}

func cosmosJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func cosmosETag(body []byte) string {
	sum := sha256.Sum256(body)
	return `"` + hex.EncodeToString(sum[:8]) + `"`
}

func cosmosValueString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(t), true
	case json.Number:
		return t.String(), true
	default:
		return "", false
	}
}

// extractPathValue follows a Cosmos partition key path such as /store_code or
// /a/b through a JSON document.
func extractPathValue(doc map[string]any, path string) (string, bool) {
	trimmed := strings.Trim(strings.TrimSpace(path), "/")
	if trimmed == "" {
		trimmed = "id"
	}
	parts := strings.Split(trimmed, "/")
	var cur any = doc
	for _, p := range parts {
		if p == "" {
			continue
		}
		m, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		cur, ok = m[p]
		if !ok {
			return "", false
		}
	}
	return cosmosValueString(cur)
}

var cosmosIDPredicate = regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])(?:c\.)?id\s*=\s*(@[a-z0-9_]+|'[^']*'|"[^"]*")`)

func parseQueryID(query string, params map[string]string) string {
	m := cosmosIDPredicate.FindStringSubmatch(query)
	if len(m) != 2 {
		return ""
	}
	token := strings.TrimSpace(m[1])
	if strings.HasPrefix(token, "@") {
		return params[strings.ToLower(token)]
	}
	if len(token) >= 2 && (token[0] == '\'' || token[0] == '"') {
		return token[1 : len(token)-1]
	}
	return token
}

func queryParamsMap(rawParams []any) map[string]string {
	out := map[string]string{}
	for _, p := range rawParams {
		m, ok := p.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		if name == "" {
			continue
		}
		if v, ok := cosmosValueString(m["value"]); ok {
			out[strings.ToLower(name)] = v
		}
	}
	return out
}
