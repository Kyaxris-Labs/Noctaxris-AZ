package eventgrid

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
)

var (
	errFilterNotObject = errors.New("properties.filter must be a JSON object")
	errFilterInvalid   = errors.New("properties.filter is invalid")
	errAdvancedFilters = errors.New("properties.filter.advancedFilters is not supported")
)

// filterJSONFromBody persists properties.filter.
// A missing filter stores {}. A present value that is not a JSON object,
// a filter that does not parse, or a non-empty advancedFilters array is rejected.
func filterJSONFromBody(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "{}", nil
	}
	if _, err := parseEventFilter(string(trimmed)); err != nil {
		return "", err
	}
	return string(trimmed), nil
}

type eventFilter struct {
	allowsAllTypes bool
	types          []string
	begins         string
	ends           string
	caseSensitive  bool
}

// parseEventFilter reads a basic event subscription filter.
// Omitted, empty, or the exact event type All accepts every event type.
// Invalid JSON, a non-object, or a non-empty advancedFilters array fails closed.
func parseEventFilter(filterJSON string) (eventFilter, error) {
	trimmed := bytes.TrimSpace([]byte(filterJSON))
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) {
		return eventFilter{allowsAllTypes: true}, nil
	}
	if !json.Valid(trimmed) {
		return eventFilter{}, errFilterInvalid
	}
	if trimmed[0] != '{' {
		return eventFilter{}, errFilterNotObject
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &fields); err != nil {
		return eventFilter{}, errFilterInvalid
	}
	if adv, ok := fields["advancedFilters"]; ok {
		rejected, err := advancedFiltersRejected(adv)
		if err != nil {
			return eventFilter{}, err
		}
		if rejected {
			return eventFilter{}, errAdvancedFilters
		}
	}
	f := eventFilter{allowsAllTypes: true}
	if raw, ok := fields["includedEventTypes"]; ok {
		types, allowsAll, err := parseIncludedEventTypes(raw)
		if err != nil {
			return eventFilter{}, err
		}
		f.types = types
		f.allowsAllTypes = allowsAll
	}
	if raw, ok := fields["subjectBeginsWith"]; ok {
		s, err := parseOptionalString(raw)
		if err != nil {
			return eventFilter{}, err
		}
		f.begins = s
	}
	if raw, ok := fields["subjectEndsWith"]; ok {
		s, err := parseOptionalString(raw)
		if err != nil {
			return eventFilter{}, err
		}
		f.ends = s
	}
	if raw, ok := fields["isSubjectCaseSensitive"]; ok {
		b, err := parseOptionalBool(raw)
		if err != nil {
			return eventFilter{}, err
		}
		f.caseSensitive = b
	}
	return f, nil
}

func parseIncludedEventTypes(raw json.RawMessage) ([]string, bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, true, nil
	}
	var types []string
	if err := json.Unmarshal(trimmed, &types); err != nil {
		return nil, false, errFilterInvalid
	}
	if len(types) == 0 {
		return nil, true, nil
	}
	for _, eventType := range types {
		// encoding/json accepts a null array element as an empty string.
		if strings.TrimSpace(eventType) == "" {
			return nil, false, errFilterInvalid
		}
	}
	for _, eventType := range types {
		if eventType == "All" {
			return types, true, nil
		}
	}
	return types, false, nil
}

func parseOptionalString(raw json.RawMessage) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", errFilterInvalid
	}
	return s, nil
}

func parseOptionalBool(raw json.RawMessage) (bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false, nil
	}
	var b bool
	if err := json.Unmarshal(trimmed, &b); err != nil {
		return false, errFilterInvalid
	}
	return b, nil
}

// advancedFiltersRejected reports whether advancedFilters must be refused.
// Null and an empty array are accepted. Any other JSON value is refused.
func advancedFiltersRejected(raw json.RawMessage) (bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false, nil
	}
	if trimmed[0] != '[' {
		return true, nil
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(trimmed, &arr); err != nil {
		return false, errFilterInvalid
	}
	return len(arr) > 0, nil
}

// subscriptionDelivery selects the webhook body for one subscription.
// ok is false when the filter does not parse or matches nothing (silent miss, no HTTP).
// A body that is not a JSON array is delivered unchanged only when every event
// type is accepted and no subject prefix or suffix is set.
func subscriptionDelivery(raw []byte, filterJSON string) ([]byte, bool) {
	f, err := parseEventFilter(filterJSON)
	if err != nil {
		return nil, false
	}
	if f.allowsAllTypes && f.begins == "" && f.ends == "" {
		return raw, true
	}
	if !isJSONArray(raw) {
		return nil, false
	}
	var events []json.RawMessage
	if err := json.Unmarshal(raw, &events); err != nil {
		return nil, false
	}
	matched := make([]json.RawMessage, 0, len(events))
	for _, ev := range events {
		if eventMatches(ev, f) {
			matched = append(matched, ev)
		}
	}
	if len(matched) == 0 {
		return nil, false
	}
	out, err := json.Marshal(matched)
	if err != nil {
		return nil, false
	}
	return out, true
}

func eventMatches(ev json.RawMessage, f eventFilter) bool {
	var probe struct {
		EventType string          `json:"eventType"`
		Subject   json.RawMessage `json:"subject"`
	}
	if err := json.Unmarshal(ev, &probe); err != nil {
		return false
	}
	if !f.allowsAllTypes && !eventTypeListed(probe.EventType, f.types) {
		return false
	}
	if f.begins == "" && f.ends == "" {
		return true
	}
	subject, ok := subjectString(probe.Subject)
	if !ok {
		return false
	}
	return subjectAccepted(subject, f)
}

func subjectString(raw json.RawMessage) (string, bool) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", false
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", false
	}
	return s, true
}

func subjectAccepted(subject string, f eventFilter) bool {
	if f.caseSensitive {
		if f.begins != "" && !strings.HasPrefix(subject, f.begins) {
			return false
		}
		if f.ends != "" && !strings.HasSuffix(subject, f.ends) {
			return false
		}
		return true
	}
	if f.begins != "" && !hasPrefixFold(subject, f.begins) {
		return false
	}
	if f.ends != "" && !hasSuffixFold(subject, f.ends) {
		return false
	}
	return true
}

// hasPrefixFold compares a prefix by character. Byte length is wrong when
// case folding keeps the same characters but not the same UTF-8 width.
func hasPrefixFold(s, prefix string) bool {
	if prefix == "" {
		return true
	}
	sr := []rune(s)
	pr := []rune(prefix)
	if len(pr) > len(sr) {
		return false
	}
	return strings.EqualFold(string(sr[:len(pr)]), prefix)
}

func hasSuffixFold(s, suffix string) bool {
	if suffix == "" {
		return true
	}
	sr := []rune(s)
	pr := []rune(suffix)
	if len(pr) > len(sr) {
		return false
	}
	return strings.EqualFold(string(sr[len(sr)-len(pr):]), suffix)
}

func isJSONArray(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && trimmed[0] == '['
}

func eventTypeListed(eventType string, types []string) bool {
	for _, listed := range types {
		if listed == eventType {
			return true
		}
	}
	return false
}
