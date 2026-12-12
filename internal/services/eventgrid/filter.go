package eventgrid

import (
	"bytes"
	"encoding/json"
)

// filterJSONFromBody persists properties.filter. A missing filter, null, or
// non-object stores the empty object.
func filterJSONFromBody(raw json.RawMessage) string {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return "{}"
	}
	return string(trimmed)
}

// includedEventTypes reports the basic includedEventTypes list.
// Absent, empty, or a list containing All matches every event type.
func includedEventTypes(filterJSON string) (types []string, allowsAll bool) {
	trimmed := bytes.TrimSpace([]byte(filterJSON))
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("{}")) || bytes.Equal(trimmed, []byte("null")) {
		return nil, true
	}
	var f struct {
		IncludedEventTypes []string `json:"includedEventTypes"`
	}
	if err := json.Unmarshal(trimmed, &f); err != nil {
		return nil, true
	}
	if len(f.IncludedEventTypes) == 0 {
		return nil, true
	}
	for _, eventType := range f.IncludedEventTypes {
		if eventType == "All" {
			return f.IncludedEventTypes, true
		}
	}
	return f.IncludedEventTypes, false
}

// subscriptionDelivery selects the webhook body for one subscription.
// ok is false when the filter matches nothing (silent miss, no HTTP).
// A body that is not a JSON array is delivered unchanged only when the
// filter accepts every event type; a restrictive filter skips it.
func subscriptionDelivery(raw []byte, filterJSON string) ([]byte, bool) {
	types, allowsAll := includedEventTypes(filterJSON)
	if !isJSONArray(raw) {
		if allowsAll {
			return raw, true
		}
		return nil, false
	}
	if allowsAll {
		return raw, true
	}
	var events []json.RawMessage
	if err := json.Unmarshal(raw, &events); err != nil {
		return nil, false
	}
	matched := make([]json.RawMessage, 0, len(events))
	for _, ev := range events {
		var probe struct {
			EventType string `json:"eventType"`
		}
		if err := json.Unmarshal(ev, &probe); err != nil {
			continue
		}
		if eventTypeListed(probe.EventType, types) {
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
