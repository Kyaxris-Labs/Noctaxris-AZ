package eventgrid_test

import (
	"strings"
	"testing"
)

func TestHeldEventsDeliverOnMatchingSubscription(t *testing.T) {
	const topic = "orders"
	_, st, topicURL := newTopicFixture(t, topic)
	hook := newRecordedHook(t)
	raw := `[{"id":"2","eventType":"Contoso.Incident","subject":"i","data":{"marker":"held"},"eventTime":"2020-01-01T00:00:00Z"}]`
	if err := st.ReplaceHeldEventGridEvents(topic, raw); err != nil {
		t.Fatal(err)
	}
	statusFilter := map[string]any{"includedEventTypes": []string{"Contoso.Status"}}
	putEventSubscription(t, topicURL, "sub-a", hook.url, statusFilter, true)
	if bodies := hook.bodies(); len(bodies) != 0 {
		t.Fatalf("status filter delivered %d bodies", len(bodies))
	}
	incidentFilter := map[string]any{"includedEventTypes": []string{"Contoso.Incident"}}
	putEventSubscription(t, topicURL, "sub-a", hook.url, incidentFilter, true)
	bodies := hook.bodies()
	if len(bodies) != 1 || !strings.Contains(string(bodies[0]), "Contoso.Incident") || strings.Contains(string(bodies[0]), "Contoso.Status") {
		t.Fatalf("incident delivery = %#v", bodies)
	}
}
