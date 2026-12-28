package amqp

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestParseMessageAndDeliveryAnnotations(t *testing.T) {
	raw := newDataMessagePayload([]byte("hello"))
	msg, err := ParseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	if string(msg.DataBody()) != "hello" {
		t.Fatalf("body %q", msg.DataBody())
	}
	if msg.SessionID() != "" || msg.MessageID() != nil {
		t.Fatal("unexpected metadata on data-only message")
	}
	// Add properties + application properties sections manually.
	props := encodeSection(secProperties, []any{uuid.New(), nil, nil, nil, nil, nil, "text/plain", nil, nil, nil, "sess-1"})
	app := encodeSection(secApplicationProp, Map{{Key: "k", Value: "v"}, {Key: "n", Value: int32(4)}})
	combined := append(props, raw...)
	combined = append(combined, app...)
	// app-properties should precede body per spec; decode_payload handles order
	// too but keep a valid order for delivery rebuild.
	combined = append(props, app...)
	combined = append(combined, raw...)
	mv, err := ParseMessage(combined)
	if err != nil {
		t.Fatal(err)
	}
	if mv.SessionID() != "sess-1" {
		t.Fatalf("session %q", mv.SessionID())
	}
	if v, ok := mv.ApplicationProperties().Get("k"); !ok || asString(v) != "v" {
		t.Fatalf("app props %#v", mv.ApplicationProperties())
	}
	if secs := mv.Sections(); len(secs) != 3 {
		t.Fatalf("sections %d", len(secs))
	}

	meta := deliveryMeta{
		SequenceNumber:        42,
		EnqueuedTime:          time.Unix(1700000000, 0).UTC(),
		LockedUntil:           time.Unix(1700000100, 0).UTC(),
		DeliveryCount:         2,
		DeadLetter:            true,
		DeadLetterReason:      "Bad",
		DeadLetterDescription: "shape",
		PartitionKey:          "pk-1",
	}
	built, err := buildDeliveryPayload(combined, meta)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseMessage(built)
	if err != nil {
		t.Fatalf("rebuilt payload: %v", err)
	}
	if string(got.DataBody()) != "hello" {
		t.Fatalf("rebuilt body %q", got.DataBody())
	}
	header := got.msg.headerFields()
	if len(header) < 5 || asUint32Val(header[4]) != 2 {
		t.Fatalf("header %#v", header)
	}
	ann := got.msg.annotations()
	if v, ok := ann.Get("x-opt-sequence-number"); !ok || asInt64Val(v) != 42 {
		t.Fatalf("sequence annotation %#v", ann)
	}
	if _, ok := ann.Get("x-opt-enqueued-time"); !ok {
		t.Fatal("missing enqueued time")
	}
	if _, ok := ann.Get("x-opt-locked-until"); !ok {
		t.Fatal("missing locked-until")
	}
	if v, ok := ann.Get("x-opt-partition-key"); !ok || asString(v) != "pk-1" {
		t.Fatalf("partition %#v", ann)
	}
	appMap := got.msg.appProperties()
	if v, ok := appMap.Get("DeadLetterReason"); !ok || asString(v) != "Bad" {
		t.Fatalf("DLQ reason %#v", appMap)
	}
	if v, ok := appMap.Get("k"); !ok || asString(v) != "v" {
		t.Fatalf("preserved app props %#v", appMap)
	}

	// nil raw -> synthesized empty data message
	built, err = buildDeliveryPayload(nil, deliveryMeta{SequenceNumber: 1})
	if err != nil || len(built) == 0 {
		t.Fatalf("nil payload: %v", err)
	}
	// malformed raw is rejected
	if _, err := buildDeliveryPayload([]byte{0x01, 0x02}, deliveryMeta{}); err == nil {
		t.Fatal("malformed payload accepted")
	}
	if _, err := parseMessage(nil); err == nil {
		t.Fatal("empty message accepted")
	}
	if _, err := parseMessage([]byte{0x40}); err == nil {
		t.Fatal("non-described section accepted")
	}
	if _, err := parseMessage([]byte{0x00, 0xa3, 0x01, 'x', 0x45}); err == nil {
		t.Fatal("symbol section descriptor accepted")
	}
	if _, err := parseMessage([]byte{0x00, 0x53, 0x70, 0x00}); err == nil {
		t.Fatal("short section accepted")
	}
	// zero-length consume guard not directly reachable; unknown sections are preserved.
	custom := encodeSection(0x7f, "custom")
	mv2, err := ParseMessage(append(custom, raw...))
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := buildDeliveryPayload(mv2.Raw(), deliveryMeta{SequenceNumber: 9})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rebuilt), "custom") {
		t.Fatal("unknown section dropped")
	}
}

func asUint32Val(v any) uint32 {
	n, _ := asUint32(v)
	return n
}

func asInt64Val(v any) int64 {
	n, _ := asInt64(v)
	return n
}

func TestManagementMessageAndOutcomes(t *testing.T) {
	corr := uuid.New()
	payload := buildMgmtMessage(corr, 200, "ok", Map{{Key: "messages", Value: []any{Map{{Key: "message", Value: []byte{1, 2}}}}}}, "")
	mv, err := ParseMessage(payload)
	if err != nil {
		t.Fatal(err)
	}
	if mv.CorrelationID() != corr {
		t.Fatalf("correlation %v", mv.CorrelationID())
	}
	app := mv.ApplicationProperties()
	if v, ok := app.Get("statusCode"); !ok || asUint32Val(v) != 200 {
		t.Fatalf("statusCode %#v", app)
	}
	if v, ok := app.Get("status-code"); !ok || asUint32Val(v) != 200 {
		t.Fatalf("status-code %#v", app)
	}
	if v, ok := app.Get("statusDescription"); !ok || asString(v) != "ok" {
		t.Fatalf("statusDescription %#v", app)
	}
	body, ok := asMap(mv.ValueBody())
	if !ok {
		t.Fatalf("value body %T", mv.ValueBody())
	}
	if _, ok := body.Get("messages"); !ok {
		t.Fatalf("message body %#v", body)
	}
	errPayload := buildMgmtMessage(corr, 401, "denied", nil, "amqp:unauthorized-access")
	emv, err := ParseMessage(errPayload)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := emv.ApplicationProperties().Get("errorCondition"); asString(v) != "amqp:unauthorized-access" {
		t.Fatalf("errorCondition %#v", emv.ApplicationProperties())
	}
	if v, _ := emv.ApplicationProperties().Get("error-condition"); asString(v) != "amqp:unauthorized-access" {
		t.Fatal("error-condition missing")
	}

	// Outcome encode/decode.
	for _, o := range []Outcome{
		AcceptedOutcome(),
		ReleasedOutcome(),
		ModifiedOutcome(true, false),
		ModifiedOutcome(false, true),
		RejectedOutcome("com.microsoft:dead-letter", "reason", Map{{Key: "DeadLetterReason", Value: "R"}}),
		Outcome{Kind: "rejected"},
		Outcome{Kind: "received"},
		Outcome{Kind: "unknown"},
	} {
		dec := outcomeFromValue(o.encoded())
		if o.Kind != "unknown" && dec.Kind != o.Kind {
			t.Fatalf("outcome %q -> %q", o.Kind, dec.Kind)
		}
	}
	mod := outcomeFromValue(ModifiedOutcome(true, true).encoded())
	if !mod.Failed || !mod.UndeliverableHere {
		t.Fatalf("modified fields %#v", mod)
	}
	rej := outcomeFromValue(RejectedOutcome("cond", "desc", Map{{Key: "k", Value: "v"}}).encoded())
	if rej.Condition != "cond" || rej.Description != "desc" || len(rej.Info) != 1 {
		t.Fatalf("rejected fields %#v", rej)
	}
	if outcomeFromValue(nil).Kind != "accepted" || outcomeFromValue("x").Kind != "accepted" {
		t.Fatal("nil/unknown outcome")
	}
	if outcomeFromValue(Described{Descriptor: Symbol("x")}).Kind != "accepted" {
		t.Fatal("non-numeric outcome descriptor")
	}
	if outcomeFromValue(Described{Descriptor: uint32(0x24), Value: []any{}}).Kind != "accepted" {
		t.Fatal("accepted direct")
	}
	if outcomeFromValue(Described{Descriptor: uint32(0x27), Value: []any{true, true, nil}}).Kind != "modified" {
		t.Fatal("modified direct")
	}
	// Rejected with malformed error composite still yields rejected.
	if outcomeFromValue(Described{Descriptor: uint32(0x25), Value: []any{"not-described"}}).Kind != "rejected" {
		t.Fatal("malformed rejected")
	}
	rejInfo := outcomeFromValue(Described{Descriptor: uint32(0x25), Value: []any{Described{Descriptor: uint32(0x1d), Value: []any{Symbol("c"), "d", Map{{Key: "a", Value: "b"}}}}}})
	if rejInfo.Condition != "c" || rejInfo.Description != "d" {
		t.Fatal("rejected parse")
	}
	// acceptable outcome constructors
	if RejectedOutcome("c", "d", nil).encoded() == nil {
		t.Fatal("encoded rejected nil")
	}
}
