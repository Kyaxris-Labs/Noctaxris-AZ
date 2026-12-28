package amqp

import (
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
)

// AMQP 1.0 message section descriptors.
const (
	secHeader          uint32 = 0x70
	secDeliveryAnnots  uint32 = 0x71
	secMessageAnnots   uint32 = 0x72
	secProperties      uint32 = 0x73
	secApplicationProp uint32 = 0x74
	secData            uint32 = 0x75
	secSequence        uint32 = 0x76
	secValue           uint32 = 0x77
	secFooter          uint32 = 0x78
)

type amqpSection struct {
	Code  uint32
	Raw   []byte
	Value any
}

type parsedMessage struct {
	Sections []amqpSection
}

func parseMessage(raw []byte) (*parsedMessage, error) {
	if len(raw) == 0 {
		return nil, errors.New("amqp: empty message payload")
	}
	msg := &parsedMessage{}
	off := 0
	for off < len(raw) {
		val, n, err := decodeValue(raw[off:], 0)
		if err != nil {
			return nil, err
		}
		if n <= 0 {
			return nil, errors.New("amqp: zero-length message section")
		}
		d, ok := val.(Described)
		if !ok {
			return nil, fmt.Errorf("amqp: message section is not a described value")
		}
		code, ok := descriptorCode(d.Descriptor)
		if !ok {
			return nil, fmt.Errorf("amqp: message section has non-numeric descriptor")
		}
		msg.Sections = append(msg.Sections, amqpSection{Code: code, Raw: raw[off : off+n], Value: d.Value})
		off += n
	}
	return msg, nil
}

func (m *parsedMessage) section(code uint32) *amqpSection {
	for i := range m.Sections {
		if m.Sections[i].Code == code {
			return &m.Sections[i]
		}
	}
	return nil
}

func (m *parsedMessage) headerFields() []any {
	sec := m.section(secHeader)
	if sec == nil {
		return nil
	}
	fields, _ := asList(sec.Value)
	return fields
}

func (m *parsedMessage) propertiesFields() []any {
	sec := m.section(secProperties)
	if sec == nil {
		return nil
	}
	fields, _ := asList(sec.Value)
	return fields
}

func (m *parsedMessage) annotations() Map {
	sec := m.section(secMessageAnnots)
	if sec == nil {
		return nil
	}
	mp, _ := asMap(sec.Value)
	return mp
}

func (m *parsedMessage) deliveryAnnotations() Map {
	sec := m.section(secDeliveryAnnots)
	if sec == nil {
		return nil
	}
	mp, _ := asMap(sec.Value)
	return mp
}

func (m *parsedMessage) appProperties() Map {
	sec := m.section(secApplicationProp)
	if sec == nil {
		return nil
	}
	mp, _ := asMap(sec.Value)
	return mp
}

func (m *parsedMessage) dataBody() []byte {
	var out []byte
	for _, sec := range m.Sections {
		if sec.Code == secData {
			switch v := sec.Value.(type) {
			case []byte:
				out = append(out, v...)
			case string:
				out = append(out, []byte(v)...)
			case Symbol:
				out = append(out, []byte(v)...)
			}
		}
	}
	return out
}

func (m *parsedMessage) sessionID() string {
	fields := m.propertiesFields()
	if len(fields) > 10 {
		if s, ok := asStringOK(fields[10]); ok && s != "" {
			return s
		}
	}
	// Partition key annotation is often mirrored from session id.
	if ann := m.annotations(); ann != nil {
		if v, ok := ann.Get("x-opt-partition-key"); ok {
			if s, ok := asStringOK(v); ok {
				return s
			}
		}
	}
	return ""
}

func (m *parsedMessage) messageID() any {
	fields := m.propertiesFields()
	if len(fields) > 0 && fields[0] != nil {
		return fields[0]
	}
	return nil
}

func (m *parsedMessage) correlationID() any {
	fields := m.propertiesFields()
	if len(fields) > 5 && fields[5] != nil {
		return fields[5]
	}
	return nil
}

func (m *parsedMessage) replyTo() string {
	fields := m.propertiesFields()
	if len(fields) > 4 {
		if s, ok := asStringOK(fields[4]); ok {
			return s
		}
	}
	return ""
}

func (m *parsedMessage) contentType() string {
	fields := m.propertiesFields()
	if len(fields) > 6 {
		if s, ok := asStringOK(fields[6]); ok {
			return s
		}
	}
	return ""
}

func (m *parsedMessage) partitionKey() string {
	ann := m.annotations()
	if ann == nil {
		return ""
	}
	if v, ok := ann.Get("x-opt-partition-key"); ok {
		switch t := v.(type) {
		case string:
			return t
		case Symbol:
			return string(t)
		case []byte:
			return string(t)
		default:
			if s, ok := asStringOK(v); ok {
				return s
			}
		}
	}
	return ""
}

// newDataMessagePayload builds a minimal AMQP message containing one data section.
func newDataMessagePayload(body []byte) []byte {
	return newDataMessageWithContentType(body, "")
}

func newDataMessageWithContentType(body []byte, contentType string) []byte {
	if body == nil {
		body = []byte{}
	}
	out := make([]byte, 0, len(body)+64)
	if contentType != "" {
		props := make([]any, 7)
		props[6] = contentType
		out = append(out, encodeDescribedValue(secProperties, props)...)
	}
	out = append(out, encodeDescribedValue(secData, body)...)
	return out
}

// NewDataMessagePayload builds an AMQP message with an optional content-type
// property and one data section. It is used by legacy HTTP seed routes so
// SDK consumers observe realistic content types.
func NewDataMessagePayload(body []byte, contentType string) []byte {
	return newDataMessageWithContentType(body, contentType)
}

// encodeSection encodes one message section.
func encodeSection(code uint32, value any) []byte {
	return encodeDescribedValue(code, value)
}

type deliveryMeta struct {
	SequenceNumber        int64
	EnqueuedTime          time.Time
	ScheduledEnqueueTime  time.Time
	LockedUntil           time.Time
	LockToken             string
	DeliveryCount         int
	DeadLetter            bool
	DeadLetterReason      string
	DeadLetterDescription string
	PartitionKey          string

	// Event Hubs delivery metadata.
	Offset               string
	HasLastEnqueued      bool
	LastEnqueuedSequence int64
	LastEnqueuedOffset   string
	LastEnqueuedTime     time.Time
	RetrievalTime        time.Time
}

// buildDeliveryPayload rewrites broker-controlled fields (header delivery
// count, message annotations, and dead-letter application properties) on top
// of the stored AMQP message payload while preserving user sections.
func buildDeliveryPayload(raw []byte, meta deliveryMeta) ([]byte, error) {
	if len(raw) == 0 {
		raw = newDataMessagePayload(nil)
	}
	msg, err := parseMessage(raw)
	if err != nil {
		return nil, err
	}
	origHeader := msg.headerFields()
	header := make([]any, 5)
	for i := 0; i < 5; i++ {
		if i < len(origHeader) {
			header[i] = origHeader[i]
		}
	}
	header[4] = uint32(meta.DeliveryCount)

	ann := make(Map, 0, len(msg.annotations())+6)
	ann = append(ann, msg.annotations()...)
	ann.Set("x-opt-sequence-number", int64(meta.SequenceNumber))
	enq := meta.EnqueuedTime
	if enq.IsZero() {
		enq = time.Now().UTC()
	}
	ann.Set("x-opt-enqueued-time", Timestamp(enq.UnixMilli()))
	if !meta.LockedUntil.IsZero() {
		ann.Set("x-opt-locked-until", Timestamp(meta.LockedUntil.UnixMilli()))
	}
	if !meta.ScheduledEnqueueTime.IsZero() {
		ann.Set("x-opt-scheduled-enqueue-time", Timestamp(meta.ScheduledEnqueueTime.UnixMilli()))
	}
	if meta.Offset != "" {
		ann.Set("x-opt-offset", []byte(meta.Offset))
	}
	if meta.PartitionKey != "" {
		ann.Set("x-opt-partition-key", meta.PartitionKey)
	}
	annotationsRaw := encodeSection(secMessageAnnots, ann)

	deliveryAnnRaw := []byte(nil)
	if meta.HasLastEnqueued {
		lastTime := meta.LastEnqueuedTime
		if lastTime.IsZero() {
			lastTime = enq
		}
		retrieval := meta.RetrievalTime
		if retrieval.IsZero() {
			retrieval = time.Now().UTC()
		}
		dann := Map{
			{Key: Symbol("last_enqueued_sequence_number"), Value: meta.LastEnqueuedSequence},
			{Key: Symbol("last_enqueued_offset"), Value: []byte(meta.LastEnqueuedOffset)},
			{Key: Symbol("last_enqueued_time_utc"), Value: Timestamp(lastTime.UnixMilli())},
			{Key: Symbol("runtime_info_retrieval_time_utc"), Value: Timestamp(retrieval.UnixMilli())},
		}
		deliveryAnnRaw = encodeSection(secDeliveryAnnots, dann)
	}

	appRaw := []byte(nil)
	rebuildApp := false
	if meta.DeadLetter || meta.DeadLetterReason != "" || meta.DeadLetterDescription != "" {
		rebuildApp = true
		app := make(Map, 0, len(msg.appProperties())+2)
		app = append(app, msg.appProperties()...)
		if meta.DeadLetterReason != "" {
			app.SetString("DeadLetterReason", meta.DeadLetterReason)
		}
		if meta.DeadLetterDescription != "" {
			app.SetString("DeadLetterErrorDescription", meta.DeadLetterDescription)
		}
		appRaw = encodeSection(secApplicationProp, app)
	}

	out := make([]byte, 0, len(raw)+160)
	out = append(out, EncodeDescribedList(secHeader, header)...)
	if len(deliveryAnnRaw) > 0 {
		out = append(out, deliveryAnnRaw...)
	}
	emittedAnn := false
	emittedApp := !rebuildApp
	for _, sec := range msg.Sections {
		switch sec.Code {
		case secHeader:
			continue
		case secDeliveryAnnots:
			if len(deliveryAnnRaw) > 0 {
				continue
			}
		case secMessageAnnots:
			if emittedAnn {
				continue
			}
			out = append(out, annotationsRaw...)
			emittedAnn = true
			continue
		case secApplicationProp:
			if rebuildApp {
				if !emittedApp {
					out = append(out, appRaw...)
					emittedApp = true
				}
				continue
			}
		}
		if !emittedAnn && (sec.Code == secProperties || sec.Code == secApplicationProp || sec.Code == secData || sec.Code == secSequence || sec.Code == secValue || sec.Code == secFooter) {
			out = append(out, annotationsRaw...)
			emittedAnn = true
		}
		if !emittedApp && (sec.Code == secData || sec.Code == secSequence || sec.Code == secValue || sec.Code == secFooter) {
			out = append(out, appRaw...)
			emittedApp = true
		}
		out = append(out, sec.Raw...)
	}
	if !emittedAnn {
		out = append(out, annotationsRaw...)
	}
	if !emittedApp {
		out = append(out, appRaw...)
	}
	return out, nil
}

// buildMgmtMessage builds a management-response AMQP message with
// correlation-id matching the request and both the hyphenated (CBS) and
// camelCase (entity management) status fields the Python SDK looks for.
func buildMgmtMessage(correlationID any, statusCode int32, statusDescription string, value any, errorCondition string) []byte {
	msgID := uuid.New()
	props := []any{msgID, nil, nil, nil, nil, correlationID}
	appProps := Map{
		{Key: "statusCode", Value: uint32(statusCode)},
		{Key: "statusDescription", Value: statusDescription},
		{Key: "status-code", Value: uint32(statusCode)},
		{Key: "status-description", Value: statusDescription},
	}
	if errorCondition != "" {
		appProps = append(appProps, MapEntry{Key: "errorCondition", Value: errorCondition})
		appProps = append(appProps, MapEntry{Key: "error-condition", Value: errorCondition})
	}
	out := make([]byte, 0, 128)
	out = append(out, encodeSection(secProperties, props)...)
	out = append(out, encodeSection(secApplicationProp, appProps)...)
	if value != nil {
		out = append(out, encodeSection(secValue, value)...)
	}
	return out
}

// outcome descriptor codes.
const (
	outcomeReceived uint32 = 0x23
	outcomeAccepted uint32 = 0x24
	outcomeRejected uint32 = 0x25
	outcomeReleased uint32 = 0x26
	outcomeModified uint32 = 0x27
)

// Outcome is an AMQP delivery outcome used by the server and backends.
type Outcome struct {
	Kind              string // accepted, rejected, released, modified, received
	Failed            bool
	UndeliverableHere bool
	Condition         string
	Description       string
	Info              Map
}

func acceptedOutcome() Outcome { return Outcome{Kind: "accepted"} }

// AcceptedOutcome returns the accepted settlement outcome.
func AcceptedOutcome() Outcome { return acceptedOutcome() }

// RejectedOutcome returns a rejected settlement outcome with an AMQP error.
func RejectedOutcome(condition, description string, info Map) Outcome {
	return Outcome{Kind: "rejected", Condition: condition, Description: description, Info: info}
}

// ModifiedOutcome returns a modified settlement outcome (abandon/defer).
func ModifiedOutcome(deliveryFailed, undeliverableHere bool) Outcome {
	return Outcome{Kind: "modified", Failed: deliveryFailed, UndeliverableHere: undeliverableHere}
}

// ReleasedOutcome returns the released settlement outcome.
func ReleasedOutcome() Outcome { return Outcome{Kind: "released"} }

func outcomeFromValue(v any) Outcome {
	if v == nil {
		return Outcome{Kind: "accepted"}
	}
	d, ok := v.(Described)
	if !ok {
		return Outcome{Kind: "accepted"}
	}
	code, ok := descriptorCode(d.Descriptor)
	if !ok {
		return Outcome{Kind: "accepted"}
	}
	switch code {
	case outcomeAccepted:
		return Outcome{Kind: "accepted"}
	case outcomeReleased:
		return Outcome{Kind: "released"}
	case outcomeReceived:
		return Outcome{Kind: "received"}
	case outcomeModified:
		fields, _ := asList(d.Value)
		o := Outcome{Kind: "modified"}
		if len(fields) > 0 {
			o.Failed = asBool(fields[0])
		}
		if len(fields) > 1 {
			o.UndeliverableHere = asBool(fields[1])
		}
		return o
	case outcomeRejected:
		fields, _ := asList(d.Value)
		o := Outcome{Kind: "rejected"}
		if len(fields) > 0 {
			if errD, ok := fields[0].(Described); ok {
				ef, _ := asList(errD.Value)
				if len(ef) > 0 {
					o.Condition = asString(ef[0])
				}
				if len(ef) > 1 {
					o.Description = asString(ef[1])
				}
				if len(ef) > 2 {
					if info, ok := asMap(ef[2]); ok {
						o.Info = info
					}
				}
			}
		}
		return o
	}
	return Outcome{Kind: "accepted"}
}

func (o Outcome) encoded() any {
	switch o.Kind {
	case "rejected":
		if o.Condition == "" && o.Description == "" && len(o.Info) == 0 {
			return Described{Descriptor: uint32(outcomeRejected), Value: []any{}}
		}
		return Described{Descriptor: uint32(outcomeRejected), Value: []any{amqpErrorValue(o.Condition, o.Description, o.Info)}}
	case "released":
		return Described{Descriptor: uint32(outcomeReleased), Value: []any{}}
	case "modified":
		return Described{Descriptor: uint32(outcomeModified), Value: []any{o.Failed, o.UndeliverableHere, nil}}
	case "received":
		return Described{Descriptor: uint32(outcomeReceived), Value: []any{uint32(0), uint64(0)}}
	default:
		return Described{Descriptor: uint32(outcomeAccepted), Value: []any{}}
	}
}

func amqpErrorValue(condition, description string, info Map) Described {
	if condition == "" {
		condition = "amqp:internal-error"
	}
	var fields []any
	fields = append(fields, Symbol(condition))
	if description != "" {
		fields = append(fields, description)
	} else {
		fields = append(fields, nil)
	}
	if len(info) > 0 {
		fields = append(fields, info)
	} else {
		fields = append(fields, nil)
	}
	return Described{Descriptor: uint32(0x1d), Value: fields}
}

func amqpError(condition, description string) Described {
	return amqpErrorValue(condition, description, nil)
}
