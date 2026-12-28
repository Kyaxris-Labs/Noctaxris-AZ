package amqp

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCodecValueRoundtrip(t *testing.T) {
	u := uuid.New()
	ts := Timestamp(time.Now().UTC().UnixMilli())
	values := []any{
		nil, true, false,
		uint32(0), uint32(7), uint32(300), uint32(70000),
		uint64(0), uint64(9), uint64(1 << 40),
		int32(-4), int32(200), int32(-70000),
		int64(-3), int64(1 << 40),
		uint16(7), "hello", strings.Repeat("s", 400),
		Symbol("amqp:accepted:list"), Symbol(strings.Repeat("y", 300)),
		[]byte{1, 2, 3}, bytes.Repeat([]byte{9}, 300),
		u, ts,
		[]any{"a", uint32(1), nil},
		Map{{Key: Symbol("a"), Value: "b"}, {Key: "n", Value: int32(-2)}},
		Array{uuid.New(), uuid.New()},
		Array{Symbol("ANONYMOUS"), Symbol("PLAIN")},
		Described{Descriptor: uint32(0x24), Value: []any{}},
	}
	for i, v := range values {
		enc := EncodeValue(v)
		if len(enc) == 0 {
			t.Fatalf("value %d (%T) encoded empty", i, v)
		}
		got, n, err := DecodeValue(enc)
		if err != nil {
			t.Fatalf("value %d (%T): decode %v", i, v, err)
		}
		if n != len(enc) {
			t.Fatalf("value %d (%T): consumed %d of %d", i, v, n, len(enc))
		}
		switch want := v.(type) {
		case uuid.UUID:
			if got != want {
				t.Fatalf("uuid roundtrip mismatch")
			}
		case []byte:
			if !bytes.Equal(got.([]byte), want) {
				t.Fatalf("binary roundtrip mismatch")
			}
		case Map:
			m, ok := got.(Map)
			if !ok || len(m) != len(want) {
				t.Fatalf("map roundtrip %#v", got)
			}
		case Array:
			arr, ok := got.(Array)
			if !ok || len(arr) != len(want) {
				t.Fatalf("array roundtrip %#v", got)
			}
		}
	}
}

func TestCodecRangeHelpers(t *testing.T) {
	if asString(Symbol("x")) != "x" || asString([]byte("y")) != "y" || asString(4) != "" {
		t.Fatal("asString")
	}
	if _, ok := asStringOK(4); ok {
		t.Fatal("asStringOK int")
	}
	if len(asBytes("abc")) != 3 || asBytes(4) != nil {
		t.Fatal("asBytes")
	}
	if !asBool(true) || asBool("true") {
		t.Fatal("asBool")
	}
	if n, ok := asUint32(uint16(9)); !ok || n != 9 {
		t.Fatal("asUint32 uint16")
	}
	if _, ok := asUint32(int32(-1)); ok {
		t.Fatal("asUint32 negative")
	}
	if _, ok := asUint32("x"); ok {
		t.Fatal("asUint32 string")
	}
	if n, ok := asUint64(int32(5)); !ok || n != 5 {
		t.Fatal("asUint64")
	}
	if _, ok := asUint64(int64(-1)); ok {
		t.Fatal("asUint64 negative")
	}
	if n, ok := asInt64(Timestamp(33)); !ok || n != 33 {
		t.Fatal("asInt64 timestamp")
	}
	if n, ok := asInt64(time.UnixMilli(77)); !ok || n != 77 {
		t.Fatal("asInt64 time")
	}
	if _, ok := asInt64("7"); ok {
		t.Fatal("asInt64 string")
	}
	if _, ok := asList([]any{1}); !ok {
		t.Fatal("asList []any")
	}
	if _, ok := asList("x"); ok {
		t.Fatal("asList string")
	}
	if m, ok := asMap(map[string]string{"a": "b"}); !ok || len(m) != 1 {
		t.Fatal("asMap map")
	}
	if _, ok := asMap("x"); ok {
		t.Fatal("asMap string")
	}
	if _, ok := descriptorCode(int64(-1)); ok {
		t.Fatal("descriptor negative")
	}
	if _, ok := descriptorCode("sym"); ok {
		t.Fatal("descriptor string")
	}
	m := Map{{Key: Symbol("k"), Value: 1}}
	m.Set("k", 2)
	m.Set("k2", 3)
	m.SetString("k3", 4)
	if v, _ := m.Get("k", "other"); v != 2 {
		t.Fatal("Map.Set")
	}
	if v, _ := m.Get("k3"); v != 4 {
		t.Fatal("Map.SetString")
	}
	if _, found := m.Get("missing"); found {
		t.Fatal("Map.Get missing")
	}
}

func TestFrameAndPerformativeRoundtrip(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteFrame(&buf, 3, frameTypeAMQP, EncodeDescribedList(perfOpen, []any{"client", "host"})); err != nil {
		t.Fatal(err)
	}
	f, err := ReadFrame(&buf)
	if err != nil || f.channel != 3 || f.ftype != frameTypeAMQP {
		t.Fatalf("frame %+v err %v", f, err)
	}
	code, fields, payload, err := parsePerformative(f.body)
	if err != nil || code != perfOpen || len(fields) != 2 || len(payload) != 0 {
		t.Fatalf("performative %x %#v %d %v", code, fields, len(payload), err)
	}
	if asString(fieldAt(fields, 0)) != "client" {
		t.Fatal("open field")
	}

	// Transfer carries trailing message payload.
	body := append(EncodeDescribedList(perfTransfer, []any{uint32(1), uint32(2), []byte{1}, uint32(0), false, false}), "payload"...)
	code, fields, payload, err = parsePerformative(body)
	if err != nil || code != perfTransfer || string(payload) != "payload" {
		t.Fatalf("transfer %x %v %q", code, err, payload)
	}
	if h, _ := asUint32(fieldAt(fields, 0)); h != 1 {
		t.Fatalf("transfer handle %d", h)
	}

	// Heartbeat/empty frame body passes through.
	buf.Reset()
	if err := WriteFrame(&buf, 0, frameTypeAMQP, nil); err != nil {
		t.Fatal(err)
	}
	f, err = ReadFrame(&buf)
	if err != nil || len(f.body) != 0 {
		t.Fatalf("empty frame %+v %v", f, err)
	}

	if _, _, _, err := parsePerformative([]byte{0x01}); err == nil {
		t.Fatal("non-described performative accepted")
	}
	if _, _, _, err := parsePerformative([]byte{0x00, 0x53, 0x10, 0x45}); err != nil {
		t.Fatalf("empty list performative: %v", err)
	}
	if _, _, _, err := parsePerformative([]byte{0x00, 0xa1, 0x01, 'x', 0x45}); err == nil {
		t.Fatal("symbol descriptor should fail")
	}
	if _, _, _, err := parsePerformative([]byte{0x00, 0x53, 0x10, 0x40}); err == nil {
		t.Fatal("non-list performative body accepted")
	}
}

func TestFrameAndDecodeErrors(t *testing.T) {
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 4, 2, 0, 0, 0})); err == nil {
		t.Fatal("frame too small")
	}
	if _, err := ReadFrame(bytes.NewReader([]byte{0, 0, 0, 8, 1, 0, 0, 0})); err == nil {
		t.Fatal("bad doff")
	}
	for _, b := range [][]byte{
		{},
		{typeUbyte},
		{typeByte},
		{typeSmallUint},
		{typeSmallUlon},
		{typeSmallInt},
		{typeSmallLong},
		{typeBool},
		{typeUShort, 0},
		{typeShort, 0},
		{typeUint, 0},
		{typeInt, 0},
		{typeFloat, 0},
		{typeUlong, 0},
		{typeLong, 0},
		{typeDouble, 0},
		{typeTimestamp, 0},
		{typeDecimal128, 0},
		{typeUUID, 0},
		{typeBinary8},
		{typeBinary8, 5, 1},
		{typeString8},
		{typeString8, 5, 1},
		{typeSymbol8},
		{typeSymbol8, 5, 1},
		{typeBinary32, 0, 0, 0, 1},
		{typeBinary32, 0, 0, 0, 5, 1},
		{typeString32, 0, 0, 0, 1},
		{typeString32, 0, 0, 0, 5, 1},
		{typeSymbol32, 0, 0, 0, 1},
		{typeSymbol32, 0, 0, 0, 5, 1},
		{typeList8},
		{typeList8, 2},
		{typeList8, 2, 1},
		{typeList8, 0, 0},
		{typeList32, 0, 0},
		{typeList32, 0, 0, 0, 1, 0, 0, 0, 1},
		{typeList32, 0, 0, 0, 0, 0, 0, 0, 0},
		{typeMap8},
		{typeMap8, 2, 1},
		{typeMap8, 0, 0},
		{typeMap8, 3, 1, typeNull, typeNull},
		{typeMap32, 0, 0},
		{typeMap32, 0, 0, 0, 1, 0, 0, 0, 2, typeNull, typeNull},
		{typeMap32, 0, 0, 0, 1, 0, 0, 0, 1},
		{typeArray8},
		{typeArray8, 0, 0},
		{typeArray8, 3, 1},
		{typeArray32, 0, 0},
		{typeArray32, 0, 0, 0, 1, 0, 0, 0, 1},
		{typeDescribed, typeNull},
		{0xff},
	} {
		if _, _, err := DecodeValue(b); err == nil {
			t.Fatalf("DecodeValue(%x) succeeded", b)
		}
	}
	if _, _, err := decodeValue(make([]byte, 0), maxDecodeDepth+1); err == nil {
		t.Fatal("max depth not enforced")
	}
	if _, _, err := decodeListItems(nil, 1, 0); err == nil {
		t.Fatal("truncated list")
	}
	if _, err := decodeMapEntries(nil, 3, 0); err == nil {
		t.Fatal("odd map")
	}
	if _, err := decodeArrayItems([]byte{typeNull}, 1, 0); err != nil {
		t.Fatalf("null array element: %v", err)
	}
	if _, err := decodeArrayItems(nil, 1, 0); err == nil {
		t.Fatal("empty described array data")
	}
	if _, err := decodeArrayItems([]byte{typeDescribed, typeNull}, 1, 0); err == nil {
		t.Fatal("truncated described array constructor")
	}
	// described array value
	enc := EncodeValue(Array{Described{Descriptor: uint32(1), Value: []any{}}, Described{Descriptor: uint32(1), Value: []any{}}})
	if _, _, err := DecodeValue(enc); err != nil {
		t.Fatalf("described array decode: %v", err)
	}
}

func TestEncodeUnsupportedAndArrayMisc(t *testing.T) {
	if EncodeValue(make(chan int)) != nil {
		t.Fatal("unsupported type should encode empty")
	}
	// map[string]any convenience forms
	enc := appendEncodedTest(map[string]any{"a": 1})
	if len(enc) == 0 {
		t.Fatal("map[string]any encode")
	}
	empty := EncodeValue(Array{})
	if len(empty) == 0 {
		t.Fatal("empty array encode")
	}
	if _, _, err := DecodeValue(empty); err != nil {
		t.Fatal(err)
	}
	// Long symbols and strings inside arrays exercise the 32-bit headers.
	long := Symbol(strings.Repeat("a", 300))
	if _, err := appendArray(nil, []any{long, long}); err != nil {
		t.Fatal(err)
	}
}

func appendEncodedTest(v any) []byte {
	out, _ := appendEncoded(nil, v)
	return out
}

func TestErrorsAndHelpers(t *testing.T) {
	if _, err := appendArray(nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := appendEncoded(nil, map[string]string{"a": "b"}); err != nil {
		t.Fatal(err)
	}
	if _, err := appendEncoded(nil, []any{make(chan int)}); err == nil {
		t.Fatal("expected nested encode error")
	}
	if got := keyText(123); got != "" {
		t.Fatal("keyText int")
	}
	if _, ok := keyBytes(123); ok {
		t.Fatal("keyBytes int")
	}
	if keyText(Symbol("s")) != "s" || keyText([]byte("b")) != "b" {
		t.Fatal("keyText symbol/bytes")
	}
	if kb, ok := keyBytes(Symbol("s")); !ok || kb != "s" {
		t.Fatal("keyBytes symbol")
	}
	if kb, ok := keyBytes([]byte("b")); !ok || kb != "b" {
		t.Fatal("keyBytes bytes")
	}
	if s, ok := asStringOK(Symbol("s")); !ok || s != "s" {
		t.Fatal("asStringOK symbol")
	}
	if _, ok := descriptorCode(uint64(1) << 40); ok {
		t.Fatal("descriptor overflow")
	}
}
