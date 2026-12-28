package amqp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/google/uuid"
)

// AMQP 1.0 type constructor bytes used by this implementation.
const (
	typeDescribed  byte = 0x00
	typeNull       byte = 0x40
	typeTrue       byte = 0x41
	typeFalse      byte = 0x42
	typeUint0      byte = 0x43
	typeUlong0     byte = 0x44
	typeList0      byte = 0x45
	typeUbyte      byte = 0x50
	typeByte       byte = 0x51
	typeSmallUint  byte = 0x52
	typeSmallUlon  byte = 0x53
	typeSmallInt   byte = 0x54
	typeSmallLong  byte = 0x55
	typeBool       byte = 0x56
	typeUShort     byte = 0x60
	typeShort      byte = 0x61
	typeUint       byte = 0x70
	typeInt        byte = 0x71
	typeFloat      byte = 0x72
	typeUlong      byte = 0x80
	typeLong       byte = 0x81
	typeDouble     byte = 0x82
	typeTimestamp  byte = 0x83
	typeDecimal128 byte = 0x84
	typeUUID       byte = 0x98
	typeBinary8    byte = 0xa0
	typeString8    byte = 0xa1
	typeSymbol8    byte = 0xa3
	typeBinary32   byte = 0xb0
	typeString32   byte = 0xb1
	typeSymbol32   byte = 0xb3
	typeList8      byte = 0xc0
	typeMap8       byte = 0xc1
	typeList32     byte = 0xd0
	typeMap32      byte = 0xd1
	typeArray8     byte = 0xe0
	typeArray32    byte = 0xf0
)

// Symbol is an AMQP symbol value.
type Symbol string

// Timestamp is an AMQP timestamp in milliseconds since the Unix epoch.
type Timestamp int64

// MapEntry is one ordered AMQP map entry. Keys may be string, Symbol, UUID or
// unsigned integers; values may be any decoded AMQP type.
type MapEntry struct {
	Key   any
	Value any
}

// Map is an ordered AMQP map.
type Map []MapEntry

// Array is an AMQP array value.
type Array []any

// Described is an AMQP described type.
type Described struct {
	Descriptor any
	Value      any
}

// Get returns the first entry matching any of the supplied string keys. AMQP
// symbol and string keys both match by text.
func (m Map) Get(keys ...string) (any, bool) {
	for _, entry := range m {
		k := keyText(entry.Key)
		for _, want := range keys {
			if k == want {
				return entry.Value, true
			}
		}
	}
	return nil, false
}

// Set replaces or appends an entry using a Symbol key.
func (m *Map) Set(key string, value any) {
	for i := range *m {
		if keyText((*m)[i].Key) == key {
			(*m)[i].Value = value
			return
		}
	}
	*m = append(*m, MapEntry{Key: Symbol(key), Value: value})
}

// SetString sets an entry using a string key.
func (m *Map) SetString(key string, value any) {
	for i := range *m {
		if keyText((*m)[i].Key) == key {
			(*m)[i].Key = key
			(*m)[i].Value = value
			return
		}
	}
	*m = append(*m, MapEntry{Key: key, Value: value})
}

func keyText(k any) string {
	switch t := k.(type) {
	case string:
		return t
	case Symbol:
		return string(t)
	case []byte:
		return string(t)
	default:
		return ""
	}
}

// KeyBytes returns the byte form the Python SDK sees for a decoded string or
// symbol key.
func keyBytes(k any) (string, bool) {
	switch t := k.(type) {
	case string:
		return t, true
	case Symbol:
		return string(t), true
	case []byte:
		return string(t), true
	default:
		return "", false
	}
}

func asString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case Symbol:
		return string(t)
	case []byte:
		return string(t)
	default:
		return ""
	}
}

func asStringOK(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case Symbol:
		return string(t), true
	case []byte:
		return string(t), true
	default:
		return "", false
	}
}

func asBytes(v any) []byte {
	switch t := v.(type) {
	case []byte:
		return t
	case string:
		return []byte(t)
	case Symbol:
		return []byte(t)
	default:
		return nil
	}
}

func asBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func asUint32(v any) (uint32, bool) {
	switch t := v.(type) {
	case uint32:
		return t, true
	case uint64:
		if t <= math.MaxUint32 {
			return uint32(t), true
		}
	case uint16:
		return uint32(t), true
	case uint8:
		return uint32(t), true
	case int32:
		if t >= 0 {
			return uint32(t), true
		}
	case int64:
		if t >= 0 && t <= math.MaxUint32 {
			return uint32(t), true
		}
	case int:
		if t >= 0 && t <= math.MaxUint32 {
			return uint32(t), true
		}
	}
	return 0, false
}

func asUint64(v any) (uint64, bool) {
	switch t := v.(type) {
	case uint64:
		return t, true
	case uint32:
		return uint64(t), true
	case uint16:
		return uint64(t), true
	case uint8:
		return uint64(t), true
	case int64:
		if t >= 0 {
			return uint64(t), true
		}
	case int32:
		if t >= 0 {
			return uint64(t), true
		}
	}
	return 0, false
}

func asInt64(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case int32:
		return int64(t), true
	case int16:
		return int64(t), true
	case int8:
		return int64(t), true
	case uint64:
		if t <= math.MaxInt64 {
			return int64(t), true
		}
	case uint32:
		return int64(t), true
	case uint16:
		return int64(t), true
	case uint8:
		return int64(t), true
	case Timestamp:
		return int64(t), true
	case time.Time:
		return t.UnixMilli(), true
	}
	return 0, false
}

func asList(v any) ([]any, bool) {
	switch t := v.(type) {
	case []any:
		return t, true
	case Array:
		return []any(t), true
	}
	return nil, false
}

func asMap(v any) (Map, bool) {
	switch t := v.(type) {
	case Map:
		return t, true
	case map[string]string:
		out := make(Map, 0, len(t))
		for k, val := range t {
			out = append(out, MapEntry{Key: Symbol(k), Value: val})
		}
		return out, true
	}
	return nil, false
}

func descriptorCode(v any) (uint32, bool) {
	switch t := v.(type) {
	case uint32:
		return t, true
	case uint64:
		return uint32(t), t <= math.MaxUint32
	case int32:
		return uint32(t), t >= 0
	case int64:
		return uint32(t), t >= 0
	default:
		return 0, false
	}
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

func appendUint16(dst []byte, v uint16) []byte {
	return append(dst, byte(v>>8), byte(v))
}

func appendUint32(dst []byte, v uint32) []byte {
	return append(dst, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func appendUint64(dst []byte, v uint64) []byte {
	return append(dst, byte(v>>56), byte(v>>48), byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func appendListHeader(dst []byte, bodyLen, count int) []byte {
	if count == 0 {
		return append(dst, typeList0)
	}
	if bodyLen+1 < 256 && count < 256 {
		dst = append(dst, typeList8, byte(bodyLen+1), byte(count))
		return dst
	}
	dst = append(dst, typeList32)
	dst = appendUint32(dst, uint32(bodyLen+4))
	return appendUint32(dst, uint32(count))
}

func appendMapHeader(dst []byte, bodyLen, count int) []byte {
	if bodyLen+1 < 256 && count < 256 {
		dst = append(dst, typeMap8, byte(bodyLen+1), byte(count))
		return dst
	}
	dst = append(dst, typeMap32)
	dst = appendUint32(dst, uint32(bodyLen+4))
	return appendUint32(dst, uint32(count))
}

func appendArrayHeader(dst []byte, bodyLen, count int) []byte {
	if bodyLen+1 < 256 && count < 256 {
		dst = append(dst, typeArray8, byte(bodyLen+1), byte(count))
		return dst
	}
	dst = append(dst, typeArray32)
	dst = appendUint32(dst, uint32(bodyLen+4))
	return appendUint32(dst, uint32(count))
}

// appendEncoded appends an AMQP value including its constructor.
func appendEncoded(dst []byte, v any) ([]byte, error) {
	switch t := v.(type) {
	case nil:
		return append(dst, typeNull), nil
	case bool:
		if t {
			return append(dst, typeTrue), nil
		}
		return append(dst, typeFalse), nil
	case uint8:
		return append(dst, typeUbyte, t), nil
	case int8:
		return append(dst, typeByte, byte(t)), nil
	case uint16:
		dst = append(dst, typeUShort)
		return appendUint16(dst, t), nil
	case int16:
		dst = append(dst, typeShort)
		return appendUint16(dst, uint16(t)), nil
	case uint32:
		if t == 0 {
			return append(dst, typeUint0), nil
		}
		if t <= 255 {
			return append(dst, typeSmallUint, byte(t)), nil
		}
		dst = append(dst, typeUint)
		return appendUint32(dst, t), nil
	case int32:
		if t >= -128 && t <= 127 {
			return append(dst, typeSmallInt, byte(int8(t))), nil
		}
		dst = append(dst, typeInt)
		return appendUint32(dst, uint32(t)), nil
	case uint64:
		if t == 0 {
			return append(dst, typeUlong0), nil
		}
		if t <= 255 {
			return append(dst, typeSmallUlon, byte(t)), nil
		}
		dst = append(dst, typeUlong)
		return appendUint64(dst, t), nil
	case int64:
		if t >= -128 && t <= 127 {
			return append(dst, typeSmallLong, byte(int8(t))), nil
		}
		dst = append(dst, typeLong)
		return appendUint64(dst, uint64(t)), nil
	case int:
		return appendEncoded(dst, int64(t))
	case float32:
		dst = append(dst, typeFloat)
		return appendUint32(dst, math.Float32bits(t)), nil
	case float64:
		dst = append(dst, typeDouble)
		return appendUint64(dst, math.Float64bits(t)), nil
	case Timestamp:
		dst = append(dst, typeTimestamp)
		return appendUint64(dst, uint64(t)), nil
	case time.Time:
		dst = append(dst, typeTimestamp)
		return appendUint64(dst, uint64(t.UnixMilli())), nil
	case uuid.UUID:
		dst = append(dst, typeUUID)
		return append(dst, t[:]...), nil
	case string:
		raw := []byte(t)
		if len(raw) < 256 {
			dst = append(dst, typeString8, byte(len(raw)))
			return append(dst, raw...), nil
		}
		dst = append(dst, typeString32)
		dst = appendUint32(dst, uint32(len(raw)))
		return append(dst, raw...), nil
	case Symbol:
		raw := []byte(t)
		if len(raw) < 256 {
			dst = append(dst, typeSymbol8, byte(len(raw)))
			return append(dst, raw...), nil
		}
		dst = append(dst, typeSymbol32)
		dst = appendUint32(dst, uint32(len(raw)))
		return append(dst, raw...), nil
	case []byte:
		if len(t) < 256 {
			dst = append(dst, typeBinary8, byte(len(t)))
			return append(dst, t...), nil
		}
		dst = append(dst, typeBinary32)
		dst = appendUint32(dst, uint32(len(t)))
		return append(dst, t...), nil
	case []any:
		body := make([]byte, 0, 32)
		for _, item := range t {
			var err error
			body, err = appendEncoded(body, item)
			if err != nil {
				return nil, err
			}
		}
		dst = appendListHeader(dst, len(body), len(t))
		return append(dst, body...), nil
	case Array:
		return appendArray(dst, []any(t))
	case Map:
		body := make([]byte, 0, 32)
		for _, entry := range t {
			var err error
			body, err = appendEncoded(body, entry.Key)
			if err != nil {
				return nil, err
			}
			body, err = appendEncoded(body, entry.Value)
			if err != nil {
				return nil, err
			}
		}
		dst = appendMapHeader(dst, len(body), len(t)*2)
		return append(dst, body...), nil
	case map[string]string:
		m := make(Map, 0, len(t))
		for k, val := range t {
			m = append(m, MapEntry{Key: Symbol(k), Value: val})
		}
		return appendEncoded(dst, m)
	case map[string]any:
		m := make(Map, 0, len(t))
		for k, val := range t {
			m = append(m, MapEntry{Key: Symbol(k), Value: val})
		}
		return appendEncoded(dst, m)
	case Described:
		dst = append(dst, typeDescribed)
		var err error
		dst, err = appendDescriptor(dst, t.Descriptor)
		if err != nil {
			return nil, err
		}
		return appendEncoded(dst, t.Value)
	case describedPerformative:
		dst = append(dst, typeDescribed)
		dst, _ = appendDescriptor(dst, t.code)
		return appendEncoded(dst, t.fields)
	default:
		return nil, fmt.Errorf("amqp: unsupported encode type %T", v)
	}
}

// describedPerformative is a convenience wrapper for standard numeric descriptors.
type describedPerformative struct {
	code   uint32
	fields []any
}

func appendDescriptor(dst []byte, descriptor any) ([]byte, error) {
	if code, ok := descriptorCode(descriptor); ok {
		if code <= 255 {
			return append(dst, typeSmallUlon, byte(code)), nil
		}
		dst = append(dst, typeUlong)
		return appendUint64(dst, uint64(code)), nil
	}
	if sym, ok := descriptor.(Symbol); ok {
		raw := []byte(sym)
		if len(raw) < 256 {
			dst = append(dst, typeSymbol8, byte(len(raw)))
			return append(dst, raw...), nil
		}
		dst = append(dst, typeSymbol32)
		dst = appendUint32(dst, uint32(len(raw)))
		return append(dst, raw...), nil
	}
	return appendEncoded(dst, descriptor)
}

func appendArray(dst []byte, values []any) ([]byte, error) {
	if len(values) == 0 {
		dst = append(dst, typeArray8, 1, 0)
		return dst, nil
	}
	first := EncodeValue(values[0])
	if len(first) == 0 {
		return nil, errors.New("amqp: empty array element encoding")
	}
	// The element constructor is written once; remaining elements omit it.
	elemCtor := first[0]
	elemLen := constructorWidth(elemCtor, first)
	body := make([]byte, 0, 16)
	body = append(body, first...)
	for _, item := range values[1:] {
		enc := EncodeValue(item)
		if len(enc) == 0 {
			continue
		}
		// Strip the leading constructor (same type assumed).
		if len(enc) < elemLen {
			continue
		}
		body = append(body, enc[elemLen:]...)
	}
	dst = appendArrayHeader(dst, len(body), len(values))
	return append(dst, body...), nil
}

// constructorWidth returns the number of bytes occupied by the constructor at
// the start of an encoded value (used when stripping repeated constructors in
// arrays).
func constructorWidth(ctor byte, encoded []byte) int {
	if len(encoded) == 0 {
		return 0
	}
	switch ctor {
	case typeDescribed:
		// Described value constructor is 0x00 + encoded descriptor + element constructor.
		n := 1
		if n >= len(encoded) {
			return n
		}
		if _, dn, err := decodeValue(encoded[n:], 0); err == nil {
			n += dn
			if n < len(encoded) {
				n++
			}
		}
		return n
	default:
		return 1
	}
}

// EncodeValue encodes an AMQP value with its constructor.
func EncodeValue(v any) []byte {
	out, err := appendEncoded(nil, v)
	if err != nil {
		return nil
	}
	return out
}

// EncodeDescribedList encodes a described list performative/composite.
func EncodeDescribedList(code uint32, fields []any) []byte {
	out := []byte{typeDescribed}
	out, _ = appendDescriptor(out, code)
	out, _ = appendEncoded(out, fields)
	return out
}

func encodeDescribedValue(code uint32, value any) []byte {
	out := []byte{typeDescribed}
	out, _ = appendDescriptor(out, code)
	out, _ = appendEncoded(out, value)
	return out
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

const maxDecodeDepth = 64
const maxCompoundElements = 1 << 20

// DecodeValue decodes one AMQP value from b, returning the value and the
// number of bytes consumed.
func DecodeValue(b []byte) (any, int, error) {
	return decodeValue(b, 0)
}

func decodeValue(b []byte, depth int) (any, int, error) {
	if depth > maxDecodeDepth {
		return nil, 0, errors.New("amqp: nesting too deep")
	}
	if len(b) == 0 {
		return nil, 0, errors.New("amqp: empty value")
	}
	switch b[0] {
	case typeNull:
		return nil, 1, nil
	case typeTrue:
		return true, 1, nil
	case typeFalse:
		return false, 1, nil
	case typeUint0:
		return uint32(0), 1, nil
	case typeUlong0:
		return uint64(0), 1, nil
	case typeList0:
		return []any{}, 1, nil
	case typeUbyte:
		if len(b) < 2 {
			return nil, 0, errors.New("amqp: short ubyte")
		}
		return uint32(b[1]), 2, nil
	case typeByte:
		if len(b) < 2 {
			return nil, 0, errors.New("amqp: short byte")
		}
		return int32(int8(b[1])), 2, nil
	case typeSmallUint:
		if len(b) < 2 {
			return nil, 0, errors.New("amqp: short smalluint")
		}
		return uint32(b[1]), 2, nil
	case typeSmallUlon:
		if len(b) < 2 {
			return nil, 0, errors.New("amqp: short smallulong")
		}
		return uint64(b[1]), 2, nil
	case typeSmallInt:
		if len(b) < 2 {
			return nil, 0, errors.New("amqp: short smallint")
		}
		return int32(int8(b[1])), 2, nil
	case typeSmallLong:
		if len(b) < 2 {
			return nil, 0, errors.New("amqp: short smalllong")
		}
		return int64(int8(b[1])), 2, nil
	case typeBool:
		if len(b) < 2 {
			return nil, 0, errors.New("amqp: short bool")
		}
		return b[1] != 0, 2, nil
	case typeUShort:
		if len(b) < 3 {
			return nil, 0, errors.New("amqp: short ushort")
		}
		return uint32(binary.BigEndian.Uint16(b[1:3])), 3, nil
	case typeShort:
		if len(b) < 3 {
			return nil, 0, errors.New("amqp: short short")
		}
		return int32(int16(binary.BigEndian.Uint16(b[1:3]))), 3, nil
	case typeUint:
		if len(b) < 5 {
			return nil, 0, errors.New("amqp: short uint")
		}
		return binary.BigEndian.Uint32(b[1:5]), 5, nil
	case typeInt:
		if len(b) < 5 {
			return nil, 0, errors.New("amqp: short int")
		}
		return int32(binary.BigEndian.Uint32(b[1:5])), 5, nil
	case typeFloat:
		if len(b) < 5 {
			return nil, 0, errors.New("amqp: short float")
		}
		return float64(math.Float32frombits(binary.BigEndian.Uint32(b[1:5]))), 5, nil
	case typeUlong:
		if len(b) < 9 {
			return nil, 0, errors.New("amqp: short ulong")
		}
		return binary.BigEndian.Uint64(b[1:9]), 9, nil
	case typeLong:
		if len(b) < 9 {
			return nil, 0, errors.New("amqp: short long")
		}
		return int64(binary.BigEndian.Uint64(b[1:9])), 9, nil
	case typeDouble:
		if len(b) < 9 {
			return nil, 0, errors.New("amqp: short double")
		}
		return math.Float64frombits(binary.BigEndian.Uint64(b[1:9])), 9, nil
	case typeTimestamp:
		if len(b) < 9 {
			return nil, 0, errors.New("amqp: short timestamp")
		}
		return Timestamp(int64(binary.BigEndian.Uint64(b[1:9]))), 9, nil
	case typeDecimal128:
		if len(b) < 17 {
			return nil, 0, errors.New("amqp: short decimal128")
		}
		out := make([]byte, 16)
		copy(out, b[1:17])
		return out, 17, nil
	case typeUUID:
		if len(b) < 17 {
			return nil, 0, errors.New("amqp: short uuid")
		}
		var u uuid.UUID
		copy(u[:], b[1:17])
		return u, 17, nil
	case typeBinary8, typeString8, typeSymbol8:
		if len(b) < 2 {
			return nil, 0, errors.New("amqp: short 8-bit variable")
		}
		n := int(b[1])
		if len(b) < 2+n {
			return nil, 0, errors.New("amqp: truncated 8-bit variable")
		}
		return decodeVariable(b[0], b[2:2+n]), 2 + n, nil
	case typeBinary32, typeString32, typeSymbol32:
		if len(b) < 5 {
			return nil, 0, errors.New("amqp: short 32-bit variable")
		}
		n := int(binary.BigEndian.Uint32(b[1:5]))
		if n < 0 || n > len(b)-5 {
			return nil, 0, errors.New("amqp: truncated 32-bit variable")
		}
		return decodeVariable(b[0], b[5:5+n]), 5 + n, nil
	case typeList8:
		if len(b) < 3 {
			return nil, 0, errors.New("amqp: short list8")
		}
		size := int(b[1])
		count := int(b[2])
		if size < 1 || len(b) < 2+size {
			return nil, 0, errors.New("amqp: truncated list8")
		}
		items, _, err := decodeListItems(b[3:2+size], count, depth+1)
		if err != nil {
			return nil, 0, err
		}
		return items, 2 + size, nil
	case typeList32:
		if len(b) < 9 {
			return nil, 0, errors.New("amqp: short list32")
		}
		size := int(binary.BigEndian.Uint32(b[1:5]))
		count := int(binary.BigEndian.Uint32(b[5:9]))
		if size < 4 || len(b) < 5+size {
			return nil, 0, errors.New("amqp: truncated list32")
		}
		items, _, err := decodeListItems(b[9:5+size], count, depth+1)
		if err != nil {
			return nil, 0, err
		}
		return items, 5 + size, nil
	case typeMap8:
		if len(b) < 3 {
			return nil, 0, errors.New("amqp: short map8")
		}
		size := int(b[1])
		count := int(b[2])
		if size < 1 || len(b) < 2+size {
			return nil, 0, errors.New("amqp: truncated map8")
		}
		m, err := decodeMapEntries(b[3:2+size], count, depth+1)
		if err != nil {
			return nil, 0, err
		}
		return m, 2 + size, nil
	case typeMap32:
		if len(b) < 9 {
			return nil, 0, errors.New("amqp: short map32")
		}
		size := int(binary.BigEndian.Uint32(b[1:5]))
		count := int(binary.BigEndian.Uint32(b[5:9]))
		if size < 4 || len(b) < 5+size {
			return nil, 0, errors.New("amqp: truncated map32")
		}
		m, err := decodeMapEntries(b[9:5+size], count, depth+1)
		if err != nil {
			return nil, 0, err
		}
		return m, 5 + size, nil
	case typeArray8:
		if len(b) < 3 {
			return nil, 0, errors.New("amqp: short array8")
		}
		size := int(b[1])
		count := int(b[2])
		if size < 1 || len(b) < 2+size {
			return nil, 0, errors.New("amqp: truncated array8")
		}
		arr, err := decodeArrayItems(b[3:2+size], count, depth+1)
		if err != nil {
			return nil, 0, err
		}
		return arr, 2 + size, nil
	case typeArray32:
		if len(b) < 9 {
			return nil, 0, errors.New("amqp: short array32")
		}
		size := int(binary.BigEndian.Uint32(b[1:5]))
		count := int(binary.BigEndian.Uint32(b[5:9]))
		if size < 4 || len(b) < 5+size {
			return nil, 0, errors.New("amqp: truncated array32")
		}
		arr, err := decodeArrayItems(b[9:5+size], count, depth+1)
		if err != nil {
			return nil, 0, err
		}
		return arr, 5 + size, nil
	case typeDescribed:
		desc, n, err := decodeValue(b[1:], depth+1)
		if err != nil {
			return nil, 0, err
		}
		val, n2, err := decodeValue(b[1+n:], depth+1)
		if err != nil {
			return nil, 0, err
		}
		return Described{Descriptor: desc, Value: val}, 1 + n + n2, nil
	default:
		return nil, 0, fmt.Errorf("amqp: unsupported constructor 0x%02x", b[0])
	}
}

func decodeVariable(ctor byte, raw []byte) any {
	if ctor == typeBinary8 || ctor == typeBinary32 {
		out := make([]byte, len(raw))
		copy(out, raw)
		return out
	}
	if ctor == typeSymbol8 || ctor == typeSymbol32 {
		return Symbol(string(raw))
	}
	return string(raw)
}

func decodeListItems(b []byte, count, depth int) ([]any, int, error) {
	if count < 0 || count > maxCompoundElements {
		return nil, 0, errors.New("amqp: list element count too large")
	}
	items := make([]any, 0, count)
	off := 0
	for i := 0; i < count; i++ {
		if off >= len(b) {
			return nil, 0, errors.New("amqp: truncated list element")
		}
		v, n, err := decodeValue(b[off:], depth)
		if err != nil {
			return nil, 0, err
		}
		items = append(items, v)
		off += n
	}
	return items, off, nil
}

func decodeMapEntries(b []byte, count, depth int) (Map, error) {
	if count < 0 || count > maxCompoundElements {
		return nil, errors.New("amqp: map element count too large")
	}
	if count%2 != 0 {
		return nil, errors.New("amqp: odd map element count")
	}
	out := make(Map, 0, count/2)
	off := 0
	for i := 0; i < count; i += 2 {
		if off >= len(b) {
			return nil, errors.New("amqp: truncated map key")
		}
		k, n, err := decodeValue(b[off:], depth)
		if err != nil {
			return nil, err
		}
		off += n
		if off >= len(b) {
			return nil, errors.New("amqp: truncated map value")
		}
		v, n2, err := decodeValue(b[off:], depth)
		if err != nil {
			return nil, err
		}
		off += n2
		out = append(out, MapEntry{Key: k, Value: v})
	}
	return out, nil
}

func decodeArrayItems(data []byte, count, depth int) (Array, error) {
	if count < 0 || count > maxCompoundElements {
		return nil, errors.New("amqp: array element count too large")
	}
	if count == 0 {
		return Array{}, nil
	}
	if len(data) == 0 {
		return nil, errors.New("amqp: empty array data")
	}
	// Determine element constructor and consume it.
	first := data[0]
	var descriptor any
	var haveDescriptor bool
	off := 0
	if first == typeDescribed {
		// 0x00, descriptor value (with constructor), element constructor
		desc, n, err := decodeValue(data[1:], depth)
		if err != nil {
			return nil, err
		}
		descriptor = desc
		haveDescriptor = true
		off = 1 + n
		if off >= len(data) {
			return nil, errors.New("amqp: truncated described array constructor")
		}
		first = data[off]
	}
	off++ // consume element constructor byte
	// Decode the first element value (its constructor already consumed) and then
	// remaining values without constructors.
	var ctorPrefix []byte
	if haveDescriptor {
		ctorPrefix = append(ctorPrefix, typeDescribed)
		ctorPrefix, _ = appendEncoded(ctorPrefix, descriptor)
	}
	ctorPrefix = append(ctorPrefix, first)
	items := make(Array, 0, count)
	pos := off
	prefixLen := len(ctorPrefix)
	for i := 0; i < count; i++ {
		if pos > len(data) {
			return nil, errors.New("amqp: truncated array elements")
		}
		buf := make([]byte, 0, prefixLen+len(data)-pos)
		buf = append(buf, ctorPrefix...)
		buf = append(buf, data[pos:]...)
		val, total, err := decodeValue(buf, depth)
		if err != nil {
			return nil, err
		}
		if total < prefixLen {
			return nil, errors.New("amqp: malformed array element")
		}
		pos += total - prefixLen
		items = append(items, val)
	}
	return items, nil
}

// ---------------------------------------------------------------------------
// Frames
// ---------------------------------------------------------------------------

const (
	frameTypeAMQP byte = 0
	frameTypeSASL byte = 1
)

type frame struct {
	channel uint16
	ftype   byte
	body    []byte
}

// ReadFrame reads one AMQP frame from r.
func ReadFrame(r interface{ Read([]byte) (int, error) }) (frame, error) {
	hdr := make([]byte, 8)
	if err := readFull(r, hdr); err != nil {
		return frame{}, err
	}
	size := binary.BigEndian.Uint32(hdr[0:4])
	if size < 8 || size > 64*1024*1024 {
		return frame{}, fmt.Errorf("amqp: invalid frame size %d", size)
	}
	doff := int(hdr[4]) * 4
	if doff < 8 || uint32(doff) > size {
		return frame{}, fmt.Errorf("amqp: invalid frame data offset %d", doff)
	}
	rest := make([]byte, int(size)-8)
	if err := readFull(r, rest); err != nil {
		return frame{}, err
	}
	ext := doff - 8
	body := rest[ext:]
	return frame{channel: binary.BigEndian.Uint16(hdr[6:8]), ftype: hdr[5], body: body}, nil
}

func readFull(r interface{ Read([]byte) (int, error) }, buf []byte) error {
	for len(buf) > 0 {
		n, err := r.Read(buf)
		if n > 0 {
			buf = buf[n:]
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// WriteFrame writes an AMQP frame with the standard 8-byte header.
func WriteFrame(w interface{ Write([]byte) (int, error) }, channel uint16, ftype byte, body []byte) error {
	size := 8 + len(body)
	if size > 64*1024*1024 {
		return fmt.Errorf("amqp: frame too large")
	}
	buf := make([]byte, 8, size)
	binary.BigEndian.PutUint32(buf[0:4], uint32(size))
	buf[4] = 2 // doff = 2 * 4-byte words
	buf[5] = ftype
	binary.BigEndian.PutUint16(buf[6:8], channel)
	buf = append(buf, body...)
	_, err := w.Write(buf)
	return err
}

// parsePerformative decodes a described performative from frame body and
// returns the descriptor code, field list and trailing payload.
func parsePerformative(body []byte) (code uint32, fields []any, payload []byte, err error) {
	if len(body) < 3 || body[0] != typeDescribed {
		return 0, nil, nil, errors.New("amqp: body is not a described performative")
	}
	val, n, err := decodeValue(body, 0)
	if err != nil {
		return 0, nil, nil, err
	}
	d, ok := val.(Described)
	if !ok {
		return 0, nil, nil, errors.New("amqp: malformed described performative")
	}
	c, ok := descriptorCode(d.Descriptor)
	if !ok {
		return 0, nil, nil, fmt.Errorf("amqp: non-numeric performative descriptor %T", d.Descriptor)
	}
	fields, ok = asList(d.Value)
	if !ok {
		return 0, nil, nil, errors.New("amqp: performative body is not a list")
	}
	return c, fields, body[n:], nil
}
