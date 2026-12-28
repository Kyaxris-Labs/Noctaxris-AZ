package amqp

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func tcpTestStore(t *testing.T) (*store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	var mk store.MasterKey
	for i := range mk {
		mk[i] = byte(i + 23)
	}
	st, err := store.Open(dir, mk)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	key, err := st.UpsertServiceBusNamespace("sub", "rg", "ns1", "eastus")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"orders", "other"} {
		if err := st.UpsertServiceBusQueue("ns1", q, `{"maxDeliveryCount":10}`); err != nil {
			t.Fatal(err)
		}
	}
	return st, key
}

func TestAMQPProtocolLegacySASFlow(t *testing.T) {
	st, key := tcpTestStore(t)
	tok := authn.SignServiceBusSAS(key, "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/", time.Now().UTC().Add(time.Hour))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := NewServer(Config{Backend: NewServiceBusBackend(st)})
	go func() { _ = srv.Serve(ctx, ln) }()
	defer ln.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// Direct AMQP header exchange.
	if _, err := conn.Write(protocolHeader); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(conn, hdr); err != nil || string(hdr) != string(protocolHeader) {
		t.Fatalf("header %q %v", hdr, err)
	}
	// Heartbeat/empty frame is ignored.
	if err := WriteFrame(conn, 0, frameTypeAMQP, nil); err != nil {
		t.Fatal(err)
	}
	// Open with legacy SharedAccessSignature property at standard field 9.
	openBody := EncodeDescribedList(perfOpen, []any{
		"legacy-client", "ns1.servicebus.windows.net", uint32(65536), uint16(10), nil, nil, nil, nil, nil,
		Map{{Key: "SharedAccessSignature", Value: tok}},
	})
	if err := WriteFrame(conn, 0, frameTypeAMQP, openBody); err != nil {
		t.Fatal(err)
	}
	code, fields := readPerformative(t, conn)
	if code != perfOpen || asString(fieldAt(fields, 0)) != "servicebus" {
		t.Fatalf("open reply code=%x fields=%#v", code, fields)
	}
	// Begin.
	if err := WriteFrame(conn, 0, frameTypeAMQP, EncodeDescribedList(perfBegin, []any{nil, uint32(0), uint32(100), uint32(100)})); err != nil {
		t.Fatal(err)
	}
	code, fields = readPerformative(t, conn)
	if code != perfBegin || asUint32Val(fieldAt(fields, 0)) != 0 {
		t.Fatalf("begin reply %x %#v", code, fields)
	}

	// Attach sender to orders.
	ordersURI := "amqps://ns1.servicebus.windows.net/orders"
	attachSender := EncodeDescribedList(perfAttach, []any{
		"send-1", uint32(1), false, uint32(0), uint32(1), nil, encodeTerminus(Terminus{Address: ordersURI}, false),
	})
	if err := WriteFrame(conn, 0, frameTypeAMQP, attachSender); err != nil {
		t.Fatal(err)
	}
	code, fields = readPerformative(t, conn)
	if code != perfAttach || !asBool(fieldAt(fields, 2)) {
		t.Fatalf("attach sender reply %x %#v", code, fields)
	}
	// Transfer a message (unsettled).
	payload := newDataMessagePayload([]byte("hello-amqp"))
	xfer := append(EncodeDescribedList(perfTransfer, []any{
		uint32(1), uint32(7), []byte{1, 2, 3}, uint32(0), false, false,
	}), payload...)
	if err := WriteFrame(conn, 0, frameTypeAMQP, xfer); err != nil {
		t.Fatal(err)
	}
	code, fields = readPerformative(t, conn)
	if code != perfDisposition {
		t.Fatalf("expected disposition got %x", code)
	}
	if !asBool(fieldAt(fields, 0)) || asUint32Val(fieldAt(fields, 1)) != 7 || !asBool(fieldAt(fields, 3)) {
		t.Fatalf("disposition fields %#v", fields)
	}
	if d, ok := fieldAt(fields, 4).(Described); !ok || descriptorCodeMust(t, d.Descriptor) != outcomeAccepted {
		t.Fatalf("disposition state %#v", fieldAt(fields, 4))
	}

	// Attach receiver to orders and grant credit.
	attachRecv := EncodeDescribedList(perfAttach, []any{
		"recv-1", uint32(2), true, uint32(0), uint32(1), encodeTerminus(Terminus{Address: ordersURI}, true), nil,
	})
	if err := WriteFrame(conn, 0, frameTypeAMQP, attachRecv); err != nil {
		t.Fatal(err)
	}
	code, fields = readPerformative(t, conn)
	if code != perfAttach || asBool(fieldAt(fields, 2)) || fieldAt(fields, 9) == nil {
		t.Fatalf("attach receiver reply %x %#v", code, fields)
	}
	flow := EncodeDescribedList(perfFlow, []any{
		nil, nil, nil, nil, uint32(2), uint32(0), uint32(1), nil, nil, nil, nil,
	})
	if err := WriteFrame(conn, 0, frameTypeAMQP, flow); err != nil {
		t.Fatal(err)
	}
	code, fields, rest := readPerformativeWithPayload(t, conn)
	if code != perfTransfer {
		t.Fatalf("expected transfer got %x", code)
	}
	if asBool(fieldAt(fields, 4)) {
		t.Fatal("peek-lock delivery should be unsettled")
	}
	if asUint32Val(fieldAt(fields, 0)) != 2 {
		t.Fatalf("transfer handle %#v", fields)
	}
	deliveryID := asUint32Val(fieldAt(fields, 1))
	mv, err := ParseMessage(rest)
	if err != nil {
		t.Fatal(err)
	}
	if string(mv.DataBody()) != "hello-amqp" {
		t.Fatalf("delivered body %q", mv.DataBody())
	}
	if ann := mv.msg.annotations(); ann == nil {
		t.Fatal("missing annotations")
	} else if _, ok := ann.Get("x-opt-sequence-number"); !ok {
		t.Fatal("missing sequence-number annotation")
	} else if _, ok := ann.Get("x-opt-locked-until"); !ok {
		t.Fatal("missing locked-until annotation")
	}
	// Settle with accepted disposition; message is removed from the queue.
	disp := EncodeDescribedList(perfDisposition, []any{
		true, deliveryID, deliveryID, true, AcceptedOutcome().encoded(), nil,
	})
	if err := WriteFrame(conn, 0, frameTypeAMQP, disp); err != nil {
		t.Fatal(err)
	}
	// Allow the server to process the disposition before inspecting the store.
	deadline := time.Now().Add(2 * time.Second)
	for {
		msgs, err := st.PeekSBMessages("ns1", "orders", false, 1, 10, "")
		if err != nil {
			t.Fatal(err)
		}
		if len(msgs) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("message not completed, %d remain", len(msgs))
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Missing entity: attach rejection (null source/target) then Detach not-found.
	attachGhost := EncodeDescribedList(perfAttach, []any{
		"ghost", uint32(3), false, uint32(0), uint32(0), nil,
		encodeTerminus(Terminus{Address: "amqps://ns1.servicebus.windows.net/ghost"}, false),
	})
	if err := WriteFrame(conn, 0, frameTypeAMQP, attachGhost); err != nil {
		t.Fatal(err)
	}
	code, fields = readPerformative(t, conn)
	if code != perfAttach || fieldAt(fields, 5) != nil || fieldAt(fields, 6) != nil {
		t.Fatalf("expected rejected attach reply, got %x %#v", code, fields)
	}
	code, fields = readPerformative(t, conn)
	if code != perfDetach || !asBool(fieldAt(fields, 1)) {
		t.Fatalf("expected detach error, got %x %#v", code, fields)
	}
	errVal, ok := fieldAt(fields, 2).(Described)
	if !ok {
		t.Fatalf("detach error %#v", fieldAt(fields, 2))
	}
	errFields, _ := asList(errVal.Value)
	if asString(fieldAt(errFields, 0)) != "amqp:not-found" || !strings.Contains(asString(fieldAt(errFields, 1)), "MessagingEntityNotFound") {
		t.Fatalf("detach error fields %#v", errFields)
	}
	if exists, _ := st.ServiceBusQueueExists("ns1", "ghost"); exists {
		t.Fatal("attach created ghost queue")
	}

	// Close handshake.
	if err := WriteFrame(conn, 0, frameTypeAMQP, EncodeDescribedList(perfClose, nil)); err != nil {
		t.Fatal(err)
	}
	code, _ = readPerformative(t, conn)
	if code != perfClose {
		t.Fatalf("close reply %x", code)
	}
}

func TestAMQPProtocolSASLAndUnauthorizedAttach(t *testing.T) {
	st, key := tcpTestStore(t)
	tokOrders := authn.SignServiceBusSAS(key, "RootManageSharedAccessKey", "sb://ns1.servicebus.windows.net/orders", time.Now().UTC().Add(time.Hour))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := NewServer(Config{Backend: NewServiceBusBackend(st), ContainerID: "custom-container"})
	go func() { _ = srv.Serve(ctx, ln) }()
	defer ln.Close()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// SASL header + mechanisms + init + outcome.
	if _, err := conn.Write(saslHeader); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 8)
	if _, err := io.ReadFull(conn, hdr); err != nil || string(hdr) != string(saslHeader) {
		t.Fatalf("sasl header %q %v", hdr, err)
	}
	f, err := ReadFrame(conn)
	if err != nil || f.ftype != frameTypeSASL {
		t.Fatalf("sasl mechanisms frame %+v %v", f, err)
	}
	code, fields, _, err := parsePerformative(f.body)
	if err != nil || code != saslMechanisms {
		t.Fatalf("mechanisms %x %v", code, err)
	}
	mechs, _ := asList(fieldAt(fields, 0))
	found := false
	for _, m := range mechs {
		if asString(m) == "ANONYMOUS" {
			found = true
		}
	}
	if !found {
		t.Fatalf("mechanisms %#v", mechs)
	}
	if err := WriteFrame(conn, 0, frameTypeSASL, EncodeDescribedList(saslInit, []any{Symbol("ANONYMOUS"), []byte{}, "ns1.servicebus.windows.net"})); err != nil {
		t.Fatal(err)
	}
	f, err = ReadFrame(conn)
	if err != nil || f.ftype != frameTypeSASL {
		t.Fatalf("sasl outcome frame %+v %v", f, err)
	}
	code, fields, _, err = parsePerformative(f.body)
	if err != nil || code != saslOutcome || asUint32Val(fieldAt(fields, 0)) != 0 {
		t.Fatalf("sasl outcome %x %#v %v", code, fields, err)
	}
	// AMQP header exchange.
	if _, err := conn.Write(protocolHeader); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, hdr); err != nil || string(hdr) != string(protocolHeader) {
		t.Fatalf("amqp header %q %v", hdr, err)
	}
	// Open must use the configured generic container id (never the product name).
	if err := WriteFrame(conn, 0, frameTypeAMQP, EncodeDescribedList(perfOpen, []any{"sdk-client", "ns1.servicebus.windows.net", uint32(65536), uint16(10)})); err != nil {
		t.Fatal(err)
	}
	code, fields = readPerformative(t, conn)
	if code != perfOpen || asString(fieldAt(fields, 0)) != "custom-container" {
		t.Fatalf("open %x %#v", code, fields)
	}
	if err := WriteFrame(conn, 0, frameTypeAMQP, EncodeDescribedList(perfBegin, []any{nil, uint32(0), uint32(100), uint32(100)})); err != nil {
		t.Fatal(err)
	}
	readPerformative(t, conn)

	// No CBS token yet: attach to orders must be unauthorized, no not-found leak.
	attach := EncodeDescribedList(perfAttach, []any{
		"recv", uint32(1), true, uint32(0), uint32(1), encodeTerminus(Terminus{Address: "amqps://ns1.servicebus.windows.net/orders"}, true), nil,
	})
	if err := WriteFrame(conn, 0, frameTypeAMQP, attach); err != nil {
		t.Fatal(err)
	}
	code, fields = readPerformative(t, conn)
	if code != perfAttach || fieldAt(fields, 5) != nil {
		t.Fatalf("expected rejected attach %x %#v", code, fields)
	}
	code, fields = readPerformative(t, conn)
	if code != perfDetach {
		t.Fatalf("expected detach %x", code)
	}
	errFields := detachErrorFields(t, fields)
	if asString(fieldAt(errFields, 0)) != "amqp:unauthorized-access" {
		t.Fatalf("detach error %#v", errFields)
	}
	_ = tokOrders
}

func readPerformative(t *testing.T, r io.Reader) (uint32, []any) {
	t.Helper()
	code, fields, _ := readPerformativeWithPayload(t, r)
	return code, fields
}

func readPerformativeWithPayload(t *testing.T, r io.Reader) (uint32, []any, []byte) {
	t.Helper()
	f, err := ReadFrame(r)
	if err != nil {
		t.Fatal(err)
	}
	code, fields, payload, err := parsePerformative(f.body)
	if err != nil {
		t.Fatal(err)
	}
	return code, fields, payload
}

func descriptorCodeMust(t *testing.T, v any) uint32 {
	t.Helper()
	code, ok := descriptorCode(v)
	if !ok {
		t.Fatalf("non-numeric descriptor %#v", v)
	}
	return code
}

func detachErrorFields(t *testing.T, fields []any) []any {
	t.Helper()
	d, ok := fieldAt(fields, 2).(Described)
	if !ok {
		t.Fatalf("detach error missing %#v", fieldAt(fields, 2))
	}
	errFields, _ := asList(d.Value)
	return errFields
}
