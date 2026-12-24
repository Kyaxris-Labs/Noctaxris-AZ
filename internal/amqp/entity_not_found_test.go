package amqp

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authn"
	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func openAMQPTestStore(t *testing.T) *store.Store {
	t.Helper()
	dir := t.TempDir()
	var mk store.MasterKey
	for i := range mk {
		mk[i] = byte(i + 11)
	}
	st, err := store.Open(dir, mk)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.UpsertServiceBusNamespace("sub", "rg", "ns1", "eastus"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateServiceBusQueue("ns1", "orders"); err != nil {
		t.Fatal(err)
	}
	return st
}

func openAMQPPipe(t *testing.T, st *store.Store, token string) net.Conn {
	t.Helper()
	c1, c2 := net.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = c1.Close()
		_ = c2.Close()
	})
	go func() { _ = handleConn(ctx, c2, st) }()

	_ = c1.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c1.Write(protocolHeader); err != nil {
		t.Fatal(err)
	}
	hdr := make([]byte, 8)
	if _, err := readFullPipe(c1, hdr); err != nil {
		t.Fatal(err)
	}
	if err := writePerformative(c1, 0, perfOpen, []any{
		"client",
		"ns1.servicebus.windows.net",
		uint32(65536),
		uint16(1),
		map[string]string{"SharedAccessSignature": token},
	}); err != nil {
		t.Fatal(err)
	}
	f, err := readFrame(c1)
	if err != nil {
		t.Fatal(err)
	}
	code, _, _, err := parseDescribedList(f.body)
	if err != nil || code != perfOpen {
		t.Fatalf("open reply %x %v", code, err)
	}
	if err := writePerformative(c1, 0, perfBegin, []any{nil, uint32(0), uint32(100), uint32(100)}); err != nil {
		t.Fatal(err)
	}
	f, err = readFrame(c1)
	if err != nil {
		t.Fatal(err)
	}
	code, _, _, err = parseDescribedList(f.body)
	if err != nil || code != perfBegin {
		t.Fatalf("begin reply %x %v", code, err)
	}
	return c1
}

func TestAttachMissingQueueReturnsEntityNotFound(t *testing.T) {
	st := openAMQPTestStore(t)
	key, ok, err := st.GetSBNamespaceKey("ns1")
	if err != nil || !ok {
		t.Fatalf("namespace key: ok=%v err=%v", ok, err)
	}
	if err := st.EnqueueSB("ns1", "orders", []byte("ready")); err != nil {
		t.Fatal(err)
	}
	rootToken := authn.SignServiceBusSAS(key, "RootManageSharedAccessKey",
		"sb://ns1.servicebus.windows.net/", time.Now().UTC().Add(time.Hour))
	if rootToken == "" {
		t.Fatal("empty namespace-root SAS token")
	}

	c := openAMQPPipe(t, st, rootToken)

	// Probing a queue that does not exist must refuse the link with an AMQP
	// detach carrying amqp:not-found / MessagingEntityNotFound.
	if err := writePerformative(c, 0, perfAttach, []any{
		"sender", uint32(1), false, nil, nil, "ns1/ghost",
	}); err != nil {
		t.Fatal(err)
	}
	f, err := readFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	code, fields, _, err := parseDescribedList(f.body)
	if err != nil {
		t.Fatal(err)
	}
	if code != perfDetach {
		t.Fatalf("missing queue attach reply = %#x, want detach %#x", code, perfDetach)
	}
	if fieldUint32(fields, 0) != 1 || !fieldBool(fields, 1) {
		t.Fatalf("detach fields = %#v", fields)
	}
	if got := fieldString(fields, 2); got != "amqp:not-found" {
		t.Fatalf("detach error condition = %q, want amqp:not-found", got)
	}
	lower := bytes.ToLower(f.body)
	if !bytes.Contains(lower, []byte("messagingentitynotfound")) {
		t.Fatalf("detach error description missing MessagingEntityNotFound: %q", f.body)
	}
	exists, err := st.ServiceBusQueueExists("ns1", "ghost")
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("attach implicitly created missing queue")
	}

	// The namespace-root token still opens an existing entity on the same connection.
	if err := writePerformative(c, 0, perfAttach, []any{
		"receiver", uint32(2), true, nil, nil, "ns1/orders",
	}); err != nil {
		t.Fatal(err)
	}
	f, err = readFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	code, _, _, err = parseDescribedList(f.body)
	if err != nil || code != perfAttach {
		t.Fatalf("existing queue attach reply %x %v", code, err)
	}
	if err := writePerformative(c, 0, perfFlow, []any{
		uint32(2), nil, nil, nil, nil, uint32(1),
	}); err != nil {
		t.Fatal(err)
	}
	f, err = readFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	code, _, rest, err := parseDescribedList(f.body)
	if err != nil || code != perfTransfer {
		t.Fatalf("transfer reply %x %v", code, err)
	}
	if got := string(extractDataSection(rest)); got != "ready" {
		t.Fatalf("existing queue payload = %q, want ready", got)
	}
}

func TestAttachExistingQueueWithEntityScopedSAS(t *testing.T) {
	st := openAMQPTestStore(t)
	key, ok, err := st.GetSBNamespaceKey("ns1")
	if err != nil || !ok {
		t.Fatalf("namespace key: ok=%v err=%v", ok, err)
	}
	entityToken := authn.SignServiceBusSAS(key, "RootManageSharedAccessKey",
		"sb://ns1.servicebus.windows.net/orders", time.Now().UTC().Add(time.Hour))
	if entityToken == "" {
		t.Fatal("empty entity SAS token")
	}
	c := openAMQPPipe(t, st, entityToken)

	if err := writePerformative(c, 0, perfAttach, []any{
		"sender", uint32(1), false, nil, nil, "ns1/orders",
	}); err != nil {
		t.Fatal(err)
	}
	f, err := readFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	code, _, _, err := parseDescribedList(f.body)
	if err != nil || code != perfAttach {
		t.Fatalf("entity-scoped attach reply %x %v", code, err)
	}

	body := encodeDescribedList(perfTransfer, []any{
		uint32(1), uint32(1), []byte{1}, nil, true, false,
	})
	body = append(body, encodeDataSection([]byte("queued"))...)
	if err := writeFrame(c, 0, body); err != nil {
		t.Fatal(err)
	}
	f, err = readFrame(c)
	if err != nil {
		t.Fatal(err)
	}
	code, _, _, err = parseDescribedList(f.body)
	if err != nil || code != perfDisposition {
		t.Fatalf("send reply %x %v", code, err)
	}
	got, ok, err := st.DequeueSB("ns1", "orders")
	if err != nil || !ok || string(got) != "queued" {
		t.Fatalf("store dequeue: ok=%v body=%q err=%v", ok, got, err)
	}
}

func TestAttachMissingQueueRejectsBadSASBeforeNotFound(t *testing.T) {
	st := openAMQPTestStore(t)
	key, ok, err := st.GetSBNamespaceKey("ns1")
	if err != nil || !ok {
		t.Fatalf("namespace key: ok=%v err=%v", ok, err)
	}
	badToken := authn.SignServiceBusSAS(key+"-wrong", "RootManageSharedAccessKey",
		"sb://ns1.servicebus.windows.net/", time.Now().UTC().Add(time.Hour))
	if badToken == "" {
		t.Fatal("empty bad SAS token")
	}
	c := openAMQPPipe(t, st, badToken)
	if err := writePerformative(c, 0, perfAttach, []any{
		"sender", uint32(1), false, nil, nil, "ns1/ghost",
	}); err != nil {
		t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := readFrame(c); err == nil {
		t.Fatal("bad SAS attach unexpectedly received a frame")
	}
	exists, err := st.ServiceBusQueueExists("ns1", "ghost")
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("bad SAS attach implicitly created missing queue")
	}
}
