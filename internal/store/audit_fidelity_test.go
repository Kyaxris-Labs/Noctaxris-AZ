package store_test

import (
	"testing"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/store"
)

func TestServiceBusPerEntitySequenceNumbers(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	if _, err := st.UpsertServiceBusNamespace("sub", "rg", "ns", "eastus"); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{"q1", "q2"} {
		if err := st.UpsertServiceBusQueue("ns", q, `{}`); err != nil {
			t.Fatal(err)
		}
	}

	enqueue := func(queue, body string) int64 {
		t.Helper()
		seq, err := st.EnqueueSBRaw("ns", queue, store.SBEnqueueOptions{Body: []byte(body)})
		if err != nil {
			t.Fatal(err)
		}
		return seq
	}
	if seq := enqueue("q1", "q1-a"); seq != 1 {
		t.Fatalf("q1 first seq=%d want 1", seq)
	}
	if seq := enqueue("q2", "q2-a"); seq != 1 {
		t.Fatalf("q2 first seq=%d want 1 (per-entity, not namespace-global)", seq)
	}
	if seq := enqueue("q1", "q1-b"); seq != 2 {
		t.Fatalf("q1 second seq=%d want 2", seq)
	}
	if seq := enqueue("q2", "q2-b"); seq != 2 {
		t.Fatalf("q2 second seq=%d want 2", seq)
	}

	peek := func(queue string, from int64, count int) []int64 {
		t.Helper()
		msgs, err := st.PeekSBMessages("ns", queue, false, from, count, "")
		if err != nil {
			t.Fatal(err)
		}
		out := make([]int64, 0, len(msgs))
		for _, m := range msgs {
			out = append(out, m.ID)
		}
		return out
	}
	q1IDs := peek("q1", 1, 10)
	if len(q1IDs) != 2 || q1IDs[0] != 1 || q1IDs[1] != 2 {
		t.Fatalf("q1 peek sequence ids=%v", q1IDs)
	}
	q2IDs := peek("q2", 1, 10)
	if len(q2IDs) != 2 || q2IDs[0] != 1 || q2IDs[1] != 2 {
		t.Fatalf("q2 peek sequence ids=%v", q2IDs)
	}
	// Receive-and-delete q1's first message; next enqueue stays monotonic.
	msg, err := st.ReceiveSBMessage("ns", "q1", false, "", false, "", 0, 0, time.Now().UTC())
	if err != nil || msg == nil || msg.ID != 1 {
		t.Fatalf("receive q1 first: %#v err=%v", msg, err)
	}
	if seq := enqueue("q1", "q1-c"); seq != 3 {
		t.Fatalf("q1 after delete seq=%d want 3", seq)
	}
	// Receive by sequence number works against per-entity sequence numbers.
	byID, err := st.GetSBMessagesByIDs("ns", "q1", []int64{2})
	if err != nil || len(byID) != 1 || byID[0].ID != 2 {
		t.Fatalf("get by sequence 2: %#v err=%v", byID, err)
	}
	// Deleting/recreating an entity resets its sequence counter to 1.
	if err := st.DeleteServiceBusQueue("ns", "q1"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertServiceBusQueue("ns", "q1", `{}`); err != nil {
		t.Fatal(err)
	}
	if seq := enqueue("q1", "q1-new"); seq != 1 {
		t.Fatalf("recreated q1 seq=%d want 1", seq)
	}
	// q2 is unaffected by q1 deletion/recreation.
	if seq := enqueue("q2", "q2-c"); seq != 3 {
		t.Fatalf("q2 seq after unrelated delete=%d want 3", seq)
	}
}

func TestStorageTimestampsAndCosmosKeysPersistInStore(t *testing.T) {
	st := openStore(t)
	defer st.Close()
	key1, err := st.UpsertStorageAccount("sub", "rg", "sa", "eastus", "127.0.0.1:4599")
	if err != nil {
		t.Fatal(err)
	}
	primary, secondary, ok, err := st.GetStorageAccountKeysIn("sub", "rg", "sa")
	if err != nil || !ok || primary != key1 || secondary == "" || secondary == key1 {
		t.Fatalf("storage keys primary=%q secondary=%q ok=%v err=%v", primary, secondary, ok, err)
	}
	if err := st.CreateContainer("sa", "c1"); err != nil {
		t.Fatal(err)
	}
	if err := st.PutBlob("sa", "c1", "b1", []byte("x"), "text/plain"); err != nil {
		t.Fatal(err)
	}
	rec1, ok, err := st.GetBlobRecord("sa", "c1", "b1")
	if err != nil || !ok || rec1.CreatedAt == "" || rec1.UpdatedAt == "" {
		t.Fatalf("blob record times: %#v ok=%v err=%v", rec1, ok, err)
	}
	time.Sleep(10 * time.Millisecond)
	if _, err := st.PutBlobMetadata("sa", "c1", "b1", `{"k":"v"}`); err != nil {
		t.Fatal(err)
	}
	rec2, _, _ := st.GetBlobRecord("sa", "c1", "b1")
	if rec2.CreatedAt != rec1.CreatedAt || rec2.UpdatedAt == "" {
		t.Fatalf("metadata changed creation time: %#v -> %#v", rec1, rec2)
	}
	cRec, ok, err := st.GetContainerRecord("sa", "c1")
	if err != nil || !ok || cRec.UpdatedAt == "" {
		t.Fatalf("container record: %#v ok=%v err=%v", cRec, ok, err)
	}
	qRec, ok, err := st.GetQueueRecord("sa", "q1")
	if err != nil || ok || qRec.Name != "" {
		t.Fatalf("missing queue record: %#v ok=%v err=%v", qRec, ok, err)
	}
	if err := st.CreateQueue("sa", "q1"); err != nil {
		t.Fatal(err)
	}
	qRec, ok, err = st.GetQueueRecord("sa", "q1")
	if err != nil || !ok || qRec.UpdatedAt == "" {
		t.Fatalf("queue record: %#v ok=%v err=%v", qRec, ok, err)
	}

	if _, err := st.UpsertCosmosAccount("sub", "rg", "cdb", "eastus"); err != nil {
		t.Fatal(err)
	}
	_, ck, ok, err := st.GetCosmosAccountKeys("sub", "rg", "cdb")
	if err != nil || !ok {
		t.Fatal(err)
	}
	if ck.Primary == "" || ck.Secondary == "" || ck.PrimaryReadOnly == "" || ck.SecondaryReadOnly == "" {
		t.Fatalf("missing cosmos keys: %#v", ck)
	}
	if ck.Primary == ck.Secondary || ck.Primary == ck.PrimaryReadOnly || ck.Secondary == ck.SecondaryReadOnly ||
		ck.PrimaryReadOnly == ck.SecondaryReadOnly {
		t.Fatalf("cosmos keys not distinct: %#v", ck)
	}
}
