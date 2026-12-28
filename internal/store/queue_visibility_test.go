package store

import (
	"testing"
	"time"
)

func TestQueueVisibilityStampSortsChronologically(t *testing.T) {
	base := time.Date(2026, 12, 28, 18, 42, 19, 900000000, time.UTC)
	earlier := queueVisibilityStamp(base)
	later := queueVisibilityStamp(base.Add(50 * time.Millisecond))
	nextSecond := queueVisibilityStamp(base.Add(100 * time.Millisecond))
	if !(earlier < later && later < nextSecond) {
		t.Fatalf("stamps out of order: %q %q %q", earlier, later, nextSecond)
	}
	legacy := "2026-12-28T18:42:19Z"
	parsed, err := parseQueueVisibilityStamp(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if queueVisibilityStamp(parsed) != "2026-12-28T18:42:19.000000000Z" {
		t.Fatalf("legacy stamp = %q", queueVisibilityStamp(parsed))
	}
}

func TestNormalizeQueueVisibilityStampsRewritesSecondPrecision(t *testing.T) {
	dir := t.TempDir()
	var mk MasterKey
	st, err := Open(dir, mk)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.UpsertStorageAccount("sub", "rg", "acctq", "eastus", "127.0.0.1:4599"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateQueue("acctq", "jobs"); err != nil {
		t.Fatal(err)
	}
	if err := st.Enqueue("acctq", "jobs", "hidden"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE storage_queue_messages SET visible_after = ?`, "2099-01-01T00:00:00Z"); err != nil {
		t.Fatal(err)
	}
	if err := st.normalizeQueueVisibilityStamps(); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := st.db.QueryRow(`SELECT visible_after FROM storage_queue_messages`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "2099-01-01T00:00:00.000000000Z" {
		t.Fatalf("normalized stamp = %q", got)
	}
	n, err := st.CountVisibleQueueMessages("acctq", "jobs")
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("legacy hidden message counted as visible: %d", n)
	}
}

func TestQueueVisibilityTimeoutHidesAcrossSecondBoundary(t *testing.T) {
	dir := t.TempDir()
	var mk MasterKey
	st, err := Open(dir, mk)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if _, err := st.UpsertStorageAccount("sub", "rg", "acctq", "eastus", "127.0.0.1:4599"); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateQueue("acctq", "jobs"); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if time.Now().UTC().Nanosecond() >= 900_000_000 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	if err := st.Enqueue("acctq", "jobs", "first"); err != nil {
		t.Fatal(err)
	}
	if err := st.Enqueue("acctq", "jobs", "second"); err != nil {
		t.Fatal(err)
	}
	body, ok, err := st.Dequeue("acctq", "jobs", 1)
	if err != nil || !ok || body != "first" {
		t.Fatalf("dequeue: ok=%v body=%q err=%v", ok, body, err)
	}
	time.Sleep(150 * time.Millisecond)
	n, err := st.CountVisibleQueueMessages("acctq", "jobs")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("visible count after hide = %d, want 1", n)
	}
	peek, err := st.PeekN("acctq", "jobs", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(peek) != 1 || peek[0] != "second" {
		t.Fatalf("peek while hidden = %v", peek)
	}
}
