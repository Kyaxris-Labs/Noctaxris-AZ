package store

import (
	"database/sql"
	"time"
)

// BlobRecord is a blob list/read row used by the standard Storage data plane.
type BlobRecord struct {
	Name         string
	Content      []byte
	ContentType  string
	CreatedAt    string
	UpdatedAt    string
	MetadataJSON string
	TagsJSON     string
}

const blobRecordColumns = `name, content, content_type, created_at, updated_at, metadata_json, tags_json`

func scanBlobRecord(scanner interface{ Scan(...any) error }) (BlobRecord, error) {
	var rec BlobRecord
	err := scanner.Scan(&rec.Name, &rec.Content, &rec.ContentType, &rec.CreatedAt, &rec.UpdatedAt, &rec.MetadataJSON, &rec.TagsJSON)
	return rec, err
}

// ListBlobRecords returns blob content metadata for standard blob enumeration.
func (s *Store) ListBlobRecords(account, container string) ([]BlobRecord, error) {
	rows, err := s.db.Query(`SELECT `+blobRecordColumns+` FROM blobs
WHERE account = ? AND container = ? ORDER BY name`, account, container)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []BlobRecord
	for rows.Next() {
		rec, err := scanBlobRecord(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// GetBlobRecord loads a single blob row including timestamps, metadata, and tags.
func (s *Store) GetBlobRecord(account, container, name string) (BlobRecord, bool, error) {
	row := s.db.QueryRow(`SELECT `+blobRecordColumns+` FROM blobs
WHERE account = ? AND container = ? AND name = ?`, account, container, name)
	rec, err := scanBlobRecord(row)
	if err == sql.ErrNoRows {
		return BlobRecord{}, false, nil
	}
	if err != nil {
		return BlobRecord{}, false, err
	}
	return rec, true, nil
}

// ContainerExists reports whether a named blob container exists for an account.
func (s *Store) ContainerExists(account, container string) (bool, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM blob_containers WHERE account = ? AND name = ?`, account, container).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// QueueExists reports whether a named storage queue exists for an account.
func (s *Store) QueueExists(account, queue string) (bool, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM storage_queues WHERE account = ? AND name = ?`, account, queue).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// ListQueues returns queue names for an account.
func (s *Store) ListQueues(account string) ([]string, error) {
	rows, err := s.db.Query(`SELECT name FROM storage_queues WHERE account = ? ORDER BY name`, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// DeleteQueue removes a queue and its messages; ok is false when missing.
func (s *Store) DeleteQueue(account, queue string) (ok bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM storage_queue_messages WHERE account = ? AND queue = ?`, account, queue); err != nil {
		return false, err
	}
	res, err := tx.Exec(`DELETE FROM storage_queues WHERE account = ? AND name = ?`, account, queue)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}

// QueueMessage is a stored queue message with its server-assigned id and timing.
type QueueMessage struct {
	ID         int64
	Body       string
	InsertedAt string
}

// EnqueueMessage appends a queue message and returns its server-assigned row.
func (s *Store) EnqueueMessage(account, queue, body string) (QueueMessage, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.Exec(`
INSERT INTO storage_queue_messages (account, queue, body, inserted_at, visible_after)
VALUES (?, ?, ?, ?, '')`, account, queue, body, now)
	if err != nil {
		return QueueMessage{}, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return QueueMessage{}, err
	}
	return QueueMessage{ID: id, Body: body, InsertedAt: now}, nil
}

// GetQueueMessage loads one message by its server-assigned id.
func (s *Store) GetQueueMessage(account, queue string, id int64) (QueueMessage, bool, error) {
	var m QueueMessage
	err := s.db.QueryRow(`SELECT id, body, inserted_at FROM storage_queue_messages
WHERE account = ? AND queue = ? AND id = ?`, account, queue, id).Scan(&m.ID, &m.Body, &m.InsertedAt)
	if err == sql.ErrNoRows {
		return QueueMessage{}, false, nil
	}
	if err != nil {
		return QueueMessage{}, false, err
	}
	return m, true, nil
}

// UpdateQueueMessage replaces a received message's body and hides it for the
// requested visibility timeout. It returns false when the message is missing.
func (s *Store) UpdateQueueMessage(account, queue string, id int64, body string, visibilityTimeoutSec int) (bool, error) {
	now := time.Now().UTC()
	visibleAfter := ""
	if visibilityTimeoutSec > 0 {
		visibleAfter = now.Add(time.Duration(visibilityTimeoutSec) * time.Second).Format(time.RFC3339)
	}
	res, err := s.db.Exec(`UPDATE storage_queue_messages
SET body = ?, visible_after = ? WHERE account = ? AND queue = ? AND id = ?`,
		body, visibleAfter, account, queue, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// DeleteQueueMessage removes one message by id.
func (s *Store) DeleteQueueMessage(account, queue string, id int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM storage_queue_messages WHERE account = ? AND queue = ? AND id = ?`,
		account, queue, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// PeekMessages returns up to limit visible messages with ids/timestamps.
func (s *Store) PeekMessages(account, queue string, limit int) ([]QueueMessage, error) {
	if limit <= 0 {
		return nil, nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	rows, err := s.db.Query(`
SELECT id, body, inserted_at FROM storage_queue_messages
WHERE account = ? AND queue = ?
  AND (visible_after = '' OR visible_after <= ?)
ORDER BY id ASC LIMIT ?`, account, queue, now, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []QueueMessage
	for rows.Next() {
		var m QueueMessage
		if err := rows.Scan(&m.ID, &m.Body, &m.InsertedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// DequeueMessages receives up to limit visible messages. Messages are deleted
// when visibilityTimeoutSec <= 0, or hidden until now+timeout otherwise.
func (s *Store) DequeueMessages(account, queue string, limit int, visibilityTimeoutSec int) ([]QueueMessage, error) {
	if limit <= 0 {
		return nil, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	var out []QueueMessage
	for len(out) < limit {
		var m QueueMessage
		err := tx.QueryRow(`
SELECT id, body, inserted_at FROM storage_queue_messages
WHERE account = ? AND queue = ?
  AND (visible_after = '' OR visible_after <= ?)
ORDER BY id ASC LIMIT 1`, account, queue, nowStr).Scan(&m.ID, &m.Body, &m.InsertedAt)
		if err == sql.ErrNoRows {
			break
		}
		if err != nil {
			return nil, err
		}
		if visibilityTimeoutSec > 0 {
			vis := now.Add(time.Duration(visibilityTimeoutSec) * time.Second).Format(time.RFC3339)
			if _, err := tx.Exec(`UPDATE storage_queue_messages SET visible_after = ? WHERE id = ?`, vis, m.ID); err != nil {
				return nil, err
			}
		} else {
			if _, err := tx.Exec(`DELETE FROM storage_queue_messages WHERE id = ?`, m.ID); err != nil {
				return nil, err
			}
		}
		out = append(out, m)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// HasCosmosDatabase reports whether a Cosmos SQL database exists.
func (s *Store) HasCosmosDatabase(account, database string) (bool, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM cosmos_databases WHERE account = ? AND name = ?`, account, database).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// DeleteCosmosItem removes one item by id and partition key; ok is false when missing.
func (s *Store) DeleteCosmosItem(account, database, container, id, pk string) (ok bool, err error) {
	res, err := s.db.Exec(`
DELETE FROM cosmos_items
WHERE account = ? AND database_name = ? AND container = ? AND id = ? AND partition_key_value = ?`,
		account, database, container, id, pk)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}
