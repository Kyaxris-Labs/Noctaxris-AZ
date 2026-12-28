package store

import (
	"fmt"
	"time"
)

// Fixed-width UTC stamps keep SQLite text comparison chronological.
// RFC3339 and RFC3339Nano are not safe for that comparison.
const queueVisibilityLayout = "2006-01-02T15:04:05.000000000Z"

func queueVisibilityStamp(t time.Time) string {
	return t.UTC().Format(queueVisibilityLayout)
}

func queueVisibilityNow() string {
	return queueVisibilityStamp(time.Now())
}

func queueVisibleAfter(now time.Time, visibilityTimeoutSec int) string {
	if visibilityTimeoutSec <= 0 {
		return ""
	}
	return queueVisibilityStamp(now.Add(time.Duration(visibilityTimeoutSec) * time.Second))
}

func parseQueueVisibilityStamp(raw string) (time.Time, error) {
	for _, layout := range []string{queueVisibilityLayout, time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("invalid queue visibility stamp %q", raw)
}

func (s *Store) normalizeQueueVisibilityStamps() error {
	rows, err := s.db.Query(`SELECT id, visible_after FROM storage_queue_messages WHERE visible_after != ''`)
	if err != nil {
		return err
	}
	defer rows.Close()

	type pending struct {
		id    int64
		stamp string
	}
	var updates []pending
	for rows.Next() {
		var id int64
		var raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return err
		}
		t, err := parseQueueVisibilityStamp(raw)
		if err != nil {
			continue
		}
		stamp := queueVisibilityStamp(t)
		if stamp != raw {
			updates = append(updates, pending{id: id, stamp: stamp})
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, u := range updates {
		if _, err := s.db.Exec(`UPDATE storage_queue_messages SET visible_after = ? WHERE id = ?`, u.stamp, u.id); err != nil {
			return err
		}
	}
	return nil
}
