package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// ReplaceHeldEventGridEvents stores the JSON event array that is delivered when a
// later subscription filter matches. A repeat call for the same topic replaces it.
func (s *Store) ReplaceHeldEventGridEvents(topic, body string) error {
	topic = strings.TrimSpace(topic)
	body = strings.TrimSpace(body)
	if topic == "" || body == "" {
		return fmt.Errorf("held events: topic and body are required")
	}
	_, err := s.db.Exec(`INSERT INTO eventgrid_held_events (topic, body) VALUES (?,?)
ON CONFLICT(topic) DO UPDATE SET body = excluded.body`, topic, body)
	if err != nil {
		return fmt.Errorf("held events: %w", err)
	}
	return nil
}

// GetHeldEventGridEvents returns the stored JSON array for topic.
func (s *Store) GetHeldEventGridEvents(topic string) (string, bool, error) {
	topic = strings.TrimSpace(topic)
	if topic == "" {
		return "", false, nil
	}
	var body string
	err := s.db.QueryRow(`SELECT body FROM eventgrid_held_events WHERE topic = ?`, topic).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	body = strings.TrimSpace(body)
	if body == "" {
		return "", false, nil
	}
	return body, true, nil
}
