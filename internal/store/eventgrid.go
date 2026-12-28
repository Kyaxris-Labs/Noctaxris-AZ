package store

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"strings"
	"time"
)

// UpsertEventGridTopic creates an Event Grid topic.
func (s *Store) UpsertEventGridTopic(sub, rg, name, location string) error {
	if location == "" {
		location = "eastus"
	}
	var existingSub, existingRG, existingName string
	err := s.db.QueryRow(`
SELECT subscription_id, resource_group, name FROM eventgrid_topics
WHERE subscription_id = ? COLLATE NOCASE AND resource_group = ? COLLATE NOCASE AND name = ? COLLATE NOCASE
LIMIT 1`, sub, rg, name).Scan(&existingSub, &existingRG, &existingName)
	if err == nil {
		_, err = s.db.Exec(`
UPDATE eventgrid_topics SET location = ?
WHERE subscription_id = ? AND resource_group = ? AND name = ?`,
			location, existingSub, existingRG, existingName)
		return err
	}
	if err != sql.ErrNoRows {
		return err
	}
	_, err = s.db.Exec(`
INSERT INTO eventgrid_topics (subscription_id, resource_group, name, location)
VALUES (?, ?, ?, ?)`,
		sub, rg, name, location)
	return err
}

// GetEventGridTopicByName loads a topic by name.
func (s *Store) GetEventGridTopicByName(name string) (sub, rg, location string, ok bool, err error) {
	err = s.db.QueryRow(`
SELECT subscription_id, resource_group, location FROM eventgrid_topics WHERE name = ? COLLATE NOCASE LIMIT 1`, name).
		Scan(&sub, &rg, &location)
	if err == sql.ErrNoRows {
		return "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", false, err
	}
	return sub, rg, location, true, nil
}

// UpsertEventGridSubscription creates a subscription.
func (s *Store) UpsertEventGridSubscription(topic, name, destURL, filterJSON string) error {
	if filterJSON == "" {
		filterJSON = "{}"
	}
	var existingTopic, existingName string
	err := s.db.QueryRow(`
SELECT topic, name FROM eventgrid_subscriptions
WHERE topic = ? COLLATE NOCASE AND name = ? COLLATE NOCASE LIMIT 1`, topic, name).
		Scan(&existingTopic, &existingName)
	if err == nil {
		_, err = s.db.Exec(`
UPDATE eventgrid_subscriptions SET destination_url = ?, filter_json = ?
WHERE topic = ? AND name = ?`, destURL, filterJSON, existingTopic, existingName)
		return err
	}
	if err != sql.ErrNoRows {
		return err
	}
	_, err = s.db.Exec(`
INSERT INTO eventgrid_subscriptions (topic, name, destination_url, filter_json)
VALUES (?, ?, ?, ?)`, topic, name, destURL, filterJSON)
	return err
}

// ListEventGridSubscriptions lists subscriptions for a topic.
func (s *Store) ListEventGridSubscriptions(topic string) ([]struct {
	Name, DestinationURL, FilterJSON string
}, error) {
	rows, err := s.db.Query(`
SELECT name, destination_url, filter_json FROM eventgrid_subscriptions WHERE topic = ? COLLATE NOCASE ORDER BY name`, topic)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []struct {
		Name, DestinationURL, FilterJSON string
	}
	for rows.Next() {
		var row struct {
			Name, DestinationURL, FilterJSON string
		}
		if err := rows.Scan(&row.Name, &row.DestinationURL, &row.FilterJSON); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// InsertEventGridEvent stores a published event.
func (s *Store) InsertEventGridEvent(topic, bodyJSON string, delivered bool) error {
	d := 0
	if delivered {
		d = 1
	}
	_, err := s.db.Exec(`
INSERT INTO eventgrid_events (topic, body_json, delivered, inserted_at)
VALUES (?, ?, ?, ?)`, topic, bodyJSON, d, time.Now().UTC().Format(time.RFC3339))
	return err
}

// EventGridTopicKeys returns stable generated access keys for a topic scoped
// by subscription, resource group, and name (case-insensitively).
func (s *Store) EventGridTopicKeys(sub, rg, name string) (key1, key2 string) {
	seed := strings.ToLower(strings.TrimSpace(sub)) + "/" +
		strings.ToLower(strings.TrimSpace(rg)) + "/" +
		strings.ToLower(strings.TrimSpace(name))
	derive := func(slot string) string {
		mac := hmac.New(sha256.New, s.master[:])
		_, _ = mac.Write([]byte("eventgrid-topic:" + seed + ":" + slot))
		return base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	return derive("key1"), derive("key2")
}
