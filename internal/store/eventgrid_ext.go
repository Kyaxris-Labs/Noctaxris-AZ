package store

import (
	"database/sql"
	"strings"
	"time"
)

// EventGridTopicMeta is the stored metadata for an Event Grid topic beyond its location.
type EventGridTopicMeta struct {
	SubscriptionID string
	ResourceGroup  string
	Name           string
	Location       string
	PropertiesJSON string
	SkuJSON        string
	TagsJSON       string
}

// EventGridSubscriptionMeta is the stored Event Grid event subscription.
type EventGridSubscriptionMeta struct {
	SourceScope         string
	Name                string
	Topic               string
	SubscriptionID      string
	ResourceGroup       string
	EndpointType        string
	DestinationURL      string
	FilterJSON          string
	EventDeliverySchema string
	LabelsJSON          string
	RetryPolicyJSON     string
	ExpirationTimeUTC   string
	ProvisioningState   string
	CreatedAt           string
	UpdatedAt           string
}

// UpsertEventGridTopicMeta stores topic properties, SKU, and tags.
func (s *Store) UpsertEventGridTopicMeta(sub, rg, name, propertiesJSON, skuJSON, tagsJSON string) error {
	if propertiesJSON == "" {
		propertiesJSON = "{}"
	}
	if skuJSON == "" {
		skuJSON = "{}"
	}
	if tagsJSON == "" {
		tagsJSON = "{}"
	}
	_, err := s.db.Exec(`
INSERT INTO eventgrid_topic_meta (subscription_id, resource_group, name, properties_json, sku_json, tags_json)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(subscription_id, resource_group, name) DO UPDATE SET
  properties_json=excluded.properties_json,
  sku_json=excluded.sku_json,
  tags_json=excluded.tags_json`,
		sub, rg, name, propertiesJSON, skuJSON, tagsJSON)
	return err
}

// GetEventGridTopicInScope loads a topic by exact subscription/resource group/name.
func (s *Store) GetEventGridTopicInScope(sub, rg, name string) (EventGridTopicMeta, bool, error) {
	row := EventGridTopicMeta{SubscriptionID: sub, ResourceGroup: rg, Name: name}
	err := s.db.QueryRow(`
SELECT location FROM eventgrid_topics
WHERE subscription_id = ? AND resource_group = ? AND name = ?`, sub, rg, name).Scan(&row.Location)
	if err == sql.ErrNoRows {
		return EventGridTopicMeta{}, false, nil
	}
	if err != nil {
		return EventGridTopicMeta{}, false, err
	}
	row.PropertiesJSON = "{}"
	row.SkuJSON = "{}"
	row.TagsJSON = "{}"
	var p, sk, tags sql.NullString
	err = s.db.QueryRow(`
SELECT properties_json, sku_json, tags_json FROM eventgrid_topic_meta
WHERE subscription_id = ? AND resource_group = ? AND name = ?`, sub, rg, name).Scan(&p, &sk, &tags)
	if err == nil {
		if p.Valid {
			row.PropertiesJSON = p.String
		}
		if sk.Valid {
			row.SkuJSON = sk.String
		}
		if tags.Valid {
			row.TagsJSON = tags.String
		}
	} else if err != sql.ErrNoRows {
		return EventGridTopicMeta{}, false, err
	}
	return row, true, nil
}

// ListEventGridTopics lists topics in a subscription, optionally constrained to one resource group.
func (s *Store) ListEventGridTopics(sub, rg string) ([]EventGridTopicMeta, error) {
	q := `SELECT subscription_id, resource_group, name, location FROM eventgrid_topics WHERE subscription_id = ?`
	args := []any{sub}
	if strings.TrimSpace(rg) != "" {
		q += ` AND resource_group = ?`
		args = append(args, rg)
	}
	q += ` ORDER BY resource_group, name`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventGridTopicMeta
	for rows.Next() {
		var row EventGridTopicMeta
		if err := rows.Scan(&row.SubscriptionID, &row.ResourceGroup, &row.Name, &row.Location); err != nil {
			return nil, err
		}
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		full, ok, err := s.GetEventGridTopicInScope(out[i].SubscriptionID, out[i].ResourceGroup, out[i].Name)
		if err != nil {
			return nil, err
		}
		if ok {
			out[i] = full
		}
	}
	return out, nil
}

// DeleteEventGridTopic removes a topic and its subscriptions.
func (s *Store) DeleteEventGridTopic(sub, rg, name string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`DELETE FROM eventgrid_topics WHERE subscription_id = ? AND resource_group = ? AND name = ?`, sub, rg, name)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return false, nil
	}
	scope := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.EventGrid/topics/" + name
	if _, err := tx.Exec(`DELETE FROM eventgrid_subscription_meta WHERE source_scope = ? OR (topic = ? AND subscription_id = ? AND resource_group = ?)`,
		scope, name, sub, rg); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM eventgrid_subscriptions WHERE topic = ? AND NOT EXISTS (
  SELECT 1 FROM eventgrid_subscription_meta m WHERE m.topic = eventgrid_subscriptions.topic AND m.name = eventgrid_subscriptions.name)`, name); err != nil {
		return false, err
	}
	if _, err := tx.Exec(`DELETE FROM eventgrid_topic_meta WHERE subscription_id = ? AND resource_group = ? AND name = ?`, sub, rg, name); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// UpsertEventGridSubscriptionMeta stores an event subscription and keeps the legacy delivery table in sync.
func (s *Store) UpsertEventGridSubscriptionMeta(m EventGridSubscriptionMeta) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if m.FilterJSON == "" {
		m.FilterJSON = "{}"
	}
	if m.EventDeliverySchema == "" {
		m.EventDeliverySchema = "EventGridSchema"
	}
	if m.LabelsJSON == "" {
		m.LabelsJSON = "[]"
	}
	if m.EndpointType == "" {
		m.EndpointType = "WebHook"
	}
	if m.ProvisioningState == "" {
		m.ProvisioningState = "Succeeded"
	}
	if m.CreatedAt == "" {
		m.CreatedAt = now
	}
	if m.UpdatedAt == "" {
		m.UpdatedAt = now
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`
INSERT INTO eventgrid_subscription_meta (
  source_scope, name, topic, subscription_id, resource_group, endpoint_type, destination_url,
  filter_json, event_delivery_schema, labels_json, retry_policy_json, expiration_time_utc,
  provisioning_state, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(source_scope, name) DO UPDATE SET
  topic=excluded.topic,
  subscription_id=excluded.subscription_id,
  resource_group=excluded.resource_group,
  endpoint_type=excluded.endpoint_type,
  destination_url=excluded.destination_url,
  filter_json=excluded.filter_json,
  event_delivery_schema=excluded.event_delivery_schema,
  labels_json=excluded.labels_json,
  retry_policy_json=excluded.retry_policy_json,
  expiration_time_utc=excluded.expiration_time_utc,
  provisioning_state=excluded.provisioning_state,
  updated_at=excluded.updated_at`,
		m.SourceScope, m.Name, m.Topic, m.SubscriptionID, m.ResourceGroup, m.EndpointType, m.DestinationURL,
		m.FilterJSON, m.EventDeliverySchema, m.LabelsJSON, m.RetryPolicyJSON, m.ExpirationTimeUTC,
		m.ProvisioningState, m.CreatedAt, m.UpdatedAt); err != nil {
		return err
	}
	if m.Topic != "" {
		if _, err := tx.Exec(`
INSERT INTO eventgrid_subscriptions (topic, name, destination_url, filter_json)
VALUES (?, ?, ?, ?)
ON CONFLICT(topic, name) DO UPDATE SET destination_url=excluded.destination_url, filter_json=excluded.filter_json`,
			m.Topic, m.Name, m.DestinationURL, m.FilterJSON); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanEventGridSubscription(scanner interface{ Scan(...any) error }) (EventGridSubscriptionMeta, error) {
	var m EventGridSubscriptionMeta
	err := scanner.Scan(&m.SourceScope, &m.Name, &m.Topic, &m.SubscriptionID, &m.ResourceGroup,
		&m.EndpointType, &m.DestinationURL, &m.FilterJSON, &m.EventDeliverySchema, &m.LabelsJSON,
		&m.RetryPolicyJSON, &m.ExpirationTimeUTC, &m.ProvisioningState, &m.CreatedAt, &m.UpdatedAt)
	return m, err
}

const eventGridSubMetaCols = `source_scope, name, topic, subscription_id, resource_group, endpoint_type,
 destination_url, filter_json, event_delivery_schema, labels_json, retry_policy_json,
 expiration_time_utc, provisioning_state, created_at, updated_at`

// GetEventGridSubscriptionMeta loads one event subscription at an exact source scope.
func (s *Store) GetEventGridSubscriptionMeta(sourceScope, name string) (EventGridSubscriptionMeta, bool, error) {
	row := s.db.QueryRow(`SELECT `+eventGridSubMetaCols+` FROM eventgrid_subscription_meta WHERE source_scope = ? AND name = ?`, sourceScope, name)
	m, err := scanEventGridSubscription(row)
	if err == sql.ErrNoRows {
		return EventGridSubscriptionMeta{}, false, nil
	}
	if err != nil {
		return EventGridSubscriptionMeta{}, false, err
	}
	return m, true, nil
}

// ListEventGridSubscriptionsBySource lists subscriptions at one exact source scope.
func (s *Store) ListEventGridSubscriptionsBySource(sourceScope string) ([]EventGridSubscriptionMeta, error) {
	rows, err := s.db.Query(`SELECT `+eventGridSubMetaCols+` FROM eventgrid_subscription_meta WHERE source_scope = ? ORDER BY name`, sourceScope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventGridSubscriptionMeta
	for rows.Next() {
		m, err := scanEventGridSubscription(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListEventGridSubscriptionsInResourceGroup lists RG-level subscriptions and subscriptions on topics in the RG.
func (s *Store) ListEventGridSubscriptionsInResourceGroup(sub, rg string) ([]EventGridSubscriptionMeta, error) {
	rows, err := s.db.Query(`SELECT `+eventGridSubMetaCols+` FROM eventgrid_subscription_meta
WHERE subscription_id = ? AND resource_group = ? ORDER BY source_scope, name`, sub, rg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventGridSubscriptionMeta
	for rows.Next() {
		m, err := scanEventGridSubscription(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListEventGridSubscriptionsInSubscription lists all subscriptions in a subscription.
func (s *Store) ListEventGridSubscriptionsInSubscription(sub string) ([]EventGridSubscriptionMeta, error) {
	rows, err := s.db.Query(`SELECT `+eventGridSubMetaCols+` FROM eventgrid_subscription_meta WHERE subscription_id = ? ORDER BY source_scope, name`, sub)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventGridSubscriptionMeta
	for rows.Next() {
		m, err := scanEventGridSubscription(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteEventGridSubscriptionMeta removes an event subscription from both the metadata and legacy delivery tables.
func (s *Store) DeleteEventGridSubscriptionMeta(sourceScope, name string) (bool, error) {
	m, ok, err := s.GetEventGridSubscriptionMeta(sourceScope, name)
	if err != nil {
		return false, err
	}
	if !ok {
		return false, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM eventgrid_subscription_meta WHERE source_scope = ? AND name = ?`, sourceScope, name); err != nil {
		return false, err
	}
	if m.Topic != "" {
		if _, err := tx.Exec(`DELETE FROM eventgrid_subscriptions WHERE topic = ? AND name = ? AND NOT EXISTS (
SELECT 1 FROM eventgrid_subscription_meta WHERE topic = ? AND name = ?)`, m.Topic, name, m.Topic, name); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// ListEventGridDeliverySubscriptions returns subscriptions that should receive events published to a topic.
// It includes metadata-backed subscriptions and legacy rows written directly by older tests/tools.
func (s *Store) ListEventGridDeliverySubscriptions(sub, rg, topic string) ([]EventGridSubscriptionMeta, error) {
	scope := "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.EventGrid/topics/" + topic
	metaRows, err := s.ListEventGridSubscriptionsBySource(scope)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(metaRows))
	out := make([]EventGridSubscriptionMeta, 0, len(metaRows))
	for _, m := range metaRows {
		seen[m.Name] = struct{}{}
		out = append(out, m)
	}
	legacy, err := s.ListEventGridSubscriptions(topic)
	if err != nil {
		return nil, err
	}
	for _, row := range legacy {
		if _, ok := seen[row.Name]; ok {
			continue
		}
		out = append(out, EventGridSubscriptionMeta{
			SourceScope:         scope,
			Name:                row.Name,
			Topic:               topic,
			SubscriptionID:      sub,
			ResourceGroup:       rg,
			EndpointType:        "WebHook",
			DestinationURL:      row.DestinationURL,
			FilterJSON:          row.FilterJSON,
			EventDeliverySchema: "EventGridSchema",
			LabelsJSON:          "[]",
			ProvisioningState:   "Succeeded",
		})
	}
	return out, nil
}
