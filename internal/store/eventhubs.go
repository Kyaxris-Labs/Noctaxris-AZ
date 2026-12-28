package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"strconv"
	"strings"
	"time"
)

// EventHubNamespaceKey is the durable data-plane key for hubs/messages/capture (ARM resource id).
func EventHubNamespaceKey(sub, rg, name string) string {
	return "/subscriptions/" + sub + "/resourceGroups/" + rg + "/providers/Microsoft.EventHub/namespaces/" + name
}

// EventHubsNamespaceRow is an ARM namespace coordinate plus stored properties.
type EventHubsNamespaceRow struct {
	SubscriptionID string
	ResourceGroup  string
	Name           string
	Location       string
	PropertiesJSON string
}

// UpsertEventHubsNamespace creates an Event Hubs namespace.
func (s *Store) UpsertEventHubsNamespace(sub, rg, name, location string) error {
	return s.UpsertEventHubsNamespaceWithProperties(sub, rg, name, location, "{}")
}

// UpsertEventHubsNamespaceWithProperties creates or updates an Event Hubs
// namespace and stores its ARM properties JSON (for example disableLocalAuth,
// retentionInDays, and sku).
func (s *Store) UpsertEventHubsNamespaceWithProperties(sub, rg, name, location, propertiesJSON string) error {
	if location == "" {
		location = "eastus"
	}
	propertiesJSON = strings.TrimSpace(propertiesJSON)
	if propertiesJSON == "" || !json.Valid([]byte(propertiesJSON)) {
		propertiesJSON = "{}"
	}
	_, err := s.db.Exec(`
INSERT INTO eventhubs_namespaces (subscription_id, resource_group, name, location, properties_json)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT(subscription_id, resource_group, name) DO UPDATE SET
  location=excluded.location,
  properties_json=excluded.properties_json`,
		sub, rg, name, location, propertiesJSON)
	return err
}

// ListEventHubsNamespacesByName lists all ARM namespaces with the given name.
func (s *Store) ListEventHubsNamespacesByName(name string) ([]EventHubsNamespaceRow, error) {
	rows, err := s.db.Query(`
SELECT subscription_id, resource_group, name, location, properties_json FROM eventhubs_namespaces
WHERE name = ? ORDER BY subscription_id, resource_group`, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventHubsNamespaceRow
	for rows.Next() {
		var row EventHubsNamespaceRow
		if err := rows.Scan(&row.SubscriptionID, &row.ResourceGroup, &row.Name, &row.Location, &row.PropertiesJSON); err != nil {
			return nil, err
		}
		if strings.TrimSpace(row.PropertiesJSON) == "" || !json.Valid([]byte(row.PropertiesJSON)) {
			row.PropertiesJSON = "{}"
		}
		out = append(out, row)
	}
	if out == nil {
		out = []EventHubsNamespaceRow{}
	}
	return out, rows.Err()
}

// ListEventHubsNamespaces lists namespaces, optionally filtered by subscription and resource group.
func (s *Store) ListEventHubsNamespaces(subID, rg string) ([]EventHubsNamespaceRow, error) {
	query := `SELECT subscription_id, resource_group, name, location, properties_json FROM eventhubs_namespaces`
	var args []any
	var where []string
	if subID != "" {
		where = append(where, "subscription_id = ?")
		args = append(args, subID)
	}
	if rg != "" {
		where = append(where, "lower(resource_group) = lower(?)")
		args = append(args, rg)
	}
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY name, subscription_id, resource_group"
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventHubsNamespaceRow
	for rows.Next() {
		var row EventHubsNamespaceRow
		if err := rows.Scan(&row.SubscriptionID, &row.ResourceGroup, &row.Name, &row.Location, &row.PropertiesJSON); err != nil {
			return nil, err
		}
		if strings.TrimSpace(row.PropertiesJSON) == "" || !json.Valid([]byte(row.PropertiesJSON)) {
			row.PropertiesJSON = "{}"
		}
		out = append(out, row)
	}
	if out == nil {
		out = []EventHubsNamespaceRow{}
	}
	return out, rows.Err()
}

// DeleteEventHubsNamespace removes a namespace and its hubs, messages, captures, consumer groups and rules.
func (s *Store) DeleteEventHubsNamespace(subID, rg, name string) error {
	key := EventHubNamespaceKey(subID, rg, name)
	for _, q := range []string{
		`DELETE FROM eventhubs_messages WHERE namespace = ? OR namespace = ?`,
		`DELETE FROM eventhubs_captured WHERE namespace = ? OR namespace = ?`,
		`DELETE FROM eventhubs_consumer_groups WHERE namespace = ? OR namespace = ?`,
		`DELETE FROM eventhubs_hubs WHERE namespace = ? OR namespace = ?`,
	} {
		if _, err := s.db.Exec(q, key, name); err != nil {
			return err
		}
	}
	if _, err := s.db.Exec(`DELETE FROM eventhubs_auth_rules WHERE namespace = ?`, name); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM eventhubs_namespaces WHERE subscription_id = ? AND resource_group = ? AND name = ?`, subID, rg, name)
	return err
}

// ListEventHubsNamespaceNames returns every distinct Event Hubs namespace name.
func (s *Store) ListEventHubsNamespaceNames() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT name FROM eventhubs_namespaces ORDER BY name`)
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

// GetEventHubsNamespaceByName loads ARM coordinates for a namespace name.
// When multiple resource groups share the name, returns the first row (prefer ListEventHubsNamespacesByName).
func (s *Store) GetEventHubsNamespaceByName(name string) (sub, rg, location string, ok bool, err error) {
	list, err := s.ListEventHubsNamespacesByName(name)
	if err != nil || len(list) == 0 {
		return "", "", "", false, err
	}
	return list[0].SubscriptionID, list[0].ResourceGroup, list[0].Location, true, nil
}

// GetEventHubsNamespace loads a namespace location.
func (s *Store) GetEventHubsNamespace(sub, rg, name string) (location string, ok bool, err error) {
	location, _, ok, err = s.GetEventHubsNamespaceWithProperties(sub, rg, name)
	return location, ok, err
}

// GetEventHubsNamespaceWithProperties loads a namespace location and stored
// ARM properties JSON.
func (s *Store) GetEventHubsNamespaceWithProperties(sub, rg, name string) (location, propertiesJSON string, ok bool, err error) {
	err = s.db.QueryRow(`
SELECT location, properties_json FROM eventhubs_namespaces
WHERE subscription_id = ? AND resource_group = ? AND name = ?`, sub, rg, name).Scan(&location, &propertiesJSON)
	if err == sql.ErrNoRows {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	if strings.TrimSpace(propertiesJSON) == "" || !json.Valid([]byte(propertiesJSON)) {
		propertiesJSON = "{}"
	}
	return location, propertiesJSON, true, nil
}

// EventHubsLocalAuthDisabled reports disableLocalAuth from stored namespace properties.
func EventHubsLocalAuthDisabled(propertiesJSON string) bool {
	if strings.TrimSpace(propertiesJSON) == "" {
		return false
	}
	var props map[string]any
	if err := json.Unmarshal([]byte(propertiesJSON), &props); err != nil {
		return false
	}
	switch v := props["disableLocalAuth"].(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "true")
	default:
		return false
	}
}

// DefaultEventHubConsumerGroup is the implicit consumer group on every hub.
const DefaultEventHubConsumerGroup = "$Default"

// EventHubInfo is a hub row with creation metadata.
type EventHubInfo struct {
	Namespace      string
	Name           string
	PartitionCount int
	CreatedAt      string
	PropertiesJSON string
}

// CreateEventHub creates a hub under a namespace key (prefer EventHubNamespaceKey).
func (s *Store) CreateEventHub(namespace, name string, partitions int) error {
	return s.CreateEventHubWithProperties(namespace, name, partitions, "{}")
}

// CreateEventHubWithProperties creates or updates a hub and ensures $Default exists.
func (s *Store) CreateEventHubWithProperties(namespace, name string, partitions int, propertiesJSON string) error {
	if partitions <= 0 {
		partitions = 2
	}
	propertiesJSON = strings.TrimSpace(propertiesJSON)
	if propertiesJSON == "" || !json.Valid([]byte(propertiesJSON)) {
		propertiesJSON = "{}"
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(`
INSERT INTO eventhubs_hubs (namespace, name, partition_count, created_at, properties_json) VALUES (?, ?, ?, ?, ?)
ON CONFLICT(namespace, name) DO UPDATE SET
  partition_count=excluded.partition_count,
  properties_json=excluded.properties_json`,
		namespace, name, partitions, now, propertiesJSON)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
INSERT OR IGNORE INTO eventhubs_consumer_groups (namespace, hub, name, created_at, updated_at, properties_json)
VALUES (?, ?, ?, ?, ?, '{}')`, namespace, name, DefaultEventHubConsumerGroup, now, now)
	return err
}

// GetEventHubInfo loads one hub.
func (s *Store) GetEventHubInfo(namespace, hub string) (EventHubInfo, bool, error) {
	var info EventHubInfo
	err := s.db.QueryRow(`
SELECT namespace, name, partition_count, created_at, properties_json
FROM eventhubs_hubs WHERE namespace = ? AND name = ?`, namespace, hub).
		Scan(&info.Namespace, &info.Name, &info.PartitionCount, &info.CreatedAt, &info.PropertiesJSON)
	if err == sql.ErrNoRows {
		return EventHubInfo{}, false, nil
	}
	if err != nil {
		return EventHubInfo{}, false, err
	}
	if info.PartitionCount <= 0 {
		info.PartitionCount = 2
	}
	if strings.TrimSpace(info.PropertiesJSON) == "" || !json.Valid([]byte(info.PropertiesJSON)) {
		info.PropertiesJSON = "{}"
	}
	return info, true, nil
}

// ListEventHubsInfo lists hubs in a namespace ordered by name.
func (s *Store) ListEventHubsInfo(namespace string) ([]EventHubInfo, error) {
	rows, err := s.db.Query(`
SELECT namespace, name, partition_count, created_at, properties_json
FROM eventhubs_hubs WHERE namespace = ? ORDER BY name`, namespace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventHubInfo
	for rows.Next() {
		var info EventHubInfo
		if err := rows.Scan(&info.Namespace, &info.Name, &info.PartitionCount, &info.CreatedAt, &info.PropertiesJSON); err != nil {
			return nil, err
		}
		if info.PartitionCount <= 0 {
			info.PartitionCount = 2
		}
		if strings.TrimSpace(info.PropertiesJSON) == "" || !json.Valid([]byte(info.PropertiesJSON)) {
			info.PropertiesJSON = "{}"
		}
		out = append(out, info)
	}
	return out, rows.Err()
}

// DeleteEventHub removes a hub, its messages, consumer groups and captures.
func (s *Store) DeleteEventHub(namespace, hub string) error {
	for _, q := range []string{
		`DELETE FROM eventhubs_messages WHERE namespace = ? AND hub = ?`,
		`DELETE FROM eventhubs_captured WHERE namespace = ? AND hub = ?`,
		`DELETE FROM eventhubs_consumer_groups WHERE namespace = ? AND hub = ?`,
		`DELETE FROM eventhubs_auth_rules WHERE namespace = ? AND entity = ?`,
	} {
		if _, err := s.db.Exec(q, namespace, hub); err != nil && !strings.Contains(q, "eventhubs_auth_rules") {
			return err
		}
	}
	_, err := s.db.Exec(`DELETE FROM eventhubs_hubs WHERE namespace = ? AND name = ?`, namespace, hub)
	return err
}

// EventHubConsumerGroupInfo is a consumer group row.
type EventHubConsumerGroupInfo struct {
	Namespace      string
	Hub            string
	Name           string
	CreatedAt      string
	UpdatedAt      string
	PropertiesJSON string
}

// CreateEventHubConsumerGroup creates a consumer group.
func (s *Store) CreateEventHubConsumerGroup(namespace, hub, name string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(`
INSERT INTO eventhubs_consumer_groups (namespace, hub, name, created_at, updated_at, properties_json)
VALUES (?, ?, ?, ?, ?, '{}')
ON CONFLICT(namespace, hub, name) DO UPDATE SET updated_at=excluded.updated_at`,
		namespace, hub, name, now, now)
	return err
}

// EventHubConsumerGroupExists reports whether a namespace/hub consumer group exists.
// $Default is always present for an existing hub.
func (s *Store) EventHubConsumerGroupExists(namespace, hub, name string) (bool, error) {
	if strings.EqualFold(strings.TrimSpace(name), DefaultEventHubConsumerGroup) {
		_, ok, err := s.GetEventHubInfo(namespace, hub)
		return ok, err
	}
	var one int
	err := s.db.QueryRow(`SELECT 1 FROM eventhubs_consumer_groups WHERE namespace = ? AND hub = ? AND name = ?`, namespace, hub, name).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// ListEventHubConsumerGroups lists consumer groups for a hub, always including $Default.
func (s *Store) ListEventHubConsumerGroups(namespace, hub string) ([]EventHubConsumerGroupInfo, error) {
	rows, err := s.db.Query(`
SELECT namespace, hub, name, created_at, updated_at, properties_json
FROM eventhubs_consumer_groups WHERE namespace = ? AND hub = ? ORDER BY name`, namespace, hub)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventHubConsumerGroupInfo
	hasDefault := false
	for rows.Next() {
		var cg EventHubConsumerGroupInfo
		if err := rows.Scan(&cg.Namespace, &cg.Hub, &cg.Name, &cg.CreatedAt, &cg.UpdatedAt, &cg.PropertiesJSON); err != nil {
			return nil, err
		}
		if strings.EqualFold(cg.Name, DefaultEventHubConsumerGroup) {
			cg.Name = DefaultEventHubConsumerGroup
			hasDefault = true
		}
		out = append(out, cg)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if !hasDefault {
		created := ""
		if info, ok, err := s.GetEventHubInfo(namespace, hub); err == nil && ok {
			created = info.CreatedAt
		}
		out = append([]EventHubConsumerGroupInfo{{
			Namespace: namespace, Hub: hub, Name: DefaultEventHubConsumerGroup,
			CreatedAt: created, UpdatedAt: created, PropertiesJSON: "{}",
		}}, out...)
	} else {
		// Keep $Default first for deterministic CLI output.
		for i := range out {
			if out[i].Name == DefaultEventHubConsumerGroup && i > 0 {
				d := out[i]
				copy(out[1:i+1], out[0:i])
				out[0] = d
				break
			}
		}
	}
	return out, nil
}

// DeleteEventHubConsumerGroup deletes a named consumer group.
func (s *Store) DeleteEventHubConsumerGroup(namespace, hub, name string) (bool, error) {
	if strings.EqualFold(strings.TrimSpace(name), DefaultEventHubConsumerGroup) {
		return false, fmt.Errorf("the $Default consumer group cannot be deleted")
	}
	res, err := s.db.Exec(`DELETE FROM eventhubs_consumer_groups WHERE namespace = ? AND hub = ? AND name = ?`, namespace, hub, name)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// EventHubEnqueueOptions controls one retained Event Hubs event insert.
type EventHubEnqueueOptions struct {
	Partition    string
	PartitionKey string
	Body         []byte
	RawMessage   []byte
}

// EventHubEnqueued describes the stored event identity.
type EventHubEnqueued struct {
	ID             int64
	SequenceNumber int64
	Offset         string
	PartitionID    string
	InsertedAt     string
}

func (s *Store) hubPartitionCount(tx *sql.Tx, namespace, hub string) int {
	count := 2
	var n int
	if err := tx.QueryRow(`SELECT partition_count FROM eventhubs_hubs WHERE namespace = ? AND name = ?`, namespace, hub).Scan(&n); err == nil && n > 0 {
		count = n
	}
	return count
}

func eventHubPartitionForKey(key string, partitions int) string {
	if partitions <= 0 {
		return "0"
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return strconv.Itoa(int(h.Sum32() % uint32(partitions)))
}

// EnqueueEventHubRaw appends an Event Hubs event with sequence/offset assignment.
// When Partition is empty, a partition key hashes deterministically; otherwise
// events are spread round-robin across partitions.
func (s *Store) EnqueueEventHubRaw(namespace, hub string, opts EventHubEnqueueOptions) (EventHubEnqueued, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return EventHubEnqueued{}, err
	}
	defer func() { _ = tx.Rollback() }()

	partitions := s.hubPartitionCount(tx, namespace, hub)
	partition := strings.TrimSpace(opts.Partition)
	switch {
	case partition != "":
		n, err := strconv.Atoi(partition)
		if err != nil || n < 0 || n >= partitions {
			return EventHubEnqueued{}, fmt.Errorf("partition %q is out of range for hub %q (%d partitions)", partition, hub, partitions)
		}
	case opts.PartitionKey != "":
		partition = eventHubPartitionForKey(opts.PartitionKey, partitions)
	default:
		var total int
		if err := tx.QueryRow(`SELECT COUNT(1) FROM eventhubs_messages WHERE namespace = ? AND hub = ?`, namespace, hub).Scan(&total); err != nil {
			return EventHubEnqueued{}, err
		}
		partition = strconv.Itoa(total % partitions)
	}
	var maxSeq int64 = -1
	if err := tx.QueryRow(`
SELECT COALESCE(MAX(sequence_number), -1) FROM eventhubs_messages
WHERE namespace = ? AND hub = ? AND partition_id = ?`, namespace, hub, partition).Scan(&maxSeq); err != nil {
		return EventHubEnqueued{}, err
	}
	seq := maxSeq + 1
	if seq < 0 {
		seq = 0
	}
	offset := strconv.FormatInt(seq, 10)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	body := opts.Body
	if body == nil {
		body = []byte{}
	}
	var raw any
	if len(opts.RawMessage) > 0 {
		raw = opts.RawMessage
	}
	res, err := tx.Exec(`
INSERT INTO eventhubs_messages (namespace, hub, partition_id, body, inserted_at, sequence_number, offset, raw_message)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, namespace, hub, partition, body, now, seq, offset, raw)
	if err != nil {
		return EventHubEnqueued{}, err
	}
	id, _ := res.LastInsertId()
	if _, err := tx.Exec(`
INSERT INTO eventhubs_captured (namespace, hub, partition_id, body, inserted_at)
VALUES (?, ?, ?, ?, ?)`, namespace, hub, partition, body, now); err != nil {
		return EventHubEnqueued{}, err
	}
	if err := tx.Commit(); err != nil {
		return EventHubEnqueued{}, err
	}
	return EventHubEnqueued{ID: id, SequenceNumber: seq, Offset: offset, PartitionID: partition, InsertedAt: now}, nil
}

// EnqueueEventHub appends an Event Hubs message and a capture copy (legacy seed helper).
func (s *Store) EnqueueEventHub(namespace, hub, partition string, body []byte) error {
	if strings.TrimSpace(partition) == "" {
		partition = "0"
	}
	_, err := s.EnqueueEventHubRaw(namespace, hub, EventHubEnqueueOptions{Partition: partition, Body: body})
	return err
}

// EventHubMessage is a retained Event Hubs stream message.
type EventHubMessage struct {
	ID          int64
	PartitionID string
	Body        []byte
	InsertedAt  string
}

// ListEventHubMessages lists retained messages for a hub without dequeuing.
// An empty partition returns messages for every partition.
func (s *Store) ListEventHubMessages(namespace, hub, partition string) ([]EventHubMessage, error) {
	return s.ListEventHubMessagesForNamespaces([]string{namespace}, hub, partition)
}

// ListEventHubMessagesForNamespaces lists retained messages for any authorized
// namespace key without removing them.
func (s *Store) ListEventHubMessagesForNamespaces(namespaces []string, hub, partition string) ([]EventHubMessage, error) {
	namespaces = trimNonEmpty(namespaces)
	if len(namespaces) == 0 {
		return []EventHubMessage{}, nil
	}
	args := make([]any, 0, len(namespaces)+2)
	placeholders := make([]string, 0, len(namespaces))
	for _, ns := range namespaces {
		placeholders = append(placeholders, "?")
		args = append(args, ns)
	}
	args = append(args, hub)
	q := `
SELECT id, partition_id, body, inserted_at FROM eventhubs_messages
WHERE namespace IN (` + strings.Join(placeholders, ",") + `) AND hub = ?`
	if partition != "" {
		q += ` AND partition_id = ?`
		args = append(args, partition)
	}
	q += ` ORDER BY id ASC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventHubMessage
	for rows.Next() {
		var msg EventHubMessage
		if err := rows.Scan(&msg.ID, &msg.PartitionID, &msg.Body, &msg.InsertedAt); err != nil {
			return nil, err
		}
		out = append(out, msg)
	}
	if out == nil {
		out = []EventHubMessage{}
	}
	return out, rows.Err()
}

// EventHubStoredMessage is an AMQP-visible retained event.
type EventHubStoredMessage struct {
	ID             int64
	PartitionID    string
	SequenceNumber int64
	Offset         string
	Body           []byte
	RawMessage     []byte
	InsertedAt     string
	InsertedTime   time.Time
}

func parseEventHubTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// ListEventHubStoredMessages loads retained messages for a partition with
// sequence_number > afterSeq ordered by sequence number.
func (s *Store) ListEventHubStoredMessages(namespace, hub, partition string, afterSeq int64, limit int) ([]EventHubStoredMessage, error) {
	q := `
SELECT id, partition_id, sequence_number, offset, body, raw_message, inserted_at
FROM eventhubs_messages WHERE namespace = ? AND hub = ?`
	args := []any{namespace, hub}
	if partition != "" {
		q += ` AND partition_id = ?`
		args = append(args, partition)
	}
	q += ` AND sequence_number > ? ORDER BY sequence_number ASC, id ASC`
	args = append(args, afterSeq)
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventHubStoredMessage
	for rows.Next() {
		var msg EventHubStoredMessage
		var raw []byte
		if err := rows.Scan(&msg.ID, &msg.PartitionID, &msg.SequenceNumber, &msg.Offset, &msg.Body, &raw, &msg.InsertedAt); err != nil {
			return nil, err
		}
		if len(raw) > 0 {
			msg.RawMessage = append([]byte(nil), raw...)
		}
		msg.InsertedTime = parseEventHubTime(msg.InsertedAt)
		out = append(out, msg)
	}
	return out, rows.Err()
}

// EventHubPartitionStats summarizes one partition.
type EventHubPartitionStats struct {
	BeginningSequenceNumber int64
	LastSequenceNumber      int64
	Count                   int64
	Empty                   bool
	LastEnqueuedOffset      string
	LastEnqueuedTime        time.Time
}

// EventHubPartitionStats returns sequence/offset/time statistics for a partition.
func (s *Store) EventHubPartitionStats(namespace, hub, partition string) (EventHubPartitionStats, error) {
	var stats EventHubPartitionStats
	var minSeq, maxSeq sql.NullInt64
	if err := s.db.QueryRow(`
SELECT MIN(sequence_number), MAX(sequence_number), COUNT(1)
FROM eventhubs_messages WHERE namespace = ? AND hub = ? AND partition_id = ?`,
		namespace, hub, partition).Scan(&minSeq, &maxSeq, &stats.Count); err != nil {
		return stats, err
	}
	if !minSeq.Valid || !maxSeq.Valid || stats.Count == 0 {
		stats.Empty = true
		return stats, nil
	}
	stats.BeginningSequenceNumber = minSeq.Int64
	stats.LastSequenceNumber = maxSeq.Int64
	stats.LastEnqueuedOffset = strconv.FormatInt(maxSeq.Int64, 10)
	var inserted string
	err := s.db.QueryRow(`
SELECT inserted_at FROM eventhubs_messages
WHERE namespace = ? AND hub = ? AND partition_id = ?
ORDER BY sequence_number DESC, id DESC LIMIT 1`, namespace, hub, partition).Scan(&inserted)
	if err != nil && err != sql.ErrNoRows {
		return stats, err
	}
	stats.LastEnqueuedTime = parseEventHubTime(inserted)
	return stats, nil
}

// EventHubMessageCount returns the total retained message count for a hub.
func (s *Store) EventHubMessageCount(namespace, hub string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM eventhubs_messages WHERE namespace = ? AND hub = ?`, namespace, hub).Scan(&n)
	return n, err
}

// EventHubMaxSequence returns the highest sequence number in a partition, or -1 when empty.
func (s *Store) EventHubMaxSequence(namespace, hub, partition string) (int64, error) {
	var maxSeq int64
	if err := s.db.QueryRow(`
SELECT COALESCE(MAX(sequence_number), -1) FROM eventhubs_messages
WHERE namespace = ? AND hub = ? AND partition_id = ?`, namespace, hub, partition).Scan(&maxSeq); err != nil {
		return -1, err
	}
	return maxSeq, nil
}

// EventHubStartCursorForTime returns the cursor (last skipped sequence) for an
// enqueued-time filter. inclusive selects enqueued >= t; otherwise enqueued > t.
func (s *Store) EventHubStartCursorForTime(namespace, hub, partition string, tMs int64, inclusive bool) (int64, error) {
	rows, err := s.db.Query(`
SELECT sequence_number, inserted_at FROM eventhubs_messages
WHERE namespace = ? AND hub = ? AND partition_id = ?
ORDER BY sequence_number ASC, id ASC`, namespace, hub, partition)
	if err != nil {
		return -1, err
	}
	defer rows.Close()
	cursor := int64(-1)
	for rows.Next() {
		var seq int64
		var inserted string
		if err := rows.Scan(&seq, &inserted); err != nil {
			return -1, err
		}
		t := parseEventHubTime(inserted)
		ms := t.UnixMilli()
		if t.IsZero() {
			ms = 0
		}
		qualifies := ms > tMs
		if inclusive {
			qualifies = ms >= tMs
		}
		if qualifies {
			continue
		}
		cursor = seq
	}
	return cursor, rows.Err()
}

// EventHubCapturedEvent is a captured Event Hubs payload.
type EventHubCapturedEvent struct {
	ID          int64
	PartitionID string
	Body        []byte
	InsertedAt  string
}

// ListEventHubCaptured lists captured events without dequeuing live messages.
func (s *Store) ListEventHubCaptured(namespace, hub string) ([]EventHubCapturedEvent, error) {
	return s.ListEventHubCapturedForNamespaces([]string{namespace}, hub)
}

// ListEventHubCapturedForNamespaces lists captured events for any of the namespace keys.
func (s *Store) ListEventHubCapturedForNamespaces(namespaces []string, hub string) ([]EventHubCapturedEvent, error) {
	namespaces = trimNonEmpty(namespaces)
	if len(namespaces) == 0 {
		return []EventHubCapturedEvent{}, nil
	}
	args := make([]any, 0, len(namespaces)+1)
	placeholders := make([]string, 0, len(namespaces))
	for _, ns := range namespaces {
		placeholders = append(placeholders, "?")
		args = append(args, ns)
	}
	args = append(args, hub)
	q := `
SELECT id, partition_id, body, inserted_at FROM eventhubs_captured
WHERE namespace IN (` + strings.Join(placeholders, ",") + `) AND hub = ? ORDER BY id ASC`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EventHubCapturedEvent
	for rows.Next() {
		var ev EventHubCapturedEvent
		if err := rows.Scan(&ev.ID, &ev.PartitionID, &ev.Body, &ev.InsertedAt); err != nil {
			return nil, err
		}
		out = append(out, ev)
	}
	if out == nil {
		out = []EventHubCapturedEvent{}
	}
	return out, rows.Err()
}

// GetEventHubCaptured loads one captured event.
func (s *Store) GetEventHubCaptured(namespace, hub string, id int64) (EventHubCapturedEvent, bool, error) {
	return s.GetEventHubCapturedForNamespaces([]string{namespace}, hub, id)
}

// GetEventHubCapturedForNamespaces loads one captured event under any authorized namespace key.
func (s *Store) GetEventHubCapturedForNamespaces(namespaces []string, hub string, id int64) (EventHubCapturedEvent, bool, error) {
	namespaces = trimNonEmpty(namespaces)
	if len(namespaces) == 0 {
		return EventHubCapturedEvent{}, false, nil
	}
	args := make([]any, 0, len(namespaces)+2)
	placeholders := make([]string, 0, len(namespaces))
	for _, ns := range namespaces {
		placeholders = append(placeholders, "?")
		args = append(args, ns)
	}
	args = append(args, hub, id)
	var ev EventHubCapturedEvent
	err := s.db.QueryRow(`
SELECT id, partition_id, body, inserted_at FROM eventhubs_captured
WHERE namespace IN (`+strings.Join(placeholders, ",")+`) AND hub = ? AND id = ?`, args...).
		Scan(&ev.ID, &ev.PartitionID, &ev.Body, &ev.InsertedAt)
	if err == sql.ErrNoRows {
		return EventHubCapturedEvent{}, false, nil
	}
	if err != nil {
		return EventHubCapturedEvent{}, false, err
	}
	return ev, true, nil
}

// DequeueEventHub dequeues the oldest Event Hubs message (legacy store helper).
func (s *Store) DequeueEventHub(namespace, hub, partition string) ([]byte, bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()
	var id int64
	var body []byte
	if partition != "" {
		err = tx.QueryRow(`
SELECT id, body FROM eventhubs_messages
WHERE namespace = ? AND hub = ? AND partition_id = ?
ORDER BY id ASC LIMIT 1`, namespace, hub, partition).Scan(&id, &body)
	} else {
		err = tx.QueryRow(`
SELECT id, body FROM eventhubs_messages
WHERE namespace = ? AND hub = ?
ORDER BY id ASC LIMIT 1`, namespace, hub).Scan(&id, &body)
	}
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.Exec(`DELETE FROM eventhubs_messages WHERE id = ?`, id); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return body, true, nil
}

func (s *Store) backfillEventHubMessageSequences() {
	rows, err := s.db.Query(`
SELECT id, namespace, hub, partition_id FROM eventhubs_messages ORDER BY id ASC`)
	if err != nil {
		return
	}
	type row struct {
		id        int64
		namespace string
		hub       string
		partition string
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.namespace, &r.hub, &r.partition); err == nil {
			all = append(all, r)
		}
	}
	_ = rows.Close()
	tx, err := s.db.Begin()
	if err != nil {
		return
	}
	defer func() { _ = tx.Rollback() }()
	next := map[string]int64{}
	for _, r := range all {
		key := r.namespace + "\x00" + r.hub + "\x00" + r.partition
		seq := next[key]
		next[key] = seq + 1
		_, _ = tx.Exec(`UPDATE eventhubs_messages SET sequence_number = ?, offset = ? WHERE id = ?`,
			seq, strconv.FormatInt(seq, 10), r.id)
	}
	_ = tx.Commit()
}

// ---------------------------------------------------------------------------
// Event Hubs authorization rules
// ---------------------------------------------------------------------------

// EHAuthRule is one Event Hubs namespace or hub authorization rule.
type EHAuthRule = SBAuthRule

// RootEHAuthRuleName is the implicit namespace root policy name.
const RootEHAuthRuleName = RootSBAuthRuleName

func (s *Store) ensureEHRootRule(namespace string) error {
	var one int
	err := s.db.QueryRow(`SELECT 1 FROM eventhubs_auth_rules WHERE namespace = ? AND entity = '' AND name = ?`, namespace, RootEHAuthRuleName).Scan(&one)
	if err == nil {
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	if err := s.db.QueryRow(`SELECT 1 FROM eventhubs_namespaces WHERE name = ? LIMIT 1`, namespace).Scan(&one); err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("event hubs namespace %q not found", namespace)
		}
		return err
	}
	primary, err := newSBRandomKey()
	if err != nil {
		return err
	}
	secondary, err := newSBRandomKey()
	if err != nil {
		return err
	}
	sealedPrimary, err := Seal(s.master, []byte(primary))
	if err != nil {
		return err
	}
	sealedSecondary, err := Seal(s.master, []byte(secondary))
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
INSERT OR IGNORE INTO eventhubs_auth_rules (namespace, entity, name, rights, primary_key_sealed, secondary_key_sealed)
VALUES (?, '', ?, ?, ?, ?)`, namespace, RootEHAuthRuleName, CanonicalSBRights([]string{"Manage", "Send", "Listen"}), sealedPrimary, sealedSecondary)
	return err
}

func (s *Store) getEHRule(namespace, entity, name string) (EHAuthRule, bool, error) {
	var rule EHAuthRule
	var rights string
	var sealedPrimary, sealedSecondary []byte
	err := s.db.QueryRow(`
SELECT namespace, entity, name, rights, primary_key_sealed, secondary_key_sealed
FROM eventhubs_auth_rules WHERE namespace = ? AND entity = ? AND name = ?`, namespace, entity, name).
		Scan(&rule.Namespace, &rule.Entity, &rule.Name, &rights, &sealedPrimary, &sealedSecondary)
	if err == sql.ErrNoRows {
		return EHAuthRule{}, false, nil
	}
	if err != nil {
		return EHAuthRule{}, false, err
	}
	rule.Rights = CanonicalSBRights([]string{rights})
	primary, err := Unseal(s.master, sealedPrimary)
	if err != nil {
		return EHAuthRule{}, false, err
	}
	secondary, err := Unseal(s.master, sealedSecondary)
	if err != nil {
		return EHAuthRule{}, false, err
	}
	rule.Keys = SBAuthKeys{PrimaryKey: string(primary), SecondaryKey: string(secondary)}
	return rule, true, nil
}

func (s *Store) listEHRules(namespace, entity string) ([]EHAuthRule, error) {
	rows, err := s.db.Query(`
SELECT namespace, entity, name, rights, primary_key_sealed, secondary_key_sealed
FROM eventhubs_auth_rules WHERE namespace = ? AND entity = ? ORDER BY name`, namespace, entity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []EHAuthRule
	for rows.Next() {
		var rule EHAuthRule
		var rights string
		var sealedPrimary, sealedSecondary []byte
		if err := rows.Scan(&rule.Namespace, &rule.Entity, &rule.Name, &rights, &sealedPrimary, &sealedSecondary); err != nil {
			return nil, err
		}
		rule.Rights = CanonicalSBRights([]string{rights})
		primary, err := Unseal(s.master, sealedPrimary)
		if err != nil {
			return nil, err
		}
		secondary, err := Unseal(s.master, sealedSecondary)
		if err != nil {
			return nil, err
		}
		rule.Keys = SBAuthKeys{PrimaryKey: string(primary), SecondaryKey: string(secondary)}
		out = append(out, rule)
	}
	return out, rows.Err()
}

func (s *Store) upsertEHRule(namespace, entity, name string, rights []string) (EHAuthRule, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return EHAuthRule{}, fmt.Errorf("authorization rule name is required")
	}
	canon := CanonicalSBRights(rights)
	if canon == "" {
		return EHAuthRule{}, fmt.Errorf("authorization rule rights are required")
	}
	existing, ok, err := s.getEHRule(namespace, entity, name)
	if err != nil {
		return EHAuthRule{}, err
	}
	if ok {
		_, err = s.db.Exec(`
UPDATE eventhubs_auth_rules SET rights = ? WHERE namespace = ? AND entity = ? AND name = ?`,
			canon, namespace, entity, name)
		if err != nil {
			return EHAuthRule{}, err
		}
		existing.Rights = canon
		return existing, nil
	}
	primary, err := newSBRandomKey()
	if err != nil {
		return EHAuthRule{}, err
	}
	secondary, err := newSBRandomKey()
	if err != nil {
		return EHAuthRule{}, err
	}
	sealedPrimary, err := Seal(s.master, []byte(primary))
	if err != nil {
		return EHAuthRule{}, err
	}
	sealedSecondary, err := Seal(s.master, []byte(secondary))
	if err != nil {
		return EHAuthRule{}, err
	}
	_, err = s.db.Exec(`
INSERT INTO eventhubs_auth_rules (namespace, entity, name, rights, primary_key_sealed, secondary_key_sealed)
VALUES (?, ?, ?, ?, ?, ?)`, namespace, entity, name, canon, sealedPrimary, sealedSecondary)
	if err != nil {
		return EHAuthRule{}, err
	}
	return EHAuthRule{Namespace: namespace, Entity: entity, Name: name, Rights: canon,
		Keys: SBAuthKeys{PrimaryKey: primary, SecondaryKey: secondary}}, nil
}

func (s *Store) regenerateEHRuleKey(namespace, entity, name, keyType string) (EHAuthRule, error) {
	rule, ok, err := s.getEHRule(namespace, entity, name)
	if err != nil {
		return EHAuthRule{}, err
	}
	if !ok {
		return EHAuthRule{}, sql.ErrNoRows
	}
	newKey, err := newSBRandomKey()
	if err != nil {
		return EHAuthRule{}, err
	}
	switch strings.ToLower(strings.TrimSpace(keyType)) {
	case "primarykey", "primary":
		rule.Keys.PrimaryKey = newKey
	case "secondarykey", "secondary":
		rule.Keys.SecondaryKey = newKey
	default:
		return EHAuthRule{}, fmt.Errorf("invalid key type %q", keyType)
	}
	sealedPrimary, err := Seal(s.master, []byte(rule.Keys.PrimaryKey))
	if err != nil {
		return EHAuthRule{}, err
	}
	sealedSecondary, err := Seal(s.master, []byte(rule.Keys.SecondaryKey))
	if err != nil {
		return EHAuthRule{}, err
	}
	_, err = s.db.Exec(`
UPDATE eventhubs_auth_rules SET primary_key_sealed = ?, secondary_key_sealed = ?
WHERE namespace = ? AND entity = ? AND name = ?`, sealedPrimary, sealedSecondary, namespace, entity, name)
	if err != nil {
		return EHAuthRule{}, err
	}
	return rule, nil
}

// ListEHNamespaceAuthRules lists namespace-level rules including RootManageSharedAccessKey.
func (s *Store) ListEHNamespaceAuthRules(namespace string) ([]EHAuthRule, error) {
	if err := s.ensureEHRootRule(namespace); err != nil {
		return nil, err
	}
	return s.listEHRules(namespace, "")
}

// GetEHNamespaceAuthRule loads one namespace-level rule with keys.
func (s *Store) GetEHNamespaceAuthRule(namespace, name string) (EHAuthRule, bool, error) {
	if err := s.ensureEHRootRule(namespace); err != nil {
		return EHAuthRule{}, false, err
	}
	return s.getEHRule(namespace, "", name)
}

// UpsertEHNamespaceAuthRule creates or updates a namespace-level rule.
func (s *Store) UpsertEHNamespaceAuthRule(namespace, name string, rights []string) (EHAuthRule, error) {
	if err := s.ensureEHRootRule(namespace); err != nil {
		return EHAuthRule{}, err
	}
	return s.upsertEHRule(namespace, "", name, rights)
}

// DeleteEHNamespaceAuthRule removes a namespace-level rule.
func (s *Store) DeleteEHNamespaceAuthRule(namespace, name string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM eventhubs_auth_rules WHERE namespace = ? AND entity = '' AND name = ?`, namespace, name)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RegenerateEHNamespaceAuthRuleKey rotates one key of a namespace rule.
func (s *Store) RegenerateEHNamespaceAuthRuleKey(namespace, name, keyType string) (EHAuthRule, error) {
	if err := s.ensureEHRootRule(namespace); err != nil {
		return EHAuthRule{}, err
	}
	return s.regenerateEHRuleKey(namespace, "", name, keyType)
}

// ListEHHubAuthRules lists hub-level rules.
func (s *Store) ListEHHubAuthRules(namespace, hub string) ([]EHAuthRule, error) {
	return s.listEHRules(namespace, hub)
}

// GetEHHubAuthRule loads one hub-level rule with keys.
func (s *Store) GetEHHubAuthRule(namespace, hub, name string) (EHAuthRule, bool, error) {
	return s.getEHRule(namespace, hub, name)
}

// UpsertEHHubAuthRule creates or updates a hub-level rule.
func (s *Store) UpsertEHHubAuthRule(namespace, hub, name string, rights []string) (EHAuthRule, error) {
	return s.upsertEHRule(namespace, hub, name, rights)
}

// DeleteEHHubAuthRule removes a hub-level rule.
func (s *Store) DeleteEHHubAuthRule(namespace, hub, name string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM eventhubs_auth_rules WHERE namespace = ? AND entity = ? AND name = ?`, namespace, hub, name)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RegenerateEHHubAuthRuleKey rotates one key of a hub rule.
func (s *Store) RegenerateEHHubAuthRuleKey(namespace, hub, name, keyType string) (EHAuthRule, error) {
	return s.regenerateEHRuleKey(namespace, hub, name, keyType)
}

func trimNonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
