package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
)

// EnqueueSBWithMeta appends a Service Bus message with session / dead-letter flags.
func (s *Store) EnqueueSBWithMeta(namespace, queue string, body []byte, sessionID string, deadLetter bool) error {
	_, err := s.EnqueueSBRaw(namespace, queue, SBEnqueueOptions{
		Body:       body,
		SessionID:  sessionID,
		DeadLetter: deadLetter,
	})
	return err
}

// DequeueSBWithMeta dequeues matching session / dead-letter filters.
func (s *Store) DequeueSBWithMeta(namespace, queue, sessionID string, deadLetter bool) (body []byte, ok bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()
	dl := 0
	if deadLetter {
		dl = 1
	}
	var id int64
	if sessionID != "" {
		err = tx.QueryRow(`
SELECT id, body FROM servicebus_messages
WHERE namespace = ? AND queue = ? AND dead_letter = ? AND session_id = ? AND state = 'active'
ORDER BY sequence_number ASC LIMIT 1`, namespace, queue, dl, sessionID).Scan(&id, &body)
	} else {
		err = tx.QueryRow(`
SELECT id, body FROM servicebus_messages
WHERE namespace = ? AND queue = ? AND dead_letter = ? AND state = 'active'
ORDER BY sequence_number ASC LIMIT 1`, namespace, queue, dl).Scan(&id, &body)
	}
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.Exec(`DELETE FROM servicebus_messages WHERE id = ?`, id); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return body, true, nil
}

// ServiceBusQueueExists reports whether a queue exists in a Service Bus namespace.
func (s *Store) ServiceBusQueueExists(namespace, queue string) (bool, error) {
	var one int
	err := s.db.QueryRow(`
SELECT 1 FROM servicebus_queues WHERE namespace = ? AND name = ?`, namespace, queue).Scan(&one)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// UpsertServiceBusQueue creates or updates a queue with opaque properties JSON.
func (s *Store) UpsertServiceBusQueue(namespace, name, propsJSON string) error {
	if strings.TrimSpace(propsJSON) == "" {
		propsJSON = "{}"
	}
	_, err := s.db.Exec(`
INSERT INTO servicebus_queues (namespace, name, properties_json) VALUES (?, ?, ?)
ON CONFLICT(namespace, name) DO UPDATE SET properties_json = excluded.properties_json`, namespace, name, propsJSON)
	return err
}

// GetServiceBusQueue returns a queue's properties JSON.
func (s *Store) GetServiceBusQueue(namespace, name string) (propsJSON string, ok bool, err error) {
	err = s.db.QueryRow(`SELECT properties_json FROM servicebus_queues WHERE namespace = ? AND name = ?`, namespace, name).Scan(&propsJSON)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return propsJSON, true, nil
}

// SBQueueInfo is a queue row for ARM list/show.
type SBQueueInfo struct {
	Namespace      string
	Name           string
	PropertiesJSON string
}

// ListServiceBusQueues lists queues in a namespace.
func (s *Store) ListServiceBusQueues(namespace string) ([]SBQueueInfo, error) {
	rows, err := s.db.Query(`SELECT namespace, name, properties_json FROM servicebus_queues WHERE namespace = ? ORDER BY name`, namespace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SBQueueInfo
	for rows.Next() {
		var q SBQueueInfo
		if err := rows.Scan(&q.Namespace, &q.Name, &q.PropertiesJSON); err != nil {
			return nil, err
		}
		out = append(out, q)
	}
	return out, rows.Err()
}

// DeleteServiceBusQueue deletes a queue, its messages, and its sequence counter.
func (s *Store) DeleteServiceBusQueue(namespace, name string) error {
	if _, err := s.db.Exec(`DELETE FROM servicebus_messages WHERE namespace = ? AND queue = ?`, namespace, name); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM servicebus_entity_sequences WHERE namespace = ? AND queue = ?`, namespace, name); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM servicebus_auth_rules WHERE namespace = ? AND entity = ?`, namespace, name); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM servicebus_queues WHERE namespace = ? AND name = ?`, namespace, name)
	return err
}

// SBNamespaceInfo is a namespace row for ARM list/show.
type SBNamespaceInfo struct {
	SubscriptionID string
	ResourceGroup  string
	Name           string
	Location       string
}

// ListServiceBusNamespaces lists namespaces, optionally filtered by subscription and resource group.
func (s *Store) ListServiceBusNamespaces(subID, rg string) ([]SBNamespaceInfo, error) {
	query := `SELECT subscription_id, resource_group, name, location FROM servicebus_namespaces`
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
	query += " ORDER BY name"
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SBNamespaceInfo
	for rows.Next() {
		var n SBNamespaceInfo
		if err := rows.Scan(&n.SubscriptionID, &n.ResourceGroup, &n.Name, &n.Location); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// DeleteServiceBusNamespace removes a namespace, queues, topics, messages, and rules.
func (s *Store) DeleteServiceBusNamespace(subID, rg, name string) error {
	if _, err := s.db.Exec(`DELETE FROM servicebus_messages WHERE namespace = ?`, name); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM servicebus_entity_sequences WHERE namespace = ?`, name); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM servicebus_topic_messages WHERE namespace = ?`, name); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM servicebus_subscriptions WHERE namespace = ?`, name); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM servicebus_topics WHERE namespace = ?`, name); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM servicebus_queues WHERE namespace = ?`, name); err != nil {
		return err
	}
	if _, err := s.db.Exec(`DELETE FROM servicebus_auth_rules WHERE namespace = ?`, name); err != nil {
		return err
	}
	_, err := s.db.Exec(`DELETE FROM servicebus_namespaces WHERE subscription_id = ? AND resource_group = ? AND name = ?`, subID, rg, name)
	return err
}

// ListServiceBusNamespaceNames returns every namespace name in the store.
func (s *Store) ListServiceBusNamespaceNames() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT name FROM servicebus_namespaces ORDER BY name`)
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

// ---------------------------------------------------------------------------
// Authorization rules
// ---------------------------------------------------------------------------

// SBAuthKeys holds the paired keys of a Service Bus authorization rule.
type SBAuthKeys struct {
	PrimaryKey   string
	SecondaryKey string
}

// SBAuthRule is one namespace or entity authorization rule.
type SBAuthRule struct {
	Namespace string
	Entity    string // "" for namespace-level rules
	Name      string
	Rights    string
	Keys      SBAuthKeys
}

// RootSBAuthRuleName is the implicit namespace root policy name.
const RootSBAuthRuleName = "RootManageSharedAccessKey"

// CanonicalSBRights normalizes a rights list to the Azure order.
func CanonicalSBRights(rights []string) string {
	seen := map[string]bool{}
	var out []string
	for _, raw := range rights {
		for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == ';' }) {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			canon := strings.ToLower(part)
			var v string
			switch canon {
			case "listen":
				v = "Listen"
			case "send":
				v = "Send"
			case "manage":
				v = "Manage"
			default:
				v = part
			}
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return sbRightRank(out[i]) < sbRightRank(out[j]) })
	return strings.Join(out, ",")
}

func sbRightRank(v string) int {
	switch strings.ToLower(v) {
	case "manage":
		return 0
	case "send":
		return 1
	case "listen":
		return 2
	default:
		return 3
	}
}

// SBRightsList splits a stored rights string.
func SBRightsList(rights string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(rights, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// HasSBSend reports whether rights grant Send (Manage implies Send and Listen).
func (r SBAuthRule) HasRight(required string) bool {
	for _, part := range SBRightsList(r.Rights) {
		p := strings.ToLower(strings.TrimSpace(part))
		switch strings.ToLower(required) {
		case "send":
			if p == "send" || p == "manage" {
				return true
			}
		case "listen":
			if p == "listen" || p == "manage" {
				return true
			}
		case "manage":
			if p == "manage" {
				return true
			}
		}
	}
	return false
}

func newSBRandomKey() (string, error) {
	raw := make([]byte, 64)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

func (s *Store) sealSBKey(plain string) ([]byte, error) {
	return Seal(s.master, []byte(plain))
}

func (s *Store) unsealSBBlob(sealed []byte) (string, error) {
	plain, err := Unseal(s.master, sealed)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// ensureSBRootRule creates the implicit RootManageSharedAccessKey row for a namespace.
func (s *Store) ensureSBRootRule(namespace string) error {
	var one int
	err := s.db.QueryRow(`SELECT 1 FROM servicebus_auth_rules WHERE namespace = ? AND entity = '' AND name = ?`, namespace, RootSBAuthRuleName).Scan(&one)
	if err == nil {
		return nil
	}
	if err != sql.ErrNoRows {
		return err
	}
	var sealedPrimary []byte
	err = s.db.QueryRow(`SELECT sas_key_sealed FROM servicebus_namespaces WHERE name = ? LIMIT 1`, namespace).Scan(&sealedPrimary)
	if err != nil {
		if err == sql.ErrNoRows {
			return fmt.Errorf("service bus namespace %q not found", namespace)
		}
		return err
	}
	secondary, err := newSBRandomKey()
	if err != nil {
		return err
	}
	sealedSecondary, err := s.sealSBKey(secondary)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
INSERT OR IGNORE INTO servicebus_auth_rules (namespace, entity, name, rights, primary_key_sealed, secondary_key_sealed)
VALUES (?, '', ?, ?, ?, ?)`, namespace, RootSBAuthRuleName, CanonicalSBRights([]string{"Manage", "Send", "Listen"}), sealedPrimary, sealedSecondary)
	return err
}

func (s *Store) getSBRule(namespace, entity, name string) (SBAuthRule, bool, error) {
	var rule SBAuthRule
	var rights string
	var sealedPrimary, sealedSecondary []byte
	err := s.db.QueryRow(`
SELECT namespace, entity, name, rights, primary_key_sealed, secondary_key_sealed
FROM servicebus_auth_rules WHERE namespace = ? AND entity = ? AND name = ?`, namespace, entity, name).
		Scan(&rule.Namespace, &rule.Entity, &rule.Name, &rights, &sealedPrimary, &sealedSecondary)
	if err == sql.ErrNoRows {
		return SBAuthRule{}, false, nil
	}
	if err != nil {
		return SBAuthRule{}, false, err
	}
	rule.Rights = CanonicalSBRights([]string{rights})
	primary, err := s.unsealSBBlob(sealedPrimary)
	if err != nil {
		return SBAuthRule{}, false, err
	}
	secondary, err := s.unsealSBBlob(sealedSecondary)
	if err != nil {
		return SBAuthRule{}, false, err
	}
	rule.Keys = SBAuthKeys{PrimaryKey: primary, SecondaryKey: secondary}
	return rule, true, nil
}

func (s *Store) listSBRules(namespace, entity string) ([]SBAuthRule, error) {
	rows, err := s.db.Query(`
SELECT namespace, entity, name, rights, primary_key_sealed, secondary_key_sealed
FROM servicebus_auth_rules WHERE namespace = ? AND entity = ? ORDER BY name`, namespace, entity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SBAuthRule
	for rows.Next() {
		var rule SBAuthRule
		var rights string
		var sealedPrimary, sealedSecondary []byte
		if err := rows.Scan(&rule.Namespace, &rule.Entity, &rule.Name, &rights, &sealedPrimary, &sealedSecondary); err != nil {
			return nil, err
		}
		rule.Rights = CanonicalSBRights([]string{rights})
		primary, err := s.unsealSBBlob(sealedPrimary)
		if err != nil {
			return nil, err
		}
		secondary, err := s.unsealSBBlob(sealedSecondary)
		if err != nil {
			return nil, err
		}
		rule.Keys = SBAuthKeys{PrimaryKey: primary, SecondaryKey: secondary}
		out = append(out, rule)
	}
	return out, rows.Err()
}

func (s *Store) upsertSBRule(namespace, entity, name string, rights []string) (SBAuthRule, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return SBAuthRule{}, fmt.Errorf("authorization rule name is required")
	}
	canon := CanonicalSBRights(rights)
	if canon == "" {
		return SBAuthRule{}, fmt.Errorf("authorization rule rights are required")
	}
	existing, ok, err := s.getSBRule(namespace, entity, name)
	if err != nil {
		return SBAuthRule{}, err
	}
	var sealedPrimary, sealedSecondary []byte
	if ok {
		sealedPrimary, err = s.sealSBKey(existing.Keys.PrimaryKey)
		if err != nil {
			return SBAuthRule{}, err
		}
		sealedSecondary, err = s.sealSBKey(existing.Keys.SecondaryKey)
		if err != nil {
			return SBAuthRule{}, err
		}
		_, err = s.db.Exec(`
UPDATE servicebus_auth_rules SET rights = ?, primary_key_sealed = ?, secondary_key_sealed = ?
WHERE namespace = ? AND entity = ? AND name = ?`, canon, sealedPrimary, sealedSecondary, namespace, entity, name)
		if err != nil {
			return SBAuthRule{}, err
		}
		existing.Rights = canon
		return existing, nil
	}
	primary, err := newSBRandomKey()
	if err != nil {
		return SBAuthRule{}, err
	}
	secondary, err := newSBRandomKey()
	if err != nil {
		return SBAuthRule{}, err
	}
	sealedPrimary, err = s.sealSBKey(primary)
	if err != nil {
		return SBAuthRule{}, err
	}
	sealedSecondary, err = s.sealSBKey(secondary)
	if err != nil {
		return SBAuthRule{}, err
	}
	_, err = s.db.Exec(`
INSERT INTO servicebus_auth_rules (namespace, entity, name, rights, primary_key_sealed, secondary_key_sealed)
VALUES (?, ?, ?, ?, ?, ?)`, namespace, entity, name, canon, sealedPrimary, sealedSecondary)
	if err != nil {
		return SBAuthRule{}, err
	}
	return SBAuthRule{Namespace: namespace, Entity: entity, Name: name, Rights: canon, Keys: SBAuthKeys{PrimaryKey: primary, SecondaryKey: secondary}}, nil
}

func (s *Store) regenerateSBRuleKey(namespace, entity, name, keyType string) (SBAuthRule, error) {
	rule, ok, err := s.getSBRule(namespace, entity, name)
	if err != nil {
		return SBAuthRule{}, err
	}
	if !ok {
		return SBAuthRule{}, sql.ErrNoRows
	}
	newKey, err := newSBRandomKey()
	if err != nil {
		return SBAuthRule{}, err
	}
	switch strings.ToLower(strings.TrimSpace(keyType)) {
	case "primarykey", "primary":
		rule.Keys.PrimaryKey = newKey
	case "secondarykey", "secondary":
		rule.Keys.SecondaryKey = newKey
	default:
		return SBAuthRule{}, fmt.Errorf("invalid key type %q", keyType)
	}
	sealedPrimary, err := s.sealSBKey(rule.Keys.PrimaryKey)
	if err != nil {
		return SBAuthRule{}, err
	}
	sealedSecondary, err := s.sealSBKey(rule.Keys.SecondaryKey)
	if err != nil {
		return SBAuthRule{}, err
	}
	_, err = s.db.Exec(`
UPDATE servicebus_auth_rules SET primary_key_sealed = ?, secondary_key_sealed = ?
WHERE namespace = ? AND entity = ? AND name = ?`, sealedPrimary, sealedSecondary, namespace, entity, name)
	if err != nil {
		return SBAuthRule{}, err
	}
	return rule, nil
}

// ListSBNamespaceAuthRules lists namespace-level rules (including the implicit root rule).
func (s *Store) ListSBNamespaceAuthRules(namespace string) ([]SBAuthRule, error) {
	if err := s.ensureSBRootRule(namespace); err != nil {
		return nil, err
	}
	return s.listSBRules(namespace, "")
}

// GetSBNamespaceAuthRule loads one namespace-level rule with keys.
func (s *Store) GetSBNamespaceAuthRule(namespace, name string) (SBAuthRule, bool, error) {
	if err := s.ensureSBRootRule(namespace); err != nil {
		return SBAuthRule{}, false, err
	}
	return s.getSBRule(namespace, "", name)
}

// UpsertSBNamespaceAuthRule creates or updates a namespace-level rule.
func (s *Store) UpsertSBNamespaceAuthRule(namespace, name string, rights []string) (SBAuthRule, error) {
	if err := s.ensureSBRootRule(namespace); err != nil {
		return SBAuthRule{}, err
	}
	return s.upsertSBRule(namespace, "", name, rights)
}

// DeleteSBNamespaceAuthRule removes a namespace-level rule.
func (s *Store) DeleteSBNamespaceAuthRule(namespace, name string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM servicebus_auth_rules WHERE namespace = ? AND entity = '' AND name = ?`, namespace, name)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RegenerateSBNamespaceAuthRuleKey rotates one key of a namespace rule.
func (s *Store) RegenerateSBNamespaceAuthRuleKey(namespace, name, keyType string) (SBAuthRule, error) {
	if err := s.ensureSBRootRule(namespace); err != nil {
		return SBAuthRule{}, err
	}
	return s.regenerateSBRuleKey(namespace, "", name, keyType)
}

// ListSBQueueAuthRules lists queue-level rules.
func (s *Store) ListSBQueueAuthRules(namespace, queue string) ([]SBAuthRule, error) {
	return s.listSBRules(namespace, queue)
}

// GetSBQueueAuthRule loads one queue-level rule with keys.
func (s *Store) GetSBQueueAuthRule(namespace, queue, name string) (SBAuthRule, bool, error) {
	return s.getSBRule(namespace, queue, name)
}

// UpsertSBQueueAuthRule creates or updates a queue-level rule.
func (s *Store) UpsertSBQueueAuthRule(namespace, queue, name string, rights []string) (SBAuthRule, error) {
	return s.upsertSBRule(namespace, queue, name, rights)
}

// DeleteSBQueueAuthRule removes a queue-level rule.
func (s *Store) DeleteSBQueueAuthRule(namespace, queue, name string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM servicebus_auth_rules WHERE namespace = ? AND entity = ? AND name = ?`, namespace, queue, name)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RegenerateSBQueueAuthRuleKey rotates one key of a queue rule.
func (s *Store) RegenerateSBQueueAuthRuleKey(namespace, queue, name, keyType string) (SBAuthRule, error) {
	return s.regenerateSBRuleKey(namespace, queue, name, keyType)
}

// ---------------------------------------------------------------------------
// Messages (AMQP-capable)
// ---------------------------------------------------------------------------

// SBEnqueueOptions describes a message inserted directly by the AMQP backend.
type SBEnqueueOptions struct {
	Body                  []byte
	RawMessage            []byte
	SessionID             string
	DeadLetter            bool
	State                 string
	DeadLetterReason      string
	DeadLetterDescription string
	// DeliveryCount seeds the redelivery count for re-enqueued messages.
	DeliveryCount int
}

// SBStoredMessage is a stored Service Bus message with lock metadata.
type SBStoredMessage struct {
	ID                    int64
	Namespace             string
	Queue                 string
	Body                  []byte
	RawMessage            []byte
	SessionID             string
	DeadLetter            bool
	DeadLetterReason      string
	DeadLetterDescription string
	State                 string
	DeliveryCount         int
	LockToken             string
	LockedUntil           time.Time
	InsertedAt            time.Time
}

func sbTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func parseSBTime(v string) time.Time {
	if strings.TrimSpace(v) == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, v); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

// nextSBSequence allocates the next per-queue sequence number inside tx.
// Service Bus sequence numbers are monotonic per entity and do not share a
// namespace-global counter.
func nextSBSequence(tx *sql.Tx, namespace, queue string) (int64, error) {
	if _, err := tx.Exec(`
INSERT INTO servicebus_entity_sequences (namespace, queue, last_sequence)
VALUES (?, ?, 1)
ON CONFLICT(namespace, queue) DO UPDATE SET last_sequence = last_sequence + 1`,
		namespace, queue); err != nil {
		return 0, err
	}
	var seq int64
	if err := tx.QueryRow(`SELECT last_sequence FROM servicebus_entity_sequences WHERE namespace = ? AND queue = ?`,
		namespace, queue).Scan(&seq); err != nil {
		return 0, err
	}
	return seq, nil
}

// backfillSBMessageSequences assigns per-queue sequence numbers to legacy rows
// and seeds servicebus_entity_sequences when the sequence_number column is
// added to an existing database.
func (s *Store) backfillSBMessageSequences() {
	rows, err := s.db.Query(`SELECT DISTINCT namespace, queue FROM servicebus_messages ORDER BY namespace, queue`)
	if err != nil {
		return
	}
	type entity struct{ namespace, queue string }
	var entities []entity
	for rows.Next() {
		var e entity
		if err := rows.Scan(&e.namespace, &e.queue); err == nil {
			entities = append(entities, e)
		}
	}
	rows.Close()
	for _, e := range entities {
		msgRows, err := s.db.Query(`
SELECT id FROM servicebus_messages WHERE namespace = ? AND queue = ? ORDER BY id ASC`, e.namespace, e.queue)
		if err != nil {
			continue
		}
		var ids []int64
		for msgRows.Next() {
			var id int64
			if err := msgRows.Scan(&id); err == nil {
				ids = append(ids, id)
			}
		}
		msgRows.Close()
		for i, id := range ids {
			_, _ = s.db.Exec(`UPDATE servicebus_messages SET sequence_number = ? WHERE id = ?`, int64(i+1), id)
		}
		if len(ids) > 0 {
			_, _ = s.db.Exec(`
INSERT INTO servicebus_entity_sequences (namespace, queue, last_sequence) VALUES (?, ?, ?)
ON CONFLICT(namespace, queue) DO UPDATE SET last_sequence = excluded.last_sequence`,
				e.namespace, e.queue, int64(len(ids)))
		}
	}
}

// EnqueueSBRaw stores a Service Bus message with raw AMQP payload metadata and
// returns its per-entity sequence number.
func (s *Store) EnqueueSBRaw(namespace, queue string, opts SBEnqueueOptions) (int64, error) {
	if opts.State == "" {
		opts.State = "active"
	}
	dl := 0
	if opts.DeadLetter {
		dl = 1
	}
	raw := opts.RawMessage
	if len(raw) == 0 {
		raw = nil
	}
	body := opts.Body
	if body == nil {
		body = []byte{}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	seq, err := nextSBSequence(tx, namespace, queue)
	if err != nil {
		return 0, err
	}
	_, err = tx.Exec(`
INSERT INTO servicebus_messages
 (namespace, queue, sequence_number, body, locked_until, inserted_at, session_id, dead_letter, delivery_count, lock_token, state, raw_message, dead_letter_reason, dead_letter_description)
VALUES (?, ?, ?, ?, '', ?, ?, ?, ?, '', ?, ?, ?, ?)`,
		namespace, queue, seq, body, sbTime(time.Now()), opts.SessionID, dl, opts.DeliveryCount, opts.State, raw, opts.DeadLetterReason, opts.DeadLetterDescription)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return seq, nil
}

const sbMessageColumns = `sequence_number, namespace, queue, body, raw_message, session_id, dead_letter, dead_letter_reason, dead_letter_description, state, delivery_count, lock_token, locked_until, inserted_at`

type sbRowScanner interface {
	Scan(dest ...any) error
}

func scanSBMessage(row sbRowScanner) (*SBStoredMessage, error) {
	var m SBStoredMessage
	var raw []byte
	var sessionID, dlReason, dlDesc, state, lockToken, lockedUntil, insertedAt string
	var deadLetter int
	err := row.Scan(&m.ID, &m.Namespace, &m.Queue, &m.Body, &raw, &sessionID, &deadLetter, &dlReason, &dlDesc, &state, &m.DeliveryCount, &lockToken, &lockedUntil, &insertedAt)
	if err != nil {
		return nil, err
	}
	m.RawMessage = raw
	m.SessionID = sessionID
	m.DeadLetter = deadLetter != 0
	m.DeadLetterReason = dlReason
	m.DeadLetterDescription = dlDesc
	if state == "" {
		state = "active"
	}
	m.State = state
	m.LockToken = lockToken
	m.LockedUntil = parseSBTime(lockedUntil)
	m.InsertedAt = parseSBTime(insertedAt)
	return &m, nil
}

// ReceiveSBMessage locks (peek-lock) or deletes (receive-and-delete) the oldest
// available message. When maxDelivery is positive, messages at the limit are
// moved to the dead-letter subqueue first.
func (s *Store) ReceiveSBMessage(namespace, queue string, subqueue bool, sessionID string, lock bool, lockToken string, lockDuration time.Duration, maxDelivery int, now time.Time) (*SBStoredMessage, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if lockDuration <= 0 {
		lockDuration = 60 * time.Second
	}
	dl := 0
	if subqueue {
		dl = 1
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	for attempts := 0; attempts < 128; attempts++ {
		query := `SELECT ` + sbMessageColumns + ` FROM servicebus_messages
WHERE namespace = ? AND queue = ? AND dead_letter = ? AND state = 'active'
  AND (locked_until = '' OR locked_until <= ?)`
		args := []any{namespace, queue, dl, sbTime(now)}
		if sessionID != "" {
			query += ` AND session_id = ?`
			args = append(args, sessionID)
		}
		query += ` ORDER BY sequence_number ASC LIMIT 1`
		row := tx.QueryRow(query, args...)
		msg, err := scanSBMessage(row)
		if err == sql.ErrNoRows {
			if err := tx.Commit(); err != nil {
				return nil, err
			}
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if maxDelivery > 0 && !subqueue && msg.DeliveryCount >= maxDelivery {
			if _, err := tx.Exec(`
UPDATE servicebus_messages
SET dead_letter = 1, state = 'active', lock_token = '', locked_until = '',
    dead_letter_reason = ?, dead_letter_description = ?
WHERE namespace = ? AND queue = ? AND sequence_number = ?`,
				"MaxDeliveryCountExceeded", fmt.Sprintf("Message exceeded max delivery count %d.", maxDelivery),
				namespace, queue, msg.ID); err != nil {
				return nil, err
			}
			continue
		}
		if !lock {
			if _, err := tx.Exec(`DELETE FROM servicebus_messages WHERE namespace = ? AND queue = ? AND sequence_number = ?`,
				namespace, queue, msg.ID); err != nil {
				return nil, err
			}
			if err := tx.Commit(); err != nil {
				return nil, err
			}
			return msg, nil
		}
		until := now.Add(lockDuration)
		token := lockToken
		if token == "" {
			token, err = newSBLockToken()
			if err != nil {
				return nil, err
			}
		}
		if _, err := tx.Exec(`
UPDATE servicebus_messages SET locked_until = ?, lock_token = ?, delivery_count = delivery_count + 1
WHERE namespace = ? AND queue = ? AND sequence_number = ?`, sbTime(until), token, namespace, queue, msg.ID); err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		msg.LockToken = token
		msg.LockedUntil = until.UTC()
		msg.DeliveryCount++
		return msg, nil
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return nil, nil
}

func newSBLockToken() (string, error) {
	var b [16]byte
	if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
		return "", err
	}
	// Store canonical lowercase UUID text matching the SDK's UUID formatting.
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// PeekSBMessages returns messages without locking or removing them.
func (s *Store) PeekSBMessages(namespace, queue string, subqueue bool, fromSequence int64, maxCount int, sessionID string) ([]SBStoredMessage, error) {
	if maxCount <= 0 {
		maxCount = 1
	}
	if maxCount > 1000 {
		maxCount = 1000
	}
	if fromSequence <= 0 {
		fromSequence = 1
	}
	dl := 0
	if subqueue {
		dl = 1
	}
	query := `SELECT ` + sbMessageColumns + ` FROM servicebus_messages
WHERE namespace = ? AND queue = ? AND dead_letter = ? AND state = 'active' AND sequence_number >= ?`
	args := []any{namespace, queue, dl, fromSequence}
	if sessionID != "" {
		query += ` AND session_id = ?`
		args = append(args, sessionID)
	}
	query += ` ORDER BY sequence_number ASC LIMIT ?`
	args = append(args, maxCount)
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SBStoredMessage
	for rows.Next() {
		msg, err := scanSBMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *msg)
	}
	return out, rows.Err()
}

// SBQueueCounts returns rough entity depth counters for ARM.
func (s *Store) SBQueueCounts(namespace, queue string) (active, deadLetter, scheduled, transferDeadLetter int) {
	now := sbTime(time.Now())
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM servicebus_messages WHERE namespace = ? AND queue = ? AND dead_letter = 0 AND state = 'active'`, namespace, queue).Scan(&active)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM servicebus_messages WHERE namespace = ? AND queue = ? AND dead_letter = 1`, namespace, queue).Scan(&deadLetter)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM servicebus_messages WHERE namespace = ? AND queue = ? AND state = 'scheduled'`, namespace, queue).Scan(&scheduled)
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM servicebus_messages WHERE namespace = ? AND queue = ? AND dead_letter = 0 AND locked_until > ?`, namespace, queue, now).Scan(&transferDeadLetter)
	return
}

// GetSBMessagesByIDs loads messages by sequence-number/id.
func (s *Store) GetSBMessagesByIDs(namespace, queue string, ids []int64) ([]SBStoredMessage, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	placeholders := make([]string, 0, len(ids))
	args := []any{namespace, queue}
	for _, id := range ids {
		placeholders = append(placeholders, "?")
		args = append(args, id)
	}
	query := `SELECT ` + sbMessageColumns + ` FROM servicebus_messages
WHERE namespace = ? AND queue = ? AND sequence_number IN (` + strings.Join(placeholders, ",") + `) ORDER BY sequence_number ASC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SBStoredMessage
	for rows.Next() {
		msg, err := scanSBMessage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *msg)
	}
	return out, rows.Err()
}

// LockSBMessageByID locks a specific (possibly deferred) message for delivery.
func (s *Store) LockSBMessageByID(namespace, queue string, id int64, lockToken string, until time.Time) (bool, error) {
	if lockToken == "" {
		var err error
		lockToken, err = newSBLockToken()
		if err != nil {
			return false, err
		}
	}
	res, err := s.db.Exec(`
UPDATE servicebus_messages
SET locked_until = ?, lock_token = ?, delivery_count = delivery_count + 1, state = 'active'
WHERE namespace = ? AND queue = ? AND sequence_number = ?`, sbTime(until), lockToken, namespace, queue, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteSBMessageByID permanently removes a message by sequence number.
func (s *Store) DeleteSBMessageByID(namespace, queue string, id int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM servicebus_messages WHERE namespace = ? AND queue = ? AND sequence_number = ?`, namespace, queue, id)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// AbandonSBMessageByID releases a lock so the message is redelivered.
func (s *Store) AbandonSBMessageByID(namespace, queue string, id int64) error {
	_, err := s.db.Exec(`UPDATE servicebus_messages SET locked_until = '', lock_token = '', state = 'active' WHERE namespace = ? AND queue = ? AND sequence_number = ?`, namespace, queue, id)
	return err
}

// DeferSBMessageByID marks a message deferred, hiding it from normal receive and peek.
func (s *Store) DeferSBMessageByID(namespace, queue string, id int64) error {
	_, err := s.db.Exec(`UPDATE servicebus_messages SET locked_until = '', lock_token = '', state = 'deferred' WHERE namespace = ? AND queue = ? AND sequence_number = ?`, namespace, queue, id)
	return err
}

// DeadLetterSBMessageByID moves a message to the dead-letter subqueue.
func (s *Store) DeadLetterSBMessageByID(namespace, queue string, id int64, reason, description string) error {
	_, err := s.db.Exec(`
UPDATE servicebus_messages
SET dead_letter = 1, state = 'active', locked_until = '', lock_token = '',
    dead_letter_reason = ?, dead_letter_description = ?
WHERE namespace = ? AND queue = ? AND sequence_number = ?`, reason, description, namespace, queue, id)
	return err
}

// FindSBMessageByLockToken loads a message by its settlement lock token.
func (s *Store) FindSBMessageByLockToken(namespace, queue, lockToken string) (*SBStoredMessage, error) {
	row := s.db.QueryRow(`SELECT `+sbMessageColumns+` FROM servicebus_messages
WHERE namespace = ? AND queue = ? AND lock_token = ? ORDER BY sequence_number ASC LIMIT 1`, namespace, queue, lockToken)
	msg, err := scanSBMessage(row)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return msg, err
}

// CompleteSBMessageByLockToken removes a locked message.
func (s *Store) CompleteSBMessageByLockToken(namespace, queue, lockToken string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM servicebus_messages WHERE namespace = ? AND queue = ? AND lock_token = ?`, namespace, queue, lockToken)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// RenewSBMessageLockByLockToken extends a message lock.
func (s *Store) RenewSBMessageLockByLockToken(namespace, queue, lockToken string, until time.Time) (bool, error) {
	res, err := s.db.Exec(`UPDATE servicebus_messages SET locked_until = ? WHERE namespace = ? AND queue = ? AND lock_token = ?`, sbTime(until), namespace, queue, lockToken)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// CreateServiceBusTopic creates a topic.
func (s *Store) CreateServiceBusTopic(namespace, name string) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO servicebus_topics (namespace, name) VALUES (?, ?)`, namespace, name)
	return err
}

// CreateServiceBusSubscription creates a subscription under a topic.
func (s *Store) CreateServiceBusSubscription(namespace, topic, name, filterSQL string) error {
	_, err := s.db.Exec(`
INSERT OR IGNORE INTO servicebus_subscriptions (namespace, topic, name, filter_sql)
VALUES (?, ?, ?, ?)`, namespace, topic, name, filterSQL)
	return err
}

// ListServiceBusSubscriptions lists subscriptions for a topic.
func (s *Store) ListServiceBusSubscriptions(namespace, topic string) ([]string, error) {
	rows, err := s.db.Query(`
SELECT name FROM servicebus_subscriptions WHERE namespace = ? AND topic = ? ORDER BY name`, namespace, topic)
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

// EnqueueSBTopic fans out a message to all subscriptions (or one).
func (s *Store) EnqueueSBTopic(namespace, topic, subscription string, body []byte) error {
	now := time.Now().UTC().Format(time.RFC3339)
	if subscription != "" {
		_, err := s.db.Exec(`
INSERT INTO servicebus_topic_messages (namespace, topic, subscription, body, inserted_at)
VALUES (?, ?, ?, ?, ?)`, namespace, topic, subscription, body, now)
		return err
	}
	subs, err := s.ListServiceBusSubscriptions(namespace, topic)
	if err != nil {
		return err
	}
	for _, sub := range subs {
		if _, err := s.db.Exec(`
INSERT INTO servicebus_topic_messages (namespace, topic, subscription, body, inserted_at)
VALUES (?, ?, ?, ?, ?)`, namespace, topic, sub, body, now); err != nil {
			return err
		}
	}
	return nil
}

// DequeueSBTopic dequeues from a topic subscription.
func (s *Store) DequeueSBTopic(namespace, topic, subscription string) ([]byte, bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()
	var id int64
	var body []byte
	err = tx.QueryRow(`
SELECT id, body FROM servicebus_topic_messages
WHERE namespace = ? AND topic = ? AND subscription = ?
ORDER BY id ASC LIMIT 1`, namespace, topic, subscription).Scan(&id, &body)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if _, err := tx.Exec(`DELETE FROM servicebus_topic_messages WHERE id = ?`, id); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return body, true, nil
}
