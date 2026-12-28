package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/config"

	_ "modernc.org/sqlite"
)

// Store is the SQLite-backed lab state store.
type Store struct {
	db           *sql.DB
	master       MasterKey
	dataRoot     string
	standaloneMu sync.Mutex
}

// Open opens or creates state.db under dataRoot and runs migrations.
func Open(dataRoot string, master MasterKey) (*Store, error) {
	if err := os.MkdirAll(dataRoot, 0o700); err != nil {
		return nil, fmt.Errorf("create data root: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(dataRoot, "blobs"), 0o700); err != nil {
		return nil, fmt.Errorf("create blobs root: %w", err)
	}
	dbPath := filepath.Join(dataRoot, "state.db")
	dsn := "file:" + filepath.ToSlash(dbPath) + "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db, master: master, dataRoot: dataRoot}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) migrate() error {
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("apply schema: %w", err)
	}
	// Best-effort upgrade for DBs created before visible_after existed.
	_, _ = s.db.Exec(`ALTER TABLE storage_queue_messages ADD COLUMN visible_after TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE servicebus_messages ADD COLUMN session_id TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE servicebus_messages ADD COLUMN dead_letter INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE servicebus_messages ADD COLUMN delivery_count INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE servicebus_messages ADD COLUMN lock_token TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE servicebus_messages ADD COLUMN state TEXT NOT NULL DEFAULT 'active'`)
	_, _ = s.db.Exec(`ALTER TABLE servicebus_messages ADD COLUMN raw_message BLOB`)
	_, _ = s.db.Exec(`ALTER TABLE servicebus_messages ADD COLUMN dead_letter_reason TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE servicebus_messages ADD COLUMN dead_letter_description TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE servicebus_queues ADD COLUMN properties_json TEXT NOT NULL DEFAULT '{}'`)
	_, _ = s.db.Exec(`ALTER TABLE entra_apps ADD COLUMN object_id TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE activity_log ADD COLUMN client_ip TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE activity_log ADD COLUMN identity_json TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE cosmos_items ADD COLUMN etag TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE device_codes ADD COLUMN user_code TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE device_codes ADD COLUMN approved INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE refresh_tokens ADD COLUMN audience TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE refresh_tokens ADD COLUMN client_id TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE standalone_subscriptions ADD COLUMN refresh_token TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE role_assignment_target_allowlist_writers ADD COLUMN roles_restricted INTEGER NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE role_assignment_target_allowlist_writers ADD COLUMN allowed_role_definition_ids_json TEXT NOT NULL DEFAULT '[]'`)
	_, _ = s.db.Exec(`ALTER TABLE eventhubs_namespaces ADD COLUMN properties_json TEXT NOT NULL DEFAULT '{}'`)
	_, _ = s.db.Exec(`ALTER TABLE acr_blobs ADD COLUMN created_at TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE acr_manifests ADD COLUMN created_at TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE acr_manifests ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE eventhubs_hubs ADD COLUMN created_at TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE eventhubs_hubs ADD COLUMN properties_json TEXT NOT NULL DEFAULT '{}'`)
	_, _ = s.db.Exec(`ALTER TABLE eventhubs_consumer_groups ADD COLUMN created_at TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE eventhubs_consumer_groups ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE eventhubs_consumer_groups ADD COLUMN properties_json TEXT NOT NULL DEFAULT '{}'`)
	_, _ = s.db.Exec(`ALTER TABLE storage_accounts ADD COLUMN account_key2_sealed BLOB`)
	_, _ = s.db.Exec(`ALTER TABLE blob_containers ADD COLUMN created_at TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE blob_containers ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE blobs ADD COLUMN created_at TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE blobs ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE blobs ADD COLUMN metadata_json TEXT NOT NULL DEFAULT '{}'`)
	_, _ = s.db.Exec(`ALTER TABLE blobs ADD COLUMN tags_json TEXT NOT NULL DEFAULT '{}'`)
	_, _ = s.db.Exec(`ALTER TABLE storage_queues ADD COLUMN created_at TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE storage_queues ADD COLUMN updated_at TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE cosmos_accounts ADD COLUMN secondary_key_sealed BLOB`)
	_, _ = s.db.Exec(`ALTER TABLE cosmos_accounts ADD COLUMN primary_readonly_key_sealed BLOB`)
	_, _ = s.db.Exec(`ALTER TABLE cosmos_accounts ADD COLUMN secondary_readonly_key_sealed BLOB`)
	if _, err := s.db.Exec(`ALTER TABLE servicebus_messages ADD COLUMN sequence_number INTEGER NOT NULL DEFAULT 0`); err == nil {
		s.backfillSBMessageSequences()
	}
	if _, err := s.db.Exec(`ALTER TABLE eventhubs_messages ADD COLUMN sequence_number INTEGER NOT NULL DEFAULT 0`); err == nil {
		s.backfillEventHubMessageSequences()
	}
	_, _ = s.db.Exec(`ALTER TABLE eventhubs_messages ADD COLUMN offset TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE eventhubs_messages ADD COLUMN raw_message BLOB`)
	_, _ = s.db.Exec(`UPDATE eventhubs_messages SET offset = CAST(sequence_number AS TEXT) WHERE offset = ''`)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = s.db.Exec(`UPDATE acr_blobs SET created_at = ? WHERE created_at = ''`, now)
	_, _ = s.db.Exec(`UPDATE acr_manifests SET created_at = ? WHERE created_at = ''`, now)
	_, _ = s.db.Exec(`UPDATE acr_manifests SET updated_at = created_at WHERE updated_at = ''`)
	_, _ = s.db.Exec(`UPDATE eventhubs_hubs SET created_at = ? WHERE created_at = ''`, now)
	_, _ = s.db.Exec(`UPDATE eventhubs_consumer_groups SET created_at = ? WHERE created_at = ''`, now)
	_, _ = s.db.Exec(`UPDATE eventhubs_consumer_groups SET updated_at = created_at WHERE updated_at = ''`)
	// Backfill stable Storage timestamps for rows created before timestamps were stored.
	stamp := time.Now().UTC().Format(time.RFC3339)
	_, _ = s.db.Exec(`UPDATE blob_containers SET created_at = ?, updated_at = ? WHERE created_at = ''`, stamp, stamp)
	_, _ = s.db.Exec(`UPDATE blob_containers SET updated_at = created_at WHERE updated_at = ''`)
	_, _ = s.db.Exec(`UPDATE blobs SET created_at = ?, updated_at = ? WHERE created_at = ''`, stamp, stamp)
	_, _ = s.db.Exec(`UPDATE blobs SET updated_at = created_at WHERE updated_at = ''`)
	_, _ = s.db.Exec(`UPDATE storage_queues SET created_at = ?, updated_at = ? WHERE created_at = ''`, stamp, stamp)
	_, _ = s.db.Exec(`UPDATE storage_queues SET updated_at = created_at WHERE updated_at = ''`)
	if err := s.normalizeQueueVisibilityStamps(); err != nil {
		return err
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM schema_version`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		if _, err := s.db.Exec(`INSERT INTO schema_version (version) VALUES (?)`, schemaVersion); err != nil {
			return err
		}
	}
	return nil
}

// Close closes the database.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Master returns the master key.
func (s *Store) Master() MasterKey { return s.master }

// DataRoot returns the data root path.
func (s *Store) DataRoot() string { return s.dataRoot }

// EnsureRoot seeds tenant subscription and records the root principal.
func (s *Store) EnsureRoot(tenantID, subscriptionID, rootPrincipal string) error {
	_, err := s.db.Exec(`
INSERT INTO subscriptions (id, display_name, state, tenant_id)
VALUES (?, ?, 'Enabled', ?)
ON CONFLICT(id) DO UPDATE SET display_name=excluded.display_name, tenant_id=excluded.tenant_id`,
		subscriptionID, config.LabDisplayName(), tenantID)
	if err != nil {
		return fmt.Errorf("seed subscription: %w", err)
	}
	_ = rootPrincipal
	if err := s.SeedDirectory(tenantID); err != nil {
		return fmt.Errorf("seed directory: %w", err)
	}
	return nil
}

// LookupAccessToken resolves a token hash to a principal id.
func (s *Store) LookupAccessToken(tokenHash string, now time.Time) (principalID string, ok bool, err error) {
	var expires string
	err = s.db.QueryRow(`SELECT principal_id, expires_at FROM access_tokens WHERE token_hash = ?`, tokenHash).
		Scan(&principalID, &expires)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if expires != "" {
		t, perr := time.Parse(time.RFC3339, expires)
		if perr == nil && now.After(t) {
			return "", false, nil
		}
	}
	return principalID, true, nil
}

// PutAccessToken stores a hashed access token for a principal.
func (s *Store) PutAccessToken(tokenHash, principalID string, expiresAt time.Time) error {
	exp := ""
	if !expiresAt.IsZero() {
		exp = expiresAt.UTC().Format(time.RFC3339)
	}
	_, err := s.db.Exec(`
INSERT INTO access_tokens (token_hash, principal_id, expires_at, created_at)
VALUES (?, ?, ?, ?)
ON CONFLICT(token_hash) DO UPDATE SET principal_id=excluded.principal_id, expires_at=excluded.expires_at`,
		tokenHash, principalID, exp, time.Now().UTC().Format(time.RFC3339))
	return err
}

// DeleteAccessToken removes a hashed access token. A missing row is not an error.
func (s *Store) DeleteAccessToken(tokenHash string) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("delete access token: store is nil")
	}
	_, err := s.db.Exec(`DELETE FROM access_tokens WHERE token_hash = ?`, tokenHash)
	return err
}

// DB exposes the underlying database for service packages in the same module.
func (s *Store) DB() *sql.DB { return s.db }
