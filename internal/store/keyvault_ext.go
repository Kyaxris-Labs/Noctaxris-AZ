package store

import (
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// KeyVaultSecretMeta is metadata for one secret version.
type KeyVaultSecretMeta struct {
	Vault       string
	Name        string
	Version     string
	CreatedAt   string
	UpdatedAt   string
	Enabled     bool
	ContentType string
	TagsJSON    string
	DeletedAt   string
}

// PutSecretWithMeta seals a new secret version and stores stable metadata.
func (s *Store) PutSecretWithMeta(vault, name, value, contentType, tagsJSON string) (string, KeyVaultSecretMeta, error) {
	version := uuid.NewString()
	sealed, err := Seal(s.master, []byte(value))
	if err != nil {
		return "", KeyVaultSecretMeta{}, fmt.Errorf("seal secret: %w", err)
	}
	if tagsJSON == "" {
		tagsJSON = "{}"
	}
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.db.Begin()
	if err != nil {
		return "", KeyVaultSecretMeta{}, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`INSERT INTO keyvault_secrets (vault, name, value_sealed, version) VALUES (?, ?, ?, ?)`,
		vault, name, sealed, version); err != nil {
		return "", KeyVaultSecretMeta{}, err
	}
	if _, err := tx.Exec(`
INSERT INTO keyvault_secret_meta (vault, name, version, created_at, updated_at, enabled, content_type, tags_json)
VALUES (?, ?, ?, ?, ?, 1, ?, ?)
ON CONFLICT(vault, name, version) DO UPDATE SET updated_at=excluded.updated_at, content_type=excluded.content_type, tags_json=excluded.tags_json`,
		vault, name, version, now, now, contentType, tagsJSON); err != nil {
		return "", KeyVaultSecretMeta{}, err
	}
	if err := tx.Commit(); err != nil {
		return "", KeyVaultSecretMeta{}, err
	}
	return version, KeyVaultSecretMeta{
		Vault: vault, Name: name, Version: version, CreatedAt: now, UpdatedAt: now,
		Enabled: true, ContentType: contentType, TagsJSON: tagsJSON,
	}, nil
}

func (s *Store) secretMeta(vault, name, version string) (KeyVaultSecretMeta, error) {
	m := KeyVaultSecretMeta{Vault: vault, Name: name, Version: version, Enabled: true, TagsJSON: "{}"}
	var enabled int
	var ct, tags sql.NullString
	err := s.db.QueryRow(`
SELECT created_at, updated_at, enabled, content_type, tags_json
FROM keyvault_secret_meta WHERE vault = ? AND name = ? AND version = ?`, vault, name, version).
		Scan(&m.CreatedAt, &m.UpdatedAt, &enabled, &ct, &tags)
	if err == sql.ErrNoRows {
		// Legacy rows created before metadata storage get deterministic epoch timestamps.
		m.CreatedAt = time.Unix(0, 0).UTC().Format(time.RFC3339)
		m.UpdatedAt = m.CreatedAt
		return m, nil
	}
	if err != nil {
		return KeyVaultSecretMeta{}, err
	}
	m.Enabled = enabled != 0
	if ct.Valid {
		m.ContentType = ct.String
	}
	if tags.Valid && tags.String != "" {
		m.TagsJSON = tags.String
	}
	return m, nil
}

// GetSecretDetailed loads the latest secret version and its stable metadata.
func (s *Store) GetSecretDetailed(vault, name string) (string, KeyVaultSecretMeta, bool, error) {
	return s.GetSecretVersionDetailed(vault, name, "")
}

// GetSecretVersionDetailed loads a specific secret version (or latest when version is empty).
func (s *Store) GetSecretVersionDetailed(vault, name, version string) (string, KeyVaultSecretMeta, bool, error) {
	var sealed []byte
	var ver string
	var err error
	if version == "" {
		err = s.db.QueryRow(`SELECT value_sealed, version FROM keyvault_secrets
WHERE vault = ? AND name = ? ORDER BY rowid DESC LIMIT 1`, vault, name).Scan(&sealed, &ver)
	} else {
		err = s.db.QueryRow(`SELECT value_sealed, version FROM keyvault_secrets
WHERE vault = ? AND name = ? AND version = ?`, vault, name, version).Scan(&sealed, &ver)
	}
	if err == sql.ErrNoRows {
		return "", KeyVaultSecretMeta{}, false, nil
	}
	if err != nil {
		return "", KeyVaultSecretMeta{}, false, err
	}
	plain, err := Unseal(s.master, sealed)
	if err != nil {
		return "", KeyVaultSecretMeta{}, false, fmt.Errorf("unseal secret: %w", err)
	}
	meta, err := s.secretMeta(vault, name, ver)
	if err != nil {
		return "", KeyVaultSecretMeta{}, false, err
	}
	return string(plain), meta, true, nil
}

// ListSecretVersions lists all versions of one secret, newest first.
func (s *Store) ListSecretVersions(vault, name string) ([]KeyVaultSecretMeta, error) {
	rows, err := s.db.Query(`SELECT version FROM keyvault_secrets
WHERE vault = ? AND name = ? ORDER BY rowid DESC`, vault, name)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var versions []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		versions = append(versions, v)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]KeyVaultSecretMeta, 0, len(versions))
	for _, v := range versions {
		meta, err := s.secretMeta(vault, name, v)
		if err != nil {
			return nil, err
		}
		out = append(out, meta)
	}
	return out, nil
}

// ListLatestSecretMetadata lists metadata for the latest version of each secret in a vault.
func (s *Store) ListLatestSecretMetadata(vault string) ([]KeyVaultSecretMeta, error) {
	rows, err := s.db.Query(`
SELECT s.name, s.version FROM keyvault_secrets s
JOIN (SELECT name, MAX(rowid) AS max_rowid FROM keyvault_secrets WHERE vault = ? GROUP BY name) latest
  ON latest.name = s.name AND latest.max_rowid = s.rowid
WHERE s.vault = ? ORDER BY s.name`, vault, vault)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type pair struct{ name, version string }
	var pairs []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.name, &p.version); err != nil {
			return nil, err
		}
		pairs = append(pairs, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]KeyVaultSecretMeta, 0, len(pairs))
	for _, p := range pairs {
		meta, err := s.secretMeta(vault, p.name, p.version)
		if err != nil {
			return nil, err
		}
		out = append(out, meta)
	}
	return out, nil
}

// ListDeletedSecretMetadata lists the latest deleted secret version for each name.
func (s *Store) ListDeletedSecretMetadata(vault string) ([]KeyVaultSecretMeta, error) {
	rows, err := s.db.Query(`
SELECT d.name, d.version, d.deleted_at FROM keyvault_deleted_secrets d
JOIN (SELECT name, MAX(rowid) AS max_rowid FROM keyvault_deleted_secrets WHERE vault = ? GROUP BY name) latest
  ON latest.name = d.name AND latest.max_rowid = d.rowid
WHERE d.vault = ? ORDER BY d.name`, vault, vault)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type deletedRow struct{ name, version, deletedAt string }
	var raw []deletedRow
	for rows.Next() {
		var row deletedRow
		if err := rows.Scan(&row.name, &row.version, &row.deletedAt); err != nil {
			return nil, err
		}
		raw = append(raw, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]KeyVaultSecretMeta, 0, len(raw))
	for _, row := range raw {
		meta, err := s.secretMeta(vault, row.name, row.version)
		if err != nil {
			return nil, err
		}
		meta.DeletedAt = row.deletedAt
		out = append(out, meta)
	}
	return out, nil
}

// GetDeletedSecretMetadata loads the latest deleted version metadata for a secret name.
func (s *Store) GetDeletedSecretMetadata(vault, name string) (KeyVaultSecretMeta, bool, error) {
	var version, deletedAt string
	err := s.db.QueryRow(`SELECT version, deleted_at FROM keyvault_deleted_secrets
WHERE vault = ? AND name = ? ORDER BY rowid DESC LIMIT 1`, vault, name).Scan(&version, &deletedAt)
	if err == sql.ErrNoRows {
		return KeyVaultSecretMeta{}, false, nil
	}
	if err != nil {
		return KeyVaultSecretMeta{}, false, err
	}
	meta, err := s.secretMeta(vault, name, version)
	if err != nil {
		return KeyVaultSecretMeta{}, false, err
	}
	meta.DeletedAt = deletedAt
	return meta, true, nil
}

// PurgeDeletedSecret permanently removes deleted versions of a secret.
func (s *Store) PurgeDeletedSecret(vault, name string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM keyvault_deleted_secrets WHERE vault = ? AND name = ?`, vault, name)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// BackupSecret returns a portable encrypted backup token for the latest secret version.
func (s *Store) BackupSecret(vault, name string) (string, bool, error) {
	value, meta, ok, err := s.GetSecretDetailed(vault, name)
	if err != nil || !ok {
		return "", ok, err
	}
	doc, _ := json.Marshal(map[string]any{
		"vault": vault, "name": name, "version": meta.Version, "value": value,
	})
	sealed, err := Seal(s.master, doc)
	if err != nil {
		return "", false, err
	}
	return base64.StdEncoding.EncodeToString(sealed), true, nil
}

func decodeBackupToken(token string) ([]byte, error) {
	token = strings.TrimSpace(token)
	encodings := []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	}
	for _, enc := range encodings {
		if raw, err := enc.DecodeString(token); err == nil {
			return raw, nil
		}
	}
	return nil, fmt.Errorf("invalid base64 backup blob")
}

// RestoreSecret restores a backup token into the vault. Backups are vault-bound.
func (s *Store) RestoreSecret(vault, token string) (string, string, bool, error) {
	raw, err := decodeBackupToken(token)
	if err != nil {
		return "", "", false, nil
	}
	plain, err := Unseal(s.master, raw)
	if err != nil {
		return "", "", false, nil
	}
	var doc struct {
		Vault   string `json:"vault"`
		Name    string `json:"name"`
		Version string `json:"version"`
		Value   string `json:"value"`
	}
	if json.Unmarshal(plain, &doc) != nil || doc.Name == "" || doc.Vault != vault {
		return "", "", false, nil
	}
	version := doc.Version
	if version == "" {
		version = uuid.NewString()
	}
	sealed, err := Seal(s.master, []byte(doc.Value))
	if err != nil {
		return "", "", false, err
	}
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.db.Begin()
	if err != nil {
		return "", "", false, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`
INSERT INTO keyvault_secrets (vault, name, value_sealed, version) VALUES (?, ?, ?, ?)
ON CONFLICT(vault, name, version) DO UPDATE SET value_sealed=excluded.value_sealed`,
		vault, doc.Name, sealed, version); err != nil {
		return "", "", false, err
	}
	if _, err := tx.Exec(`
INSERT INTO keyvault_secret_meta (vault, name, version, created_at, updated_at, enabled, content_type, tags_json)
VALUES (?, ?, ?, ?, ?, 1, '', '{}')
ON CONFLICT(vault, name, version) DO UPDATE SET updated_at=excluded.updated_at`,
		vault, doc.Name, version, now, now); err != nil {
		return "", "", false, err
	}
	if err := tx.Commit(); err != nil {
		return "", "", false, err
	}
	return doc.Name, version, true, nil
}
