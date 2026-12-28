package store

import (
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"strings"
)

// ACRUploadInfo describes an in-progress registry blob upload.
type ACRUploadInfo struct {
	UUID    string
	RepoKey string
	Content []byte
}

// ACRManifestRow is one stored manifest reference (tag or digest) for a repository.
type ACRManifestRow struct {
	Name      string
	Reference string
	Digest    string
	Content   []byte
	MediaType string
	CreatedAt string
	UpdatedAt string
}

// GetACRUpload returns the upload owner key and accumulated bytes.
func (s *Store) GetACRUpload(id string) (ACRUploadInfo, bool, error) {
	var u ACRUploadInfo
	u.UUID = id
	err := s.db.QueryRow(`SELECT name, content FROM acr_uploads WHERE uuid = ?`, id).Scan(&u.RepoKey, &u.Content)
	if err == sql.ErrNoRows {
		return ACRUploadInfo{}, false, nil
	}
	if err != nil {
		return ACRUploadInfo{}, false, err
	}
	return u, true, nil
}

// ACRUploadBelongsTo reports whether an upload UUID belongs to the given repository key.
func (s *Store) ACRUploadBelongsTo(id, repoKey string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM acr_uploads WHERE uuid = ? AND name = ?`, id, repoKey).Scan(&n)
	return n > 0, err
}

// AppendACRUpload appends chunked upload bytes and returns the new total size.
func (s *Store) AppendACRUpload(id string, chunk []byte) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var existing []byte
	if err := tx.QueryRow(`SELECT content FROM acr_uploads WHERE uuid = ?`, id).Scan(&existing); err != nil {
		return 0, err
	}
	combined := append(append([]byte(nil), existing...), chunk...)
	if _, err := tx.Exec(`UPDATE acr_uploads SET content = ? WHERE uuid = ?`, combined, id); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return len(combined), nil
}

// LinkACRBlobRepo associates a blob digest with a repository key for scoped blob reads.
func (s *Store) LinkACRBlobRepo(repoKey, digest string) error {
	if strings.TrimSpace(repoKey) == "" || strings.TrimSpace(digest) == "" {
		return nil
	}
	_, err := s.db.Exec(`INSERT INTO acr_blob_repos (repo_key, digest) VALUES (?, ?)
ON CONFLICT(repo_key, digest) DO NOTHING`, repoKey, digest)
	return err
}

// ACRBlobLinkedToRepo reports whether a blob has been uploaded or mounted into repoKey.
func (s *Store) ACRBlobLinkedToRepo(repoKey, digest string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM acr_blob_repos WHERE repo_key = ? AND digest = ?`, repoKey, digest).Scan(&n)
	return n > 0, err
}

// ACRBlobExists reports whether a blob digest exists in the registry blob store.
func (s *Store) ACRBlobExists(digest string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM acr_blobs WHERE digest = ?`, digest).Scan(&n)
	return n > 0, err
}

// ACRRepoExists reports whether a repository has at least one manifest or linked blob.
func (s *Store) ACRRepoExists(repoKey string) (bool, error) {
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM acr_manifests WHERE name = ?`, repoKey).Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM acr_blob_repos WHERE repo_key = ?`, repoKey).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// ListACRTags lists tag references for a repository, sorted.
func (s *Store) ListACRTags(repoKey string) ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT reference FROM acr_manifests
WHERE name = ? AND reference NOT LIKE 'sha256:%' ORDER BY reference`, repoKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var tag string
		if err := rows.Scan(&tag); err != nil {
			return nil, err
		}
		out = append(out, tag)
	}
	return out, rows.Err()
}

// ListACRManifestRows returns all references stored for a repository.
func (s *Store) ListACRManifestRows(repoKey string) ([]ACRManifestRow, error) {
	rows, err := s.db.Query(`SELECT name, reference, digest, content, media_type, created_at, updated_at
FROM acr_manifests WHERE name = ? ORDER BY reference`, repoKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ACRManifestRow
	for rows.Next() {
		var r ACRManifestRow
		if err := rows.Scan(&r.Name, &r.Reference, &r.Digest, &r.Content, &r.MediaType, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListACRRepositoryKeys lists distinct repository keys with manifests or linked blobs.
func (s *Store) ListACRRepositoryKeys() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT name FROM acr_manifests UNION SELECT DISTINCT repo_key FROM acr_blob_repos ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, rows.Err()
}

// DeleteACRManifest deletes a tag or manifest digest from a repository.
func (s *Store) DeleteACRManifest(repoKey, reference string) (bool, error) {
	if strings.HasPrefix(reference, "sha256:") {
		res, err := s.db.Exec(`DELETE FROM acr_manifests WHERE name = ? AND (reference = ? OR digest = ?)`, repoKey, reference, reference)
		if err != nil {
			return false, err
		}
		n, _ := res.RowsAffected()
		return n > 0, nil
	}
	res, err := s.db.Exec(`DELETE FROM acr_manifests WHERE name = ? AND reference = ?`, repoKey, reference)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteACRRepository removes all manifests and blob links for a repository.
func (s *Store) DeleteACRRepository(repoKey string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM acr_manifests WHERE name = ?`, repoKey); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM acr_blob_repos WHERE repo_key = ?`, repoKey); err != nil {
		return err
	}
	return tx.Commit()
}

// ACRAdminPasswords returns the deterministic admin username and two
// password values for a registry. The values are stable for the store master
// key so ARM listCredentials and OAuth password grants agree across restarts.
func (s *Store) ACRAdminPasswords(registry string) (username, password, password2 string) {
	registry = strings.ToLower(strings.TrimSpace(registry))
	derive := func(slot string) string {
		mac := hmac.New(sha256.New, s.master[:])
		_, _ = mac.Write([]byte("acr-admin:" + registry + ":" + slot))
		sum := mac.Sum(nil)
		return base64.RawURLEncoding.EncodeToString(sum[:18])
	}
	return registry, derive("password"), derive("password2")
}

// ListACRRegistryNames lists ARM-registered container registry names.
func (s *Store) ListACRRegistryNames() ([]string, error) {
	rows, err := s.db.Query(`SELECT DISTINCT name FROM arm_lab_resources
WHERE provider = 'Microsoft.ContainerRegistry/registries' ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0)
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}
