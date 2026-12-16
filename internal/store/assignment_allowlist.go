package store

import (
	"fmt"
	"strings"
)

// RoleAssignmentAllowlistKeyVault is the only resource type whose role-assignment
// targets can be limited. Other scopes stay unrestricted.
const RoleAssignmentAllowlistKeyVault = "Microsoft.KeyVault/vaults"

// ReplaceRoleAssignmentAllowlist replaces the allowed principal ids for one writer
// and resource type. An empty list still restricts that writer: no target is allowed.
func (s *Store) ReplaceRoleAssignmentAllowlist(writerPrincipalID, resourceType string, allowedPrincipalIDs []string) error {
	writerPrincipalID = strings.TrimSpace(writerPrincipalID)
	resourceType = strings.TrimSpace(resourceType)
	if writerPrincipalID == "" || resourceType == "" {
		return fmt.Errorf("role assignment allowlist: writer and resource type are required")
	}
	seen := make(map[string]struct{}, len(allowedPrincipalIDs))
	clean := make([]string, 0, len(allowedPrincipalIDs))
	for _, id := range allowedPrincipalIDs {
		id = strings.TrimSpace(id)
		if id == "" {
			return fmt.Errorf("role assignment allowlist: principal id is empty")
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		clean = append(clean, id)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM role_assignment_target_allowlists WHERE writer_principal_id = ? AND resource_type = ?`, writerPrincipalID, resourceType); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO role_assignment_target_allowlist_writers (writer_principal_id, resource_type) VALUES (?,?)
ON CONFLICT(writer_principal_id, resource_type) DO NOTHING`, writerPrincipalID, resourceType); err != nil {
		return err
	}
	for _, id := range clean {
		if _, err := tx.Exec(`INSERT INTO role_assignment_target_allowlists (writer_principal_id, resource_type, allowed_principal_id) VALUES (?,?,?)`, writerPrincipalID, resourceType, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ClearRoleAssignmentAllowlist removes the restriction for one writer and resource type.
func (s *Store) ClearRoleAssignmentAllowlist(writerPrincipalID, resourceType string) error {
	writerPrincipalID = strings.TrimSpace(writerPrincipalID)
	resourceType = strings.TrimSpace(resourceType)
	if writerPrincipalID == "" || resourceType == "" {
		return fmt.Errorf("role assignment allowlist: writer and resource type are required")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM role_assignment_target_allowlists WHERE writer_principal_id = ? AND resource_type = ?`, writerPrincipalID, resourceType); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM role_assignment_target_allowlist_writers WHERE writer_principal_id = ? AND resource_type = ?`, writerPrincipalID, resourceType); err != nil {
		return err
	}
	return tx.Commit()
}

// RoleAssignmentAllowlist returns allowed principal ids. restricted is false when
// no row exists for the writer and resource type.
func (s *Store) RoleAssignmentAllowlist(writerPrincipalID, resourceType string) (allowed []string, restricted bool, err error) {
	writerPrincipalID = strings.TrimSpace(writerPrincipalID)
	resourceType = strings.TrimSpace(resourceType)
	if writerPrincipalID == "" || resourceType == "" {
		return nil, false, nil
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(1) FROM role_assignment_target_allowlist_writers WHERE writer_principal_id = ? AND resource_type = ?`, writerPrincipalID, resourceType).Scan(&n); err != nil {
		return nil, false, err
	}
	if n == 0 {
		return nil, false, nil
	}
	rows, err := s.db.Query(`SELECT allowed_principal_id FROM role_assignment_target_allowlists WHERE writer_principal_id = ? AND resource_type = ? ORDER BY allowed_principal_id`, writerPrincipalID, resourceType)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, false, err
		}
		allowed = append(allowed, id)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	return allowed, true, nil
}
