package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
)

// RoleAssignmentAllowlistKeyVault is the allowlist key used to constrain
// role-assignment writers as a lab condition stand-in. When active it applies
// to role-assignment writes and deletes at any scope.
const RoleAssignmentAllowlistKeyVault = "Microsoft.KeyVault/vaults"

// ReplaceRoleAssignmentAllowlist replaces the allowed principal ids for one writer
// and resource type. An empty list still restricts that writer: no target is allowed.
func (s *Store) ReplaceRoleAssignmentAllowlist(writerPrincipalID, resourceType string, allowedPrincipalIDs []string) error {
	return s.ReplaceRoleAssignmentAllowlistWithRoles(writerPrincipalID, resourceType, allowedPrincipalIDs, nil)
}

// ReplaceRoleAssignmentAllowlistWithRoles replaces both the allowed principal ids
// and the optional allowed role definition ids for one writer and resource type.
// An empty principal list still restricts that writer to nobody. A nil
// allowedRoleDefinitionIDs slice leaves role definitions unrestricted; a non-nil
// slice (including an empty one) activates the role restriction.
func (s *Store) ReplaceRoleAssignmentAllowlistWithRoles(writerPrincipalID, resourceType string, allowedPrincipalIDs, allowedRoleDefinitionIDs []string) error {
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
	rolesRestricted := 0
	roleList := []string{}
	if allowedRoleDefinitionIDs != nil {
		rolesRestricted = 1
		seenRoles := make(map[string]struct{}, len(allowedRoleDefinitionIDs))
		for _, id := range allowedRoleDefinitionIDs {
			raw := strings.TrimSpace(id)
			key := authz.RoleDefinitionIDName(raw)
			if raw == "" || key == "" {
				return fmt.Errorf("role assignment allowlist: role definition id is empty")
			}
			if _, ok := seenRoles[key]; ok {
				continue
			}
			seenRoles[key] = struct{}{}
			roleList = append(roleList, raw)
		}
	}
	rolesJSON, err := json.Marshal(roleList)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(`DELETE FROM role_assignment_target_allowlists WHERE writer_principal_id = ? AND resource_type = ?`, writerPrincipalID, resourceType); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO role_assignment_target_allowlist_writers (writer_principal_id, resource_type, roles_restricted, allowed_role_definition_ids_json) VALUES (?,?,?,?)
ON CONFLICT(writer_principal_id, resource_type) DO UPDATE SET
  roles_restricted=excluded.roles_restricted,
  allowed_role_definition_ids_json=excluded.allowed_role_definition_ids_json`,
		writerPrincipalID, resourceType, rolesRestricted, string(rolesJSON)); err != nil {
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
	allowed, _, restricted, err = s.RoleAssignmentAllowlistWithRoles(writerPrincipalID, resourceType)
	return allowed, restricted, err
}

// RoleAssignmentAllowlistWithRoles returns allowed principal ids and allowed
// role definition ids for one writer and resource type. restricted is false when
// no row exists. allowedRoleDefinitionIDs is nil when role definitions are not
// restricted, and non-nil (possibly empty) when the role restriction is active.
func (s *Store) RoleAssignmentAllowlistWithRoles(writerPrincipalID, resourceType string) (allowedPrincipals []string, allowedRoleDefinitionIDs []string, restricted bool, err error) {
	writerPrincipalID = strings.TrimSpace(writerPrincipalID)
	resourceType = strings.TrimSpace(resourceType)
	if writerPrincipalID == "" || resourceType == "" {
		return nil, nil, false, nil
	}
	var rolesRestricted int
	var rolesJSON string
	err = s.db.QueryRow(`SELECT roles_restricted, allowed_role_definition_ids_json FROM role_assignment_target_allowlist_writers WHERE writer_principal_id = ? AND resource_type = ?`, writerPrincipalID, resourceType).
		Scan(&rolesRestricted, &rolesJSON)
	if err == sql.ErrNoRows {
		return nil, nil, false, nil
	}
	if err != nil {
		return nil, nil, false, err
	}
	rows, err := s.db.Query(`SELECT allowed_principal_id FROM role_assignment_target_allowlists WHERE writer_principal_id = ? AND resource_type = ? ORDER BY allowed_principal_id`, writerPrincipalID, resourceType)
	if err != nil {
		return nil, nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, nil, false, err
		}
		allowedPrincipals = append(allowedPrincipals, id)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, false, err
	}
	if rolesRestricted != 0 {
		roles := []string{}
		if strings.TrimSpace(rolesJSON) != "" {
			if err := json.Unmarshal([]byte(rolesJSON), &roles); err != nil {
				return nil, nil, false, fmt.Errorf("decode allowed role definitions: %w", err)
			}
		}
		if roles == nil {
			roles = []string{}
		}
		allowedRoleDefinitionIDs = roles
	}
	return allowedPrincipals, allowedRoleDefinitionIDs, true, nil
}
