package store

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
)

func roleDefinitionDisplayName(id string) string {
	id = strings.TrimSpace(id)
	if i := strings.LastIndex(id, "/"); i >= 0 {
		id = id[i+1:]
	}
	return strings.TrimSpace(id)
}

func normalizeRolePermissions(in []authz.Permission) []authz.Permission {
	out := make([]authz.Permission, 0, len(in))
	for _, p := range in {
		clean := func(vals []string) []string {
			if vals == nil {
				return []string{}
			}
			copied := make([]string, len(vals))
			copy(copied, vals)
			return copied
		}
		out = append(out, authz.Permission{
			Actions:        clean(p.Actions),
			NotActions:     clean(p.NotActions),
			DataActions:    clean(p.DataActions),
			NotDataActions: clean(p.NotDataActions),
		})
	}
	return out
}

func normalizeAssignableScopes(in []string) []string {
	if in == nil {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func decodeCustomRole(row interface{ Scan(...any) error }) (authz.CustomRoleDefinition, error) {
	var role authz.CustomRoleDefinition
	var permissionsJSON, scopesJSON string
	if err := row.Scan(&role.Name, &role.RoleName, &role.Description, &role.Type, &permissionsJSON, &scopesJSON); err != nil {
		return authz.CustomRoleDefinition{}, err
	}
	if permissionsJSON == "" {
		permissionsJSON = "[]"
	}
	if err := json.Unmarshal([]byte(permissionsJSON), &role.Permissions); err != nil {
		return authz.CustomRoleDefinition{}, fmt.Errorf("decode role permissions: %w", err)
	}
	role.Permissions = normalizeRolePermissions(role.Permissions)
	if scopesJSON == "" {
		scopesJSON = "[]"
	}
	if err := json.Unmarshal([]byte(scopesJSON), &role.AssignableScopes); err != nil {
		return authz.CustomRoleDefinition{}, fmt.Errorf("decode role assignable scopes: %w", err)
	}
	role.AssignableScopes = normalizeAssignableScopes(role.AssignableScopes)
	if strings.TrimSpace(role.Type) == "" {
		role.Type = "CustomRole"
	}
	return role, nil
}

// PutCustomRoleDefinition stores or replaces a custom role definition.
func (s *Store) PutCustomRoleDefinition(role authz.CustomRoleDefinition) error {
	name := roleDefinitionDisplayName(role.Name)
	key := authz.RoleDefinitionIDName(name)
	if key == "" {
		return fmt.Errorf("custom role definition: name is required")
	}
	role.Name = name
	if strings.TrimSpace(role.Type) == "" {
		role.Type = "CustomRole"
	}
	permissions := normalizeRolePermissions(role.Permissions)
	scopes := normalizeAssignableScopes(role.AssignableScopes)
	permissionsJSON, err := json.Marshal(permissions)
	if err != nil {
		return err
	}
	scopesJSON, err := json.Marshal(scopes)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`
INSERT INTO role_definitions (name_key, name, role_name, description, role_type, permissions_json, assignable_scopes_json)
VALUES (?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(name_key) DO UPDATE SET
  name=excluded.name,
  role_name=excluded.role_name,
  description=excluded.description,
  role_type=excluded.role_type,
  permissions_json=excluded.permissions_json,
  assignable_scopes_json=excluded.assignable_scopes_json`,
		key, role.Name, role.RoleName, role.Description, role.Type, string(permissionsJSON), string(scopesJSON))
	return err
}

// GetCustomRoleDefinition resolves a custom role definition by bare id/GUID or
// full path, case-insensitively. It implements authz.RoleDefinitionStore.
func (s *Store) GetCustomRoleDefinition(id string) (authz.CustomRoleDefinition, bool, error) {
	key := authz.RoleDefinitionIDName(id)
	if key == "" {
		return authz.CustomRoleDefinition{}, false, nil
	}
	row := s.db.QueryRow(`
SELECT name, role_name, description, role_type, permissions_json, assignable_scopes_json
FROM role_definitions WHERE name_key = ?`, key)
	role, err := decodeCustomRole(row)
	if err == sql.ErrNoRows {
		return authz.CustomRoleDefinition{}, false, nil
	}
	if err != nil {
		return authz.CustomRoleDefinition{}, false, err
	}
	return role, true, nil
}

// ListCustomRoleDefinitions returns all stored custom role definitions ordered by normalized name.
func (s *Store) ListCustomRoleDefinitions() ([]authz.CustomRoleDefinition, error) {
	rows, err := s.db.Query(`
SELECT name, role_name, description, role_type, permissions_json, assignable_scopes_json
FROM role_definitions ORDER BY name_key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []authz.CustomRoleDefinition{}
	for rows.Next() {
		role, err := decodeCustomRole(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, role)
	}
	return out, rows.Err()
}

// DeleteCustomRoleDefinition removes a custom role definition by bare id or path.
func (s *Store) DeleteCustomRoleDefinition(id string) (authz.CustomRoleDefinition, bool, error) {
	role, ok, err := s.GetCustomRoleDefinition(id)
	if err != nil || !ok {
		return authz.CustomRoleDefinition{}, ok, err
	}
	key := authz.RoleDefinitionIDName(role.Name)
	if _, err := s.db.Exec(`DELETE FROM role_definitions WHERE name_key = ?`, key); err != nil {
		return authz.CustomRoleDefinition{}, false, err
	}
	return role, true, nil
}
