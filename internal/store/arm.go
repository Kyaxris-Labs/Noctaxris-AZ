package store

import (
	"database/sql"
	"fmt"
	"strings"

	"github.com/Kyaxris-Labs/Noctaxris-AZ/internal/kernel/authz"
)

// ListPrincipalAliases implements authz.PrincipalAliasStore.
// Returns app registration objectId/appId and service principal id/appId for the same directory identity.
func (s *Store) ListPrincipalAliases(id string) ([]string, error) {
	id = strings.TrimSpace(id)
	if id == "" || s == nil || s.db == nil {
		return nil, nil
	}
	seen := map[string]struct{}{id: {}}
	out := []string{id}
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if _, ok := seen[v]; ok {
			return
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	if sp, ok, err := s.GetServicePrincipal(id); err != nil {
		return nil, err
	} else if ok {
		add(sp.ID)
		add(sp.AppID)
	}
	// Drain the apps query before further GetServicePrincipal calls; SQLite deadlocks
	// when a second query runs on the same connection while rows are still open.
	type appIDs struct{ objectID, appID string }
	var apps []appIDs
	rows, err := s.db.Query(`
SELECT COALESCE(NULLIF(object_id,''), app_id), app_id FROM entra_apps
WHERE app_id = ? OR object_id = ?`, id, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var row appIDs
		if err := rows.Scan(&row.objectID, &row.appID); err != nil {
			_ = rows.Close()
			return nil, err
		}
		apps = append(apps, row)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, row := range apps {
		add(row.objectID)
		add(row.appID)
		if sp, ok, err := s.GetServicePrincipal(row.appID); err != nil {
			return nil, err
		} else if ok {
			add(sp.ID)
			add(sp.AppID)
		}
	}
	return out, nil
}

// ListRoleAssignmentsForScope implements authz.AssignmentStore with exact scope match.
// Parent scopes are walked by authz.Evaluator.scopeChain; do not use SQL LIKE prefixes
// (sibling resource group names and LIKE wildcards would otherwise collide).
func (s *Store) ListRoleAssignmentsForScope(scope string) ([]authz.Assignment, error) {
	// ARM scopes are case-insensitive (resource group and resource names).
	rows, err := s.db.Query(`SELECT id, scope, role_definition_id, principal_id, principal_type FROM role_assignments WHERE scope = ? COLLATE NOCASE`, scope)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []authz.Assignment
	for rows.Next() {
		var a authz.Assignment
		if err := rows.Scan(&a.ID, &a.Scope, &a.RoleDefinitionID, &a.PrincipalID, &a.PrincipalType); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeleteRoleAssignment removes a role assignment by id.
func (s *Store) DeleteRoleAssignment(id string) (authz.Assignment, bool, error) {
	a, ok, err := s.GetRoleAssignment(id)
	if err != nil || !ok {
		return authz.Assignment{}, ok, err
	}
	if _, err := s.db.Exec(`DELETE FROM role_assignments WHERE id = ? COLLATE NOCASE`, id); err != nil {
		return authz.Assignment{}, false, err
	}
	return a, true, nil
}

// UpsertRoleAssignment stores a role assignment. Role assignment ids (ARM
// resource paths) compare case-insensitively.
func (s *Store) UpsertRoleAssignment(a authz.Assignment) error {
	pt := a.PrincipalType
	if pt == "" {
		pt = "ServicePrincipal"
	}
	var existingID string
	err := s.db.QueryRow(`SELECT id FROM role_assignments WHERE id = ? COLLATE NOCASE LIMIT 1`, a.ID).Scan(&existingID)
	if err == nil {
		_, err = s.db.Exec(`UPDATE role_assignments SET id=?, scope=?, role_definition_id=?, principal_id=?, principal_type=? WHERE id = ? COLLATE NOCASE`,
			a.ID, a.Scope, a.RoleDefinitionID, a.PrincipalID, pt, existingID)
		return err
	}
	if err != sql.ErrNoRows {
		return err
	}
	_, err = s.db.Exec(`
INSERT INTO role_assignments (id, scope, role_definition_id, principal_id, principal_type)
VALUES (?, ?, ?, ?, ?)`,
		a.ID, a.Scope, a.RoleDefinitionID, a.PrincipalID, pt)
	return err
}

// GetRoleAssignment loads one assignment.
func (s *Store) GetRoleAssignment(id string) (authz.Assignment, bool, error) {
	var a authz.Assignment
	err := s.db.QueryRow(`SELECT id, scope, role_definition_id, principal_id, principal_type FROM role_assignments WHERE id = ? COLLATE NOCASE`, id).
		Scan(&a.ID, &a.Scope, &a.RoleDefinitionID, &a.PrincipalID, &a.PrincipalType)
	if err == sql.ErrNoRows {
		return authz.Assignment{}, false, nil
	}
	if err != nil {
		return authz.Assignment{}, false, err
	}
	return a, true, nil
}

// GetSubscription returns subscription metadata.
func (s *Store) GetSubscription(id string) (displayName, state, tenantID string, ok bool, err error) {
	err = s.db.QueryRow(`SELECT display_name, state, tenant_id FROM subscriptions WHERE id = ? COLLATE NOCASE`, id).
		Scan(&displayName, &state, &tenantID)
	if err == sql.ErrNoRows {
		return "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", false, err
	}
	return displayName, state, tenantID, true, nil
}

// PutSubscription inserts or updates a subscription row.
func (s *Store) PutSubscription(id, displayName, state, tenantID string) error {
	id = strings.TrimSpace(id)
	if id == "" {
		return fmt.Errorf("subscription id is required")
	}
	if state == "" {
		state = "Enabled"
	}
	if displayName == "" {
		displayName = id
	}
	_, err := s.db.Exec(`
INSERT INTO subscriptions (id, display_name, state, tenant_id)
VALUES (?, ?, ?, ?)
ON CONFLICT(id) DO UPDATE SET display_name=excluded.display_name, state=excluded.state, tenant_id=excluded.tenant_id`,
		id, displayName, state, tenantID)
	return err
}

// UpsertResourceGroup creates or updates a resource group.
func (s *Store) UpsertResourceGroup(subID, name, location string) error {
	_, err := s.db.Exec(`
INSERT INTO resource_groups (subscription_id, name, location) VALUES (?, ?, ?)
ON CONFLICT(subscription_id, name) DO UPDATE SET location=excluded.location`,
		subID, name, location)
	return err
}

// GetResourceGroup loads a resource group.
func (s *Store) GetResourceGroup(subID, name string) (location string, ok bool, err error) {
	err = s.db.QueryRow(`SELECT location FROM resource_groups WHERE subscription_id = ? COLLATE NOCASE AND name = ? COLLATE NOCASE`, subID, name).
		Scan(&location)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return location, true, nil
}

// ListResourceGroups lists RGs in a subscription.
func (s *Store) ListResourceGroups(subID string) ([]struct{ Name, Location string }, error) {
	rows, err := s.db.Query(`SELECT name, location FROM resource_groups WHERE subscription_id = ? COLLATE NOCASE ORDER BY name`, subID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []struct{ Name, Location string }
	for rows.Next() {
		var n, loc string
		if err := rows.Scan(&n, &loc); err != nil {
			return nil, err
		}
		out = append(out, struct{ Name, Location string }{n, loc})
	}
	return out, rows.Err()
}

// RequireDB is a compile-time helper for unused import hygiene in generated code.
func RequireDB() error {
	if false {
		return fmt.Errorf("unused")
	}
	return nil
}
