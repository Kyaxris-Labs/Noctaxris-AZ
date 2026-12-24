package authz

import "strings"

// Permission is one permissions block of an Azure RBAC role definition.
type Permission struct {
	Actions        []string `json:"actions"`
	NotActions     []string `json:"notActions"`
	DataActions    []string `json:"dataActions"`
	NotDataActions []string `json:"notDataActions"`
}

// CustomRoleDefinition is a stored custom RBAC role definition.
type CustomRoleDefinition struct {
	Name             string       `json:"name"`
	RoleName         string       `json:"roleName"`
	Description      string       `json:"description"`
	Type             string       `json:"type"`
	Permissions      []Permission `json:"permissions"`
	AssignableScopes []string     `json:"assignableScopes"`
}

// RoleDefinitionStore resolves custom role definitions that are not built in.
// *store.Store implements this interface. Evaluators fall back to built-in
// behavior when the assignment store does not implement it.
type RoleDefinitionStore interface {
	GetCustomRoleDefinition(id string) (CustomRoleDefinition, bool, error)
}

// RoleDefinitionIDName returns the case-normalized last path segment of an
// ARM role definition id. Both bare names/GUIDs and full roleDefinitions
// paths normalize to the same key.
func RoleDefinitionIDName(id string) string {
	id = strings.TrimSpace(id)
	if i := strings.LastIndex(id, "/"); i >= 0 {
		id = id[i+1:]
	}
	return strings.ToLower(strings.TrimSpace(id))
}

// wildcardMatch matches an Azure RBAC action pattern against an action.
// Matching is case-insensitive and * matches any sequence of characters.
func wildcardMatch(pattern, value string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	value = strings.ToLower(strings.TrimSpace(value))
	if pattern == "" || value == "" {
		return false
	}
	p, v := 0, 0
	star := -1
	matched := 0
	for v < len(value) {
		switch {
		case p < len(pattern) && pattern[p] == value[v]:
			p++
			v++
		case p < len(pattern) && pattern[p] == '*':
			star = p
			matched = v
			p++
		case star != -1:
			p = star + 1
			matched++
			v = matched
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func matchesAnyPattern(patterns []string, action string) bool {
	for _, pattern := range patterns {
		if wildcardMatch(pattern, action) {
			return true
		}
	}
	return false
}

func customRoleGrants(role CustomRoleDefinition, action string) bool {
	act := strings.ToLower(strings.TrimSpace(action))
	if act == "" {
		return false
	}
	dataPlane := isDedicatedDataPlaneAction(act)
	for _, perm := range role.Permissions {
		if dataPlane {
			if matchesAnyPattern(perm.NotDataActions, act) {
				return false
			}
			continue
		}
		if matchesAnyPattern(perm.NotActions, act) {
			return false
		}
	}
	for _, perm := range role.Permissions {
		patterns := perm.Actions
		if dataPlane {
			patterns = perm.DataActions
		}
		if matchesAnyPattern(patterns, act) {
			return true
		}
	}
	return false
}

func (e *Evaluator) customRoleStore() (RoleDefinitionStore, bool) {
	if e == nil || e.Assignments == nil {
		return nil, false
	}
	st, ok := e.Assignments.(RoleDefinitionStore)
	return st, ok
}

func (e *Evaluator) roleGrants(roleDefID, action string) (bool, error) {
	granted, builtIn := builtInRoleGrants(roleDefID, action)
	if builtIn {
		return granted, nil
	}
	st, ok := e.customRoleStore()
	if !ok {
		return false, nil
	}
	name := RoleDefinitionIDName(roleDefID)
	if name == "" {
		return false, nil
	}
	role, found, err := st.GetCustomRoleDefinition(name)
	if err != nil {
		return false, err
	}
	if !found {
		return false, nil
	}
	return customRoleGrants(role, action), nil
}
