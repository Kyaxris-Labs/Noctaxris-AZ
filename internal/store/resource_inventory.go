package store

import "sort"

// SubscriptionResource is an ARM-shaped resource record listed at
// subscription scope.
type SubscriptionResource struct {
	ID       string
	Name     string
	Type     string
	Location string
}

// ListSubscriptionResources returns the store-backed ARM resources in a
// subscription, including dedicated service tables and generic provider rows.
func (s *Store) ListSubscriptionResources(subID string) ([]SubscriptionResource, error) {
	out := []SubscriptionResource{}
	if s == nil || s.db == nil || subID == "" {
		return out, nil
	}
	seen := map[string]struct{}{}
	add := func(typ, rg, name, location string) {
		if typ == "" || name == "" {
			return
		}
		id := "/subscriptions/" + subID + "/resourceGroups/" + rg + "/providers/" + typ + "/" + name
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		out = append(out, SubscriptionResource{ID: id, Name: name, Type: typ, Location: location})
	}

	tables := []struct {
		table string
		typ   string
	}{
		{"storage_accounts", "Microsoft.Storage/storageAccounts"},
		{"keyvaults", "Microsoft.KeyVault/vaults"},
		{"eventhubs_namespaces", "Microsoft.EventHub/namespaces"},
		{"servicebus_namespaces", "Microsoft.ServiceBus/namespaces"},
		{"eventgrid_topics", "Microsoft.EventGrid/topics"},
		{"cosmos_accounts", "Microsoft.DocumentDB/databaseAccounts"},
		{"managed_identities", "Microsoft.ManagedIdentity/userAssignedIdentities"},
		{"appconfig_stores", "Microsoft.AppConfiguration/configurationStores"},
		{"function_apps", "Microsoft.Web/sites"},
	}
	for _, entry := range tables {
		rows, err := s.db.Query(`
SELECT resource_group, name, location FROM `+entry.table+`
WHERE subscription_id = ? ORDER BY resource_group, name`, subID)
		if err != nil {
			return nil, err
		}
		type record struct{ rg, name, location string }
		var batch []record
		for rows.Next() {
			var row record
			if err := rows.Scan(&row.rg, &row.name, &row.location); err != nil {
				_ = rows.Close()
				return nil, err
			}
			batch = append(batch, row)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if err := rows.Close(); err != nil {
			return nil, err
		}
		for _, row := range batch {
			add(entry.typ, row.rg, row.name, row.location)
		}
	}

	rows, err := s.db.Query(`
SELECT provider, resource_group, name, location FROM arm_lab_resources
WHERE subscription_id = ? ORDER BY provider, resource_group, name`, subID)
	if err != nil {
		return nil, err
	}
	type providerRecord struct{ typ, rg, name, location string }
	var providers []providerRecord
	for rows.Next() {
		var row providerRecord
		if err := rows.Scan(&row.typ, &row.rg, &row.name, &row.location); err != nil {
			_ = rows.Close()
			return nil, err
		}
		providers = append(providers, row)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	for _, row := range providers {
		add(row.typ, row.rg, row.name, row.location)
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Type != out[j].Type {
			return out[i].Type < out[j].Type
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}
