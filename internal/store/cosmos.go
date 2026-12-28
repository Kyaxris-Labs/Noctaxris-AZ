package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"strings"
)

// CosmosAccountKeys holds the four distinct Cosmos DB master keys for an account.
type CosmosAccountKeys struct {
	Primary           string
	Secondary         string
	PrimaryReadOnly   string
	SecondaryReadOnly string
}

func generateCosmosKey() (string, error) {
	keyBytes := make([]byte, 32)
	if _, err := rand.Read(keyBytes); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(keyBytes), nil
}

func unsealOptionalCosmosKey(s *Store, sealed []byte) (string, error) {
	if len(sealed) == 0 {
		return "", nil
	}
	raw, err := Unseal(s.master, sealed)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func uniqueCosmosKey(existing ...string) (string, error) {
	for i := 0; i < 16; i++ {
		key, err := generateCosmosKey()
		if err != nil {
			return "", err
		}
		dup := false
		for _, e := range existing {
			if e != "" && key == e {
				dup = true
				break
			}
		}
		if !dup {
			return key, nil
		}
	}
	return generateCosmosKey()
}

// ensureCosmosAccountKeys unseals all four keys, generating and persisting any
// missing legacy key columns so every key endpoint returns stable distinct keys.
func (s *Store) ensureCosmosAccountKeys(sub, rg, name string, sealed1, sealed2, sealed3, sealed4 []byte) (CosmosAccountKeys, error) {
	var keys CosmosAccountKeys
	var err error
	if keys.Primary, err = unsealOptionalCosmosKey(s, sealed1); err != nil {
		return CosmosAccountKeys{}, err
	}
	if keys.Secondary, err = unsealOptionalCosmosKey(s, sealed2); err != nil {
		return CosmosAccountKeys{}, err
	}
	if keys.PrimaryReadOnly, err = unsealOptionalCosmosKey(s, sealed3); err != nil {
		return CosmosAccountKeys{}, err
	}
	if keys.SecondaryReadOnly, err = unsealOptionalCosmosKey(s, sealed4); err != nil {
		return CosmosAccountKeys{}, err
	}
	changed := false
	fill := func(dst *string) error {
		if *dst != "" {
			return nil
		}
		key, err := uniqueCosmosKey(keys.Primary, keys.Secondary, keys.PrimaryReadOnly, keys.SecondaryReadOnly)
		if err != nil {
			return err
		}
		*dst = key
		changed = true
		return nil
	}
	if keys.Primary == "" {
		// Primary is always present on rows created by this store; generate for safety.
		if err := fill(&keys.Primary); err != nil {
			return CosmosAccountKeys{}, err
		}
	}
	if err := fill(&keys.Secondary); err != nil {
		return CosmosAccountKeys{}, err
	}
	if err := fill(&keys.PrimaryReadOnly); err != nil {
		return CosmosAccountKeys{}, err
	}
	if err := fill(&keys.SecondaryReadOnly); err != nil {
		return CosmosAccountKeys{}, err
	}
	if !changed {
		return keys, nil
	}
	seal := func(v string) ([]byte, error) { return Seal(s.master, []byte(v)) }
	s1, err := seal(keys.Primary)
	if err != nil {
		return CosmosAccountKeys{}, err
	}
	s2, err := seal(keys.Secondary)
	if err != nil {
		return CosmosAccountKeys{}, err
	}
	s3, err := seal(keys.PrimaryReadOnly)
	if err != nil {
		return CosmosAccountKeys{}, err
	}
	s4, err := seal(keys.SecondaryReadOnly)
	if err != nil {
		return CosmosAccountKeys{}, err
	}
	_, err = s.db.Exec(`
UPDATE cosmos_accounts
SET key_sealed = ?, secondary_key_sealed = ?, primary_readonly_key_sealed = ?, secondary_readonly_key_sealed = ?
WHERE subscription_id = ? AND resource_group = ? AND name = ?`, s1, s2, s3, s4, sub, rg, name)
	if err != nil {
		return CosmosAccountKeys{}, err
	}
	return keys, nil
}

func (s *Store) loadCosmosAccountKeysIn(sub, rg, name string) (location string, keys CosmosAccountKeys, ok bool, err error) {
	var sealed1, sealed2, sealed3, sealed4 []byte
	err = s.db.QueryRow(`
SELECT location, key_sealed, secondary_key_sealed, primary_readonly_key_sealed, secondary_readonly_key_sealed
FROM cosmos_accounts
WHERE subscription_id = ? AND resource_group = ? AND name = ?`, sub, rg, name).
		Scan(&location, &sealed1, &sealed2, &sealed3, &sealed4)
	if err == sql.ErrNoRows {
		return "", CosmosAccountKeys{}, false, nil
	}
	if err != nil {
		return "", CosmosAccountKeys{}, false, err
	}
	keys, err = s.ensureCosmosAccountKeys(sub, rg, name, sealed1, sealed2, sealed3, sealed4)
	if err != nil {
		return "", CosmosAccountKeys{}, false, err
	}
	return location, keys, true, nil
}

// UpsertCosmosAccount creates a Cosmos account with four sealed master keys.
// Updating an existing account preserves its keys and returns the primary key.
func (s *Store) UpsertCosmosAccount(sub, rg, name, location string) (primaryKey string, err error) {
	if location == "" {
		location = "eastus"
	}
	if _, keys, ok, err := s.loadCosmosAccountKeysIn(sub, rg, name); err != nil {
		return "", err
	} else if ok {
		if _, err := s.db.Exec(`
UPDATE cosmos_accounts SET location = ? WHERE subscription_id = ? AND resource_group = ? AND name = ?`,
			location, sub, rg, name); err != nil {
			return "", err
		}
		return keys.Primary, nil
	}
	var keys CosmosAccountKeys
	if keys.Primary, err = uniqueCosmosKey(); err != nil {
		return "", err
	}
	if keys.Secondary, err = uniqueCosmosKey(keys.Primary); err != nil {
		return "", err
	}
	if keys.PrimaryReadOnly, err = uniqueCosmosKey(keys.Primary, keys.Secondary); err != nil {
		return "", err
	}
	if keys.SecondaryReadOnly, err = uniqueCosmosKey(keys.Primary, keys.Secondary, keys.PrimaryReadOnly); err != nil {
		return "", err
	}
	seal := func(v string) ([]byte, error) { return Seal(s.master, []byte(v)) }
	s1, err := seal(keys.Primary)
	if err != nil {
		return "", err
	}
	s2, err := seal(keys.Secondary)
	if err != nil {
		return "", err
	}
	s3, err := seal(keys.PrimaryReadOnly)
	if err != nil {
		return "", err
	}
	s4, err := seal(keys.SecondaryReadOnly)
	if err != nil {
		return "", err
	}
	_, err = s.db.Exec(`
INSERT INTO cosmos_accounts
 (subscription_id, resource_group, name, location, key_sealed, secondary_key_sealed, primary_readonly_key_sealed, secondary_readonly_key_sealed)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, sub, rg, name, location, s1, s2, s3, s4)
	return keys.Primary, err
}

// GetCosmosAccount loads account location and primary key.
func (s *Store) GetCosmosAccount(sub, rg, name string) (location, key string, ok bool, err error) {
	location, keys, ok, err := s.loadCosmosAccountKeysIn(sub, rg, name)
	if err != nil || !ok {
		return "", "", false, err
	}
	return location, keys.Primary, true, nil
}

// GetCosmosAccountKeys loads account location and all four master keys.
func (s *Store) GetCosmosAccountKeys(sub, rg, name string) (location string, keys CosmosAccountKeys, ok bool, err error) {
	return s.loadCosmosAccountKeysIn(sub, rg, name)
}

// GetCosmosAccountByName loads by account name.
func (s *Store) GetCosmosAccountByName(name string) (sub, rg, location, key string, ok bool, err error) {
	var sealed1, sealed2, sealed3, sealed4 []byte
	err = s.db.QueryRow(`
SELECT subscription_id, resource_group, location, key_sealed, secondary_key_sealed,
       primary_readonly_key_sealed, secondary_readonly_key_sealed
FROM cosmos_accounts WHERE name = ? LIMIT 1`, name).
		Scan(&sub, &rg, &location, &sealed1, &sealed2, &sealed3, &sealed4)
	if err == sql.ErrNoRows {
		return "", "", "", "", false, nil
	}
	if err != nil {
		return "", "", "", "", false, err
	}
	keys, err := s.ensureCosmosAccountKeys(sub, rg, name, sealed1, sealed2, sealed3, sealed4)
	if err != nil {
		return "", "", "", "", false, err
	}
	return sub, rg, location, keys.Primary, true, nil
}

// GetCosmosAccountKeysByName loads all four keys by account name.
func (s *Store) GetCosmosAccountKeysByName(name string) (sub, rg, location string, keys CosmosAccountKeys, ok bool, err error) {
	var sealed1, sealed2, sealed3, sealed4 []byte
	err = s.db.QueryRow(`
SELECT subscription_id, resource_group, location, key_sealed, secondary_key_sealed,
       primary_readonly_key_sealed, secondary_readonly_key_sealed
FROM cosmos_accounts WHERE name = ? LIMIT 1`, name).
		Scan(&sub, &rg, &location, &sealed1, &sealed2, &sealed3, &sealed4)
	if err == sql.ErrNoRows {
		return "", "", "", CosmosAccountKeys{}, false, nil
	}
	if err != nil {
		return "", "", "", CosmosAccountKeys{}, false, err
	}
	keys, err = s.ensureCosmosAccountKeys(sub, rg, name, sealed1, sealed2, sealed3, sealed4)
	if err != nil {
		return "", "", "", CosmosAccountKeys{}, false, err
	}
	return sub, rg, location, keys, true, nil
}

// CosmosAccountRecord is a Cosmos DB ARM account row without key material.
type CosmosAccountRecord struct {
	SubscriptionID string
	ResourceGroup  string
	Name           string
	Location       string
}

// ListCosmosAccounts lists Cosmos accounts in a subscription and optional resource group.
func (s *Store) ListCosmosAccounts(subscriptionID, resourceGroup string) ([]CosmosAccountRecord, error) {
	q := `SELECT subscription_id, resource_group, name, location FROM cosmos_accounts`
	args := []any{}
	if strings.TrimSpace(resourceGroup) != "" {
		q += ` WHERE subscription_id = ? AND resource_group = ?`
		args = append(args, subscriptionID, resourceGroup)
	} else if strings.TrimSpace(subscriptionID) != "" {
		q += ` WHERE subscription_id = ?`
		args = append(args, subscriptionID)
	}
	q += ` ORDER BY name`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CosmosAccountRecord
	for rows.Next() {
		var rec CosmosAccountRecord
		if err := rows.Scan(&rec.SubscriptionID, &rec.ResourceGroup, &rec.Name, &rec.Location); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// CreateCosmosDatabase creates a database.
func (s *Store) CreateCosmosDatabase(account, name string) error {
	_, err := s.db.Exec(`INSERT OR IGNORE INTO cosmos_databases (account, name) VALUES (?, ?)`, account, name)
	return err
}

// ListCosmosDatabases returns database names for an account.
func (s *Store) ListCosmosDatabases(account string) ([]string, error) {
	rows, err := s.db.Query(`SELECT name FROM cosmos_databases WHERE account = ? ORDER BY name`, account)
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

// CreateCosmosContainer creates a container.
func (s *Store) CreateCosmosContainer(account, database, name, partitionKey string) error {
	partitionKey = strings.TrimSpace(partitionKey)
	if partitionKey == "" {
		partitionKey = "/id"
	}
	if !strings.HasPrefix(partitionKey, "/") {
		partitionKey = "/" + partitionKey
	}
	_, err := s.db.Exec(`
INSERT INTO cosmos_containers (account, database_name, name, partition_key)
VALUES (?, ?, ?, ?)
ON CONFLICT(account, database_name, name) DO UPDATE SET partition_key=excluded.partition_key`,
		account, database, name, partitionKey)
	return err
}

// GetCosmosContainer loads a container's stored partition key path.
func (s *Store) GetCosmosContainer(account, database, container string) (partitionKey string, ok bool, err error) {
	err = s.db.QueryRow(`
SELECT partition_key FROM cosmos_containers
WHERE account = ? AND database_name = ? AND name = ?`, account, database, container).Scan(&partitionKey)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return partitionKey, true, nil
}

// CosmosContainerRecord is a stored container with its partition key path.
type CosmosContainerRecord struct {
	Name         string
	PartitionKey string
}

// ListCosmosContainers returns containers and partition key paths for a database.
func (s *Store) ListCosmosContainers(account, database string) ([]CosmosContainerRecord, error) {
	rows, err := s.db.Query(`
SELECT name, partition_key FROM cosmos_containers
WHERE account = ? AND database_name = ? ORDER BY name`, account, database)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CosmosContainerRecord
	for rows.Next() {
		var rec CosmosContainerRecord
		if err := rows.Scan(&rec.Name, &rec.PartitionKey); err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return out, rows.Err()
}

// UpsertCosmosItem upserts an item.
func (s *Store) UpsertCosmosItem(account, database, container, id, pk, bodyJSON string) error {
	_, err := s.db.Exec(`
INSERT INTO cosmos_items (account, database_name, container, id, partition_key_value, body_json)
VALUES (?, ?, ?, ?, ?, ?)
ON CONFLICT(account, database_name, container, id, partition_key_value) DO UPDATE SET body_json=excluded.body_json`,
		account, database, container, id, pk, bodyJSON)
	return err
}

// GetCosmosItem point-reads an item.
func (s *Store) GetCosmosItem(account, database, container, id, pk string) (string, bool, error) {
	var body string
	err := s.db.QueryRow(`
SELECT body_json FROM cosmos_items
WHERE account = ? AND database_name = ? AND container = ? AND id = ? AND partition_key_value = ?`,
		account, database, container, id, pk).Scan(&body)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return body, true, nil
}

// QueryCosmosItemsByID equality query on id.
func (s *Store) QueryCosmosItemsByID(account, database, container, id string) ([]string, error) {
	rows, err := s.db.Query(`
SELECT body_json FROM cosmos_items
WHERE account = ? AND database_name = ? AND container = ? AND id = ?`,
		account, database, container, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		out = append(out, body)
	}
	return out, rows.Err()
}

// ListCosmosItems returns current item bodies in a container (latest-version change-feed lite).
func (s *Store) ListCosmosItems(account, database, container string) ([]string, error) {
	rows, err := s.db.Query(`
SELECT body_json FROM cosmos_items
WHERE account = ? AND database_name = ? AND container = ?
ORDER BY id, partition_key_value`,
		account, database, container)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var body string
		if err := rows.Scan(&body); err != nil {
			return nil, err
		}
		out = append(out, body)
	}
	if out == nil {
		out = []string{}
	}
	return out, rows.Err()
}
