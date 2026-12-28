package store

// DeleteResourceGroup deletes a resource group row for the subscription.
func (s *Store) DeleteResourceGroup(subID, name string) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM resource_groups WHERE subscription_id = ? AND name = ?`, subID, name)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
