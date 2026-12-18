package main

import (
	"errors"
	"strings"
)

// UpdateAccountsOrganization applies one group and tag set to every selected
// account in a single encrypted-vault write. The operation is all-or-nothing.
func (s *VaultService) UpdateAccountsOrganization(ids []string, groupID string, tags []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return err
	}
	defer wipeVaultAccountSecrets(payload.Accounts)

	selected, err := selectedAccountIDs(payload.Accounts, ids)
	if err != nil {
		return err
	}
	if groupID != "" && findGroup(payload.Groups, groupID) < 0 {
		return errors.New("el grupo seleccionado ya no existe")
	}
	normalizedTags, err := normalizeAccountTags(tags)
	if err != nil {
		return err
	}
	for i := range payload.Accounts {
		if _, ok := selected[payload.Accounts[i].ID]; !ok {
			continue
		}
		payload.Accounts[i].GroupID = groupID
		payload.Accounts[i].Tags = append([]string(nil), normalizedTags...)
	}
	return s.persistPayloadLocked(payload)
}

// SetAccountsFavorite updates the favorite state for a selected set in one
// transaction. It rejects missing and repeated IDs instead of partially acting.
func (s *VaultService) SetAccountsFavorite(ids []string, favorite bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return err
	}
	defer wipeVaultAccountSecrets(payload.Accounts)

	selected, err := selectedAccountIDs(payload.Accounts, ids)
	if err != nil {
		return err
	}
	for i := range payload.Accounts {
		if _, ok := selected[payload.Accounts[i].ID]; ok {
			payload.Accounts[i].Favorite = favorite
		}
	}
	return s.persistPayloadLocked(payload)
}

// DeleteAccounts removes a selection atomically. SortOrder is compacted so the
// persisted manual order remains unique and contiguous after deletion.
func (s *VaultService) DeleteAccounts(ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return err
	}

	selected, err := selectedAccountIDs(payload.Accounts, ids)
	if err != nil {
		wipeVaultAccountSecrets(payload.Accounts)
		return err
	}
	kept := make([]vaultAccount, 0, len(payload.Accounts)-len(selected))
	for i := range payload.Accounts {
		account := payload.Accounts[i]
		if _, remove := selected[account.ID]; remove {
			account.Secret = ""
			payload.Accounts[i].Secret = ""
			continue
		}
		kept = append(kept, account)
	}
	// Clear the old backing slice before replacing it; the retained records
	// have their own struct copies and are wiped by the deferred cleanup below.
	for i := range payload.Accounts {
		payload.Accounts[i].Secret = ""
	}
	payload.Accounts = kept
	defer wipeVaultAccountSecrets(payload.Accounts)
	for i := range payload.Accounts {
		payload.Accounts[i].SortOrder = i
	}
	return s.persistPayloadLocked(payload)
}

func selectedAccountIDs(accounts []vaultAccount, ids []string) (map[string]struct{}, error) {
	if len(ids) == 0 || len(ids) > maxAccounts {
		return nil, errors.New("selecciona al menos un autenticador")
	}
	selected := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if len(id) != 32 || strings.TrimSpace(id) != id {
			return nil, errors.New("la selección contiene un identificador de autenticador no válido")
		}
		if _, exists := selected[id]; exists {
			return nil, errors.New("la selección contiene autenticadores repetidos")
		}
		selected[id] = struct{}{}
	}
	for _, account := range accounts {
		delete(selected, account.ID)
	}
	if len(selected) != 0 {
		return nil, errors.New("uno o más autenticadores seleccionados ya no existen")
	}
	for _, id := range ids {
		selected[id] = struct{}{}
	}
	return selected, nil
}
