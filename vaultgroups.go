package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// GroupView exposes only organization metadata. It never contains OTP secrets.
type GroupView struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Icon         string `json:"icon"`
	SortOrder    int    `json:"sortOrder"`
	AccountCount int    `json:"accountCount"`
}

// ListGroups returns custom groups in their persisted display order.
func (s *VaultService) ListGroups() ([]GroupView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return nil, err
	}
	defer wipeVaultAccountSecrets(payload.Accounts)
	counts := make(map[string]int, len(payload.Groups))
	for i := range payload.Accounts {
		if payload.Accounts[i].GroupID != "" {
			counts[payload.Accounts[i].GroupID]++
		}
		payload.Accounts[i].Secret = ""
	}
	groups := append([]vaultGroup(nil), payload.Groups...)
	sort.SliceStable(groups, func(i, j int) bool { return groups[i].SortOrder < groups[j].SortOrder })
	views := make([]GroupView, 0, len(groups))
	for _, group := range groups {
		views = append(views, GroupView{ID: group.ID, Name: group.Name, Icon: group.Icon, SortOrder: group.SortOrder, AccountCount: counts[group.ID]})
	}
	return views, nil
}

// CreateGroup creates a named organization group in the encrypted vault.
func (s *VaultService) CreateGroup(name, icon string) (GroupView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return GroupView{}, err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return GroupView{}, err
	}
	defer wipeVaultAccountSecrets(payload.Accounts)
	if len(payload.Groups) >= 500 {
		return GroupView{}, errors.New("se alcanzó el máximo de 500 grupos")
	}
	name, err = normalizeDisplayField(name, false)
	if err != nil {
		return GroupView{}, err
	}
	if len([]rune(name)) > 48 {
		return GroupView{}, errors.New("el nombre del grupo no puede superar 48 caracteres")
	}
	if !isAllowedAccountIcon(icon) {
		return GroupView{}, errors.New("el icono seleccionado no está permitido")
	}
	if groupNameExists(payload.Groups, name, "") {
		return GroupView{}, errors.New("ya existe un grupo con ese nombre")
	}
	var rawID [16]byte
	if _, err := rand.Read(rawID[:]); err != nil {
		return GroupView{}, fmt.Errorf("generar identificador de grupo: %w", err)
	}
	group := vaultGroup{ID: hex.EncodeToString(rawID[:]), Name: name, Icon: icon, SortOrder: nextGroupSortOrder(payload.Groups)}
	payload.Groups = append(payload.Groups, group)
	if err := s.persistPayloadLocked(payload); err != nil {
		return GroupView{}, err
	}
	return GroupView{ID: group.ID, Name: group.Name, Icon: group.Icon, SortOrder: group.SortOrder}, nil
}

// UpdateGroup changes the name and icon without altering assigned accounts.
func (s *VaultService) UpdateGroup(id, name, icon string) error {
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
	index := findGroup(payload.Groups, id)
	if index < 0 {
		return errors.New("no se encontró el grupo solicitado")
	}
	name, err = normalizeDisplayField(name, false)
	if err != nil {
		return err
	}
	if len([]rune(name)) > 48 {
		return errors.New("el nombre del grupo no puede superar 48 caracteres")
	}
	if !isAllowedAccountIcon(icon) {
		return errors.New("el icono seleccionado no está permitido")
	}
	if groupNameExists(payload.Groups, name, id) {
		return errors.New("ya existe otro grupo con ese nombre")
	}
	payload.Groups[index].Name = name
	payload.Groups[index].Icon = icon
	return s.persistPayloadLocked(payload)
}

// DeleteGroup removes a group and safely leaves its accounts unassigned.
func (s *VaultService) DeleteGroup(id string) error {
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
	index := findGroup(payload.Groups, id)
	if index < 0 {
		return errors.New("no se encontró el grupo solicitado")
	}
	for i := range payload.Accounts {
		if payload.Accounts[i].GroupID == id {
			payload.Accounts[i].GroupID = ""
		}
	}
	payload.Groups = append(payload.Groups[:index], payload.Groups[index+1:]...)
	for i := range payload.Groups {
		payload.Groups[i].SortOrder = i
	}
	return s.persistPayloadLocked(payload)
}

// SetGroupOrder requires every group exactly once so filters cannot cause a
// partial reorder to silently discard a group from the persisted order.
func (s *VaultService) SetGroupOrder(ids []string) error {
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
	if len(ids) != len(payload.Groups) {
		return errors.New("el nuevo orden debe incluir todos los grupos")
	}
	positions := make(map[string]int, len(ids))
	for position, id := range ids {
		if id == "" {
			return errors.New("el orden contiene un identificador vacío")
		}
		if _, exists := positions[id]; exists {
			return errors.New("el orden contiene grupos repetidos")
		}
		positions[id] = position
	}
	for i := range payload.Groups {
		position, exists := positions[payload.Groups[i].ID]
		if !exists {
			return errors.New("el nuevo orden no coincide con los grupos de la bóveda")
		}
		payload.Groups[i].SortOrder = position
	}
	return s.persistPayloadLocked(payload)
}

// UpdateAccountOrganization atomically updates the selected group and tags.
func (s *VaultService) UpdateAccountOrganization(id, groupID string, tags []string) error {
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
	accountIndex := findAccount(payload.Accounts, id)
	if accountIndex < 0 {
		return errors.New("no se encontró el autenticador solicitado")
	}
	if groupID != "" && findGroup(payload.Groups, groupID) < 0 {
		return errors.New("el grupo seleccionado ya no existe")
	}
	normalizedTags, err := normalizeAccountTags(tags)
	if err != nil {
		return err
	}
	payload.Accounts[accountIndex].GroupID = groupID
	payload.Accounts[accountIndex].Tags = normalizedTags
	return s.persistPayloadLocked(payload)
}

func findGroup(groups []vaultGroup, id string) int {
	for i := range groups {
		if groups[i].ID == id {
			return i
		}
	}
	return -1
}

func nextGroupSortOrder(groups []vaultGroup) int {
	maxOrder := -1
	for _, group := range groups {
		if group.SortOrder > maxOrder {
			maxOrder = group.SortOrder
		}
	}
	return maxOrder + 1
}

func groupNameExists(groups []vaultGroup, name, exceptID string) bool {
	for _, group := range groups {
		if group.ID != exceptID && strings.EqualFold(strings.TrimSpace(group.Name), strings.TrimSpace(name)) {
			return true
		}
	}
	return false
}
