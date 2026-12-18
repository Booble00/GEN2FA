package main

import (
	"bytes"
	"fmt"

	"gen2fa.local/desktop/internal/vaultcrypto"
	"gen2fa.local/desktop/internal/vaultstore"
)

// ChangeMasterPassword re-wraps the existing data-encryption key with a new
// password. Account ciphertext, DEK, recovery wrapper and recovery code remain
// unchanged. The updated envelope is committed atomically.
func (s *VaultService) ChangeMasterPassword(currentPassword, newPassword string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if err := s.requireUnlockedLocked(); err != nil {
		return err
	}

	path, err := s.vaultPath()
	if err != nil {
		return err
	}
	currentEnvelope, err := vaultstore.Read(path)
	if err != nil {
		return fmt.Errorf("leer bóveda antes de cambiar la contraseña: %w", err)
	}
	defer wipeBytes(currentEnvelope)

	if !bytes.Equal(currentEnvelope, s.sessionEnvelope) {
		return errVaultChanged
	}

	updatedEnvelope, err := vaultcrypto.ChangeMasterPassword(currentEnvelope, currentPassword, newPassword)
	if err != nil {
		return err
	}
	defer wipeBytes(updatedEnvelope)

	if err := vaultstore.ReplaceAtomic(path, updatedEnvelope); err != nil {
		return fmt.Errorf("guardar el cambio de contraseña: %w", err)
	}

	wipeBytes(s.sessionEnvelope)
	s.sessionEnvelope = append([]byte(nil), updatedEnvelope...)
	return nil
}
