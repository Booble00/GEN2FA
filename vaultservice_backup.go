package main

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"gen2fa.local/desktop/internal/backupfile"
	"gen2fa.local/desktop/internal/vaultcrypto"
	"gen2fa.local/desktop/internal/vaultstore"
)

// backupEncryptedSnapshot returns a point-in-time copy of the encrypted vault
// envelope. It can be called while the vault is locked; if unlocked, it first
// verifies that the on-disk file still matches the active session snapshot.
func (s *VaultService) backupEncryptedSnapshot() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.pendingEnvelope) > 0 {
		return nil, errors.New("termina o cancela la creación pendiente de la bóveda antes de respaldar")
	}
	path, err := s.vaultPath()
	if err != nil {
		return nil, err
	}
	exists, err := vaultstore.Exists(path)
	if err != nil {
		return nil, fmt.Errorf("comprobar bóveda para respaldo: %w", err)
	}
	if !exists {
		return nil, errVaultNotFound
	}
	envelope, err := vaultstore.Read(path)
	if err != nil {
		return nil, fmt.Errorf("leer bóveda para respaldo: %w", err)
	}
	if err := vaultcrypto.ValidateSerializedVault(envelope); err != nil {
		wipeBytes(envelope)
		return nil, fmt.Errorf("la bóveda no tiene un formato verificable: %w", err)
	}
	if len(s.sessionPayload) > 0 || len(s.sessionDEK) > 0 || len(s.sessionEnvelope) > 0 {
		if len(s.sessionDEK) != 32 || !bytes.Equal(envelope, s.sessionEnvelope) {
			wipeBytes(envelope)
			return nil, errVaultChanged
		}
	}
	return envelope, nil
}

// restoreEncryptedBackup restores an already-validated encrypted envelope.
// Restoration is refused while the current vault is unlocked. If a vault file
// already exists, a complete encrypted pre-restore backup must be committed
// successfully before the existing file can be replaced.
func (s *VaultService) restoreEncryptedBackup(envelope []byte, backupDir, safetyBackupID string) error {
	if err := vaultcrypto.ValidateSerializedVault(envelope); err != nil {
		return fmt.Errorf("el archivo no contiene una bóveda GEN2FA compatible: %w", err)
	}
	if len(envelope) > vaultstore.MaxEnvelopeBytes {
		return vaultstore.ErrTooLarge
	}
	if filepath.Base(safetyBackupID) != safetyBackupID || safetyBackupID == "" {
		return errors.New("identificador de respaldo de seguridad no válido")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.sessionPayload) > 0 || len(s.sessionDEK) > 0 || len(s.sessionEnvelope) > 0 {
		return errors.New("bloquea la bóveda actual antes de restaurar otro respaldo")
	}
	if len(s.pendingEnvelope) > 0 {
		return errors.New("cancela primero la creación pendiente de la bóveda")
	}
	path, err := s.vaultPath()
	if err != nil {
		return err
	}
	exists, err := vaultstore.Exists(path)
	if err != nil {
		return fmt.Errorf("comprobar bóveda actual: %w", err)
	}
	if !exists {
		if err := vaultstore.CreateNewAtomic(path, envelope); err != nil {
			return fmt.Errorf("instalar la bóveda restaurada: %w", err)
		}
		return nil
	}

	current, err := vaultstore.Read(path)
	if err != nil {
		return fmt.Errorf("leer bóveda actual antes de restaurar: %w", err)
	}
	defer wipeBytes(current)

	// The safety copy preserves the exact current encrypted file, even if it is
	// damaged. This is intentionally done before replacing the active vault.
	safetyArchive, _, err := backupfile.Encode(current, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("preparar respaldo previo a la restauración: %w", err)
	}
	defer wipeBytes(safetyArchive)
	safetyPath := filepath.Join(backupDir, safetyBackupID)
	if err := vaultstore.CreateNewAtomic(safetyPath, safetyArchive); err != nil {
		return fmt.Errorf("no se pudo guardar el respaldo de seguridad previo; la bóveda actual no fue modificada: %w", err)
	}
	if err := vaultstore.ReplaceAtomic(path, envelope); err != nil {
		return fmt.Errorf("el respaldo previo quedó guardado, pero no se pudo instalar la bóveda restaurada: %w", err)
	}
	return nil
}
