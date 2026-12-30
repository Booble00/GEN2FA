package vaultpending

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gen2fa.local/desktop/internal/vaultcrypto"
	"gen2fa.local/desktop/internal/vaultstore"
)

const (
	pendingFormat       = "GEN2FA-PENDING-VAULT"
	pendingVersion      = 1
	maxPendingFileBytes = 1 << 20
	maxRecoveryDataSize = 4 << 10
)

var (
	ErrInvalidVaultID = errors.New("pending vault identifier is invalid")
	ErrInvalidPending = errors.New("pending vault data is invalid")
	ErrPendingExists  = errors.New("different pending vault data already exists")
	ErrVaultConflict  = errors.New("a different vault already exists at the destination")
)

type pendingRecord struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	StorageID  string `json:"storage_id"`
	EnvelopeID string `json:"envelope_id"`
	Vault      []byte `json:"vault"`
	Recovery   []byte `json:"recovery"`
}

func pendingPath(configDir, id string) (string, error) {
	if configDir == "" {
		return "", ErrInvalidVaultID
	}
	if id == "legacy" {
		return filepath.Join(configDir, "GEN2FA", "creation.pending"), nil
	}
	if len(id) != 32 || strings.ToLower(id) != id {
		return "", ErrInvalidVaultID
	}

	var decoded [16]byte
	if _, err := hex.Decode(decoded[:], []byte(id)); err != nil {
		return "", ErrInvalidVaultID
	}

	return filepath.Join(
		configDir,
		"GEN2FA",
		"vaults",
		id,
		"creation.pending",
	), nil
}

// Save atomically stores the encrypted vault and encrypted recovery material
// in one restricted file.
func Save(configDir, id string, serializedVault, recoveryData []byte) error {
	path, err := pendingPath(configDir, id)
	if err != nil {
		return err
	}

	if len(serializedVault) == 0 || len(serializedVault) > vaultstore.MaxEnvelopeBytes {
		return vaultstore.ErrTooLarge
	}
	if len(recoveryData) == 0 || len(recoveryData) > maxRecoveryDataSize {
		return ErrInvalidPending
	}

	envelopeID, err := vaultcrypto.EnvelopeVaultID(serializedVault)
	if err != nil {
		return fmt.Errorf("validate pending vault envelope: %w", err)
	}

	record := pendingRecord{
		Format:     pendingFormat,
		Version:    pendingVersion,
		StorageID:  id,
		EnvelopeID: envelopeID,
		Vault:      append([]byte(nil), serializedVault...),
		Recovery:   append([]byte(nil), recoveryData...),
	}

	data, err := json.Marshal(record)
	wipe(record.Vault)
	wipe(record.Recovery)
	if err != nil {
		return fmt.Errorf("serialize pending vault: %w", err)
	}
	defer wipe(data)

	if len(data) == 0 || len(data) > maxPendingFileBytes {
		return ErrInvalidPending
	}

	exists, err := vaultstore.Exists(path)
	if err != nil {
		return err
	}

	if exists {
		existingVault, existingRecovery, err := Load(configDir, id)
		if err != nil {
			return err
		}
		defer wipe(existingVault)
		defer wipe(existingRecovery)

		if bytes.Equal(existingVault, serializedVault) &&
			bytes.Equal(existingRecovery, recoveryData) {
			return nil
		}
		return ErrPendingExists
	}

	if err := vaultstore.CreateNewAtomic(path, data); err != nil {
		return fmt.Errorf("save pending vault atomically: %w", err)
	}

	return nil
}

// Load reads and validates the complete pending record.
// The caller owns and must wipe the returned byte slices.
func Load(configDir, id string) ([]byte, []byte, error) {
	path, err := pendingPath(configDir, id)
	if err != nil {
		return nil, nil, err
	}

	data, err := vaultstore.Read(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read pending vault: %w", err)
	}
	defer wipe(data)

	if len(data) == 0 || len(data) > maxPendingFileBytes {
		return nil, nil, ErrInvalidPending
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	var record pendingRecord
	defer func() {
		wipe(record.Vault)
		wipe(record.Recovery)
	}()
	if err := decoder.Decode(&record); err != nil {
		return nil, nil, ErrInvalidPending
	}

	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, nil, ErrInvalidPending
	}

	if record.Format != pendingFormat ||
		record.Version != pendingVersion ||
		record.StorageID != id ||
		len(record.Vault) == 0 ||
		len(record.Vault) > vaultstore.MaxEnvelopeBytes ||
		len(record.Recovery) == 0 ||
		len(record.Recovery) > maxRecoveryDataSize {
		return nil, nil, ErrInvalidPending
	}

	envelopeID, err := vaultcrypto.EnvelopeVaultID(record.Vault)
	if err != nil || envelopeID != record.EnvelopeID {
		return nil, nil, ErrInvalidPending
	}

	return append([]byte(nil), record.Vault...),
		append([]byte(nil), record.Recovery...), nil
}

// Commit creates the final encrypted vault without overwriting another vault.
// Repeated calls are safe when the exact same envelope is already present.
func Commit(configDir, id string) error {
	serializedVault, recoveryData, err := Load(configDir, id)
	if err != nil {
		return err
	}
	defer wipe(serializedVault)
	defer wipe(recoveryData)

	pending, err := pendingPath(configDir, id)
	if err != nil {
		return err
	}

	finalPath := filepath.Join(filepath.Dir(pending), "vault.g2fa")

	exists, err := vaultstore.Exists(finalPath)
	if err != nil {
		return err
	}

	if exists {
		current, err := vaultstore.Read(finalPath)
		if err != nil {
			return err
		}
		defer wipe(current)

		if !bytes.Equal(current, serializedVault) {
			return ErrVaultConflict
		}
		return nil
	}

	if err := vaultstore.CreateNewAtomic(finalPath, serializedVault); err != nil {
		current, readErr := vaultstore.Read(finalPath)
		if readErr == nil {
			defer wipe(current)
			if bytes.Equal(current, serializedVault) {
				return nil
			}
			return ErrVaultConflict
		}
		return fmt.Errorf("commit pending vault: %w", err)
	}

	return nil
}

// Remove deletes only the temporary creation record.
// It never deletes or modifies the final vault.
func Remove(configDir, id string) error {
	path, err := pendingPath(configDir, id)
	if err != nil {
		return err
	}

	if err := vaultstore.Delete(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove pending vault: %w", err)
	}

	return nil
}

func wipe(data []byte) {
	for i := range data {
		data[i] = 0
	}
}

// Reconcile removes a stale pending record only when the final vault
// contains exactly the same encrypted envelope.
func Reconcile(configDir, id string) (bool, error) {
	serializedVault, recoveryData, err := Load(configDir, id)
	if err != nil {
		return false, err
	}
	defer wipe(serializedVault)
	defer wipe(recoveryData)

	pending, err := pendingPath(configDir, id)
	if err != nil {
		return false, err
	}

	finalPath := filepath.Join(filepath.Dir(pending), "vault.g2fa")
	exists, err := vaultstore.Exists(finalPath)
	if err != nil {
		return false, err
	}
	if !exists {
		return false, nil
	}

	current, err := vaultstore.Read(finalPath)
	if err != nil {
		return false, err
	}
	defer wipe(current)

	if !bytes.Equal(current, serializedVault) {
		return false, ErrVaultConflict
	}

	if err := Remove(configDir, id); err != nil {
		return false, fmt.Errorf("remove reconciled pending record: %w", err)
	}

	return true, nil
}

// List discovers and validates every pending creation record.
// It supports the legacy location and independent vault directories.
func List(configDir string) ([]string, error) {
	if configDir == "" {
		return nil, ErrInvalidVaultID
	}

	root := filepath.Join(configDir, "GEN2FA")
	if err := vaultstore.ValidatePath(root); err != nil {
		return nil, err
	}
	rootInfo, err := os.Lstat(root)
	if errors.Is(err, os.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect GEN2FA directory: %w", err)
	}
	if !rootInfo.IsDir() {
		return nil, fmt.Errorf("GEN2FA storage root is not a directory")
	}

	ids := make([]string, 0)

	legacyPath := filepath.Join(root, "creation.pending")
	legacyExists, err := vaultstore.Exists(legacyPath)
	if err != nil {
		return nil, err
	}
	if legacyExists {
		vault, recovery, err := Load(configDir, "legacy")
		if err != nil {
			return nil, fmt.Errorf("validate legacy pending creation: %w", err)
		}
		wipe(vault)
		wipe(recovery)
		ids = append(ids, "legacy")
	}

	vaultsDir := filepath.Join(root, "vaults")
	if err := vaultstore.ValidatePath(vaultsDir); err != nil {
		return nil, err
	}
	vaultsInfo, err := os.Lstat(vaultsDir)
	if errors.Is(err, os.ErrNotExist) {
		sort.Strings(ids)
		return ids, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect vaults directory: %w", err)
	}
	if !vaultsInfo.IsDir() {
		return nil, fmt.Errorf("vaults storage path is not a directory")
	}

	entries, err := os.ReadDir(vaultsDir)
	if err != nil {
		return nil, fmt.Errorf("list vault directories: %w", err)
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		id := entry.Name()
		pending, pathErr := pendingPath(configDir, id)
		if pathErr != nil {
			continue
		}

		if err := vaultstore.ValidatePath(filepath.Dir(pending)); err != nil {
			return nil, err
		}
		dirInfo, statErr := os.Lstat(filepath.Dir(pending))
		if statErr != nil {
			return nil, fmt.Errorf("inspect pending vault directory: %w", statErr)
		}
		if !dirInfo.IsDir() {
			return nil, fmt.Errorf("pending vault path is not a directory")
		}

		exists, existsErr := vaultstore.Exists(pending)
		if existsErr != nil {
			return nil, fmt.Errorf("inspect pending vault record: %w", existsErr)
		}
		if !exists {
			continue
		}

		vault, recovery, loadErr := Load(configDir, id)
		if loadErr != nil {
			return nil, fmt.Errorf("validate pending vault %s: %w", id, loadErr)
		}
		wipe(vault)
		wipe(recovery)
		ids = append(ids, id)
	}

	sort.Strings(ids)
	return ids, nil
}
