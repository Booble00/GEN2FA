package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"gen2fa.local/desktop/internal/backupfile"
	"gen2fa.local/desktop/internal/otp"
	"gen2fa.local/desktop/internal/vaultcatalog"
	"gen2fa.local/desktop/internal/vaultcrypto"
	"gen2fa.local/desktop/internal/vaultpending"
	"gen2fa.local/desktop/internal/vaultstore"
)

var (
	errVaultExists        = errors.New("ya existe una bóveda GEN2FA en este perfil de Windows")
	errNoPendingSetup     = errors.New("no hay una creación de bóveda pendiente")
	errVaultNotFound      = errors.New("todavía no existe una bóveda GEN2FA")
	errVaultAlreadyOpen   = errors.New("la bóveda ya está desbloqueada")
	errVaultLocked        = errors.New("desbloquea la bóveda para gestionar autenticadores")
	errVaultChanged       = errors.New("el archivo de la bóveda cambió desde que se desbloqueó; bloquea y vuelve a desbloquearla")
	errStorageUnavailable = errors.New("no se puede acceder al almacenamiento de GEN2FA")
)

const (
	vaultPayloadVersion       = 2
	legacyVaultID             = "legacy"
	legacyVaultPayloadVersion = 1
	maxAccounts               = 2000
	maxAccountField           = 128
)

type vaultPayload struct {
	SchemaVersion int            `json:"schema_version"`
	Accounts      []vaultAccount `json:"accounts"`
	Groups        []vaultGroup   `json:"groups"`
}

type vaultGroup struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Icon      string `json:"icon"`
	SortOrder int    `json:"sort_order"`
}

// vaultAccount is persisted only inside the encrypted payload. Secret is never
// included in AccountView or any response returned to the frontend.
type vaultAccount struct {
	ID         string        `json:"id"`
	Issuer     string        `json:"issuer"`
	Account    string        `json:"account"`
	Kind       otp.Kind      `json:"kind"`
	Secret     string        `json:"secret"`
	Algorithm  otp.Algorithm `json:"algorithm"`
	Digits     int           `json:"digits"`
	Period     uint64        `json:"period"`
	Counter    uint64        `json:"counter"`
	Favorite   bool          `json:"favorite"`
	CreatedAt  int64         `json:"created_at"`
	CustomName string        `json:"custom_name,omitempty"`
	Icon       string        `json:"icon,omitempty"`
	SortOrder  int           `json:"sort_order"`
	GroupID    string        `json:"group_id,omitempty"`
	Tags       []string      `json:"tags,omitempty"`
}

// AccountView contains display-safe account metadata and a freshly calculated
// OTP. It intentionally has no Secret field.
type AccountView struct {
	ID               string   `json:"id"`
	Issuer           string   `json:"issuer"`
	Account          string   `json:"account"`
	Kind             string   `json:"kind"`
	Code             string   `json:"code"`
	Algorithm        string   `json:"algorithm"`
	Digits           int      `json:"digits"`
	Period           uint64   `json:"period"`
	RemainingSeconds int      `json:"remainingSeconds"`
	Counter          string   `json:"counter"`
	Favorite         bool     `json:"favorite"`
	CustomName       string   `json:"customName"`
	Icon             string   `json:"icon"`
	SortOrder        int      `json:"sortOrder"`
	GroupID          string   `json:"groupId"`
	Tags             []string `json:"tags"`
}

type VaultInfo struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Status    string    `json:"status"`
	CreatedAt time.Time `json:"createdAt"`
	Active    bool      `json:"active"`
}

// VaultService is the only bridge between the UI and the encrypted vault.
// Plaintext, the DEK, and the serialized envelope remain inside Go memory.
type VaultService struct {
	mu                  sync.Mutex
	configDir           string
	activeVaultID       string
	pendingEnvelope     []byte
	pendingRecoveryData []byte
	pendingStorageID    string
	sessionPayload      []byte
	sessionDEK          []byte
	sessionEnvelope     []byte
}

func NewVaultService() *VaultService {
	configDir, _ := os.UserConfigDir()
	return newVaultServiceAt(configDir)
}

func newVaultServiceAt(configDir string) *VaultService {
	return &VaultService{configDir: configDir, activeVaultID: legacyVaultID}
}

// catalogFileName is stored beside the legacy vault.
const catalogFileName = "vault-catalog.json"

func vaultFilePath(configDir, id string) (string, error) {
	if configDir == "" {
		return "", errStorageUnavailable
	}
	if id == "" {
		id = legacyVaultID
	}
	if !vaultcatalog.ValidID(id) {
		return "", vaultcatalog.ErrInvalidID
	}

	root := filepath.Join(configDir, "GEN2FA")
	if id == legacyVaultID {
		return filepath.Join(root, "vault.g2fa"), nil
	}
	return filepath.Join(root, "vaults", id, "vault.g2fa"), nil
}

// loadCatalogLocked migrates existing vault files and reconciles interrupted
// catalog/pending operations. The caller must hold s.mu.
func (s *VaultService) loadCatalogLocked() (vaultcatalog.Catalog, error) {
	if s.configDir == "" {
		return vaultcatalog.Catalog{}, errStorageUnavailable
	}

	catalogPath := filepath.Join(s.configDir, "GEN2FA", catalogFileName)
	catalog, existed, err := vaultcatalog.Load(catalogPath)
	if err != nil {
		return vaultcatalog.Catalog{}, fmt.Errorf("cargar catálogo de bóvedas: %w", err)
	}
	if !existed {
		catalog = vaultcatalog.New()
	}

	pendingIDs, err := vaultpending.List(s.configDir)
	if err != nil {
		return vaultcatalog.Catalog{}, fmt.Errorf("listar creaciones pendientes: %w", err)
	}

	for _, id := range pendingIDs {
		if id == s.pendingStorageID && len(s.pendingEnvelope) > 0 {
			continue
		}
		if _, err := vaultpending.Reconcile(s.configDir, id); err != nil {
			return vaultcatalog.Catalog{}, fmt.Errorf("reconciliar bóveda %s: %w", id, err)
		}
	}

	pendingIDs, err = vaultpending.List(s.configDir)
	if err != nil {
		return vaultcatalog.Catalog{}, err
	}

	changed := !existed

	addExisting := func(id, name string) error {
		finalPath, err := vaultFilePath(s.configDir, id)
		if err != nil {
			return err
		}
		if err := vaultstore.ValidatePath(finalPath); err != nil {
			return err
		}
		if _, found := catalog.Find(id); found {
			return nil
		}
		exists, err := vaultstore.Exists(finalPath)
		if err != nil {
			return err
		}
		if !exists {
			return nil
		}

		info, err := os.Lstat(finalPath)
		if err != nil {
			return err
		}
		entry, err := vaultcatalog.NewEntry(id, name, info.ModTime())
		if err != nil {
			return err
		}
		if err := catalog.Add(entry); err != nil {
			return err
		}
		changed = true
		return nil
	}

	// Migrate the original v0.10 vault without moving or rewriting it.
	if err := addExisting(legacyVaultID, "Bóveda principal"); err != nil {
		return vaultcatalog.Catalog{}, fmt.Errorf("migrar bóveda heredada: %w", err)
	}

	// Discover already-created independent vaults.
	vaultsDir := filepath.Join(s.configDir, "GEN2FA", "vaults")
	if err := vaultstore.ValidatePath(vaultsDir); err != nil {
		return vaultcatalog.Catalog{}, err
	}
	dirs, readErr := os.ReadDir(vaultsDir)
	if readErr != nil && !os.IsNotExist(readErr) {
		return vaultcatalog.Catalog{}, fmt.Errorf("listar directorios de bóvedas: %w", readErr)
	}
	for _, dir := range dirs {
		id := dir.Name()
		if !vaultcatalog.ValidID(id) || id == legacyVaultID {
			continue
		}
		vaultDir := filepath.Join(vaultsDir, id)
		if err := vaultstore.ValidatePath(vaultDir); err != nil {
			return vaultcatalog.Catalog{}, fmt.Errorf("validar directorio de bóveda %s: %w", id, err)
		}
		if !dir.IsDir() {
			continue
		}
		if err := addExisting(id, "Bóveda "+id); err != nil {
			return vaultcatalog.Catalog{}, fmt.Errorf("descubrir bóveda %s: %w", id, err)
		}
	}

	// A pending independent vault must also have a catalog entry.
	for _, id := range pendingIDs {
		if id == legacyVaultID {
			continue
		}
		if _, found := catalog.Find(id); found {
			continue
		}
		entry, err := vaultcatalog.NewPendingEntry(id, "Bóveda "+id, time.Now().UTC())
		if err != nil {
			return vaultcatalog.Catalog{}, err
		}
		if err := catalog.Add(entry); err != nil {
			return vaultcatalog.Catalog{}, err
		}
		changed = true
	}

	// Complete catalog updates interrupted after the encrypted file commit.
	for _, entry := range append([]vaultcatalog.Entry(nil), catalog.Vaults...) {
		finalPath, err := vaultFilePath(s.configDir, entry.ID)
		if err != nil {
			return vaultcatalog.Catalog{}, err
		}
		exists, err := vaultstore.Exists(finalPath)
		if err != nil {
			return vaultcatalog.Catalog{}, err
		}

		if entry.Status == vaultcatalog.StatusDeleting {
			if err := vaultstore.Delete(finalPath); err != nil {
				return vaultcatalog.Catalog{}, fmt.Errorf("completar eliminación de bóveda %s: %w", entry.ID, err)
			}
			if err := catalog.RemoveDeleting(entry.ID); err != nil {
				return vaultcatalog.Catalog{}, fmt.Errorf("retirar eliminación de bóveda %s del catálogo: %w", entry.ID, err)
			}
			changed = true
			continue
		}

		if entry.Status == vaultcatalog.StatusCreating {
			if exists {
				if err := catalog.MarkReady(entry.ID); err != nil {
					return vaultcatalog.Catalog{}, err
				}
				changed = true
				if catalog.ActiveVaultID == "" {
					if err := catalog.SetActive(entry.ID); err == nil {
						changed = true
					}
				}
			} else if !containsString(pendingIDs, entry.ID) {
				if err := catalog.RemovePending(entry.ID); err != nil {
					return vaultcatalog.Catalog{}, err
				}
				changed = true
			}
		} else if !exists {
			return vaultcatalog.Catalog{}, fmt.Errorf(
				"%w: falta el archivo de la bóveda %s",
				vaultcatalog.ErrInvalidCatalog,
				entry.ID,
			)
		}
	}

	// Choose a valid default only when the catalog has no active selection.
	if catalog.ActiveVaultID == "" {
		selected := ""
		for _, entry := range catalog.Vaults {
			if entry.Status == vaultcatalog.StatusReady && entry.ID == legacyVaultID {
				selected = entry.ID
				break
			}
		}
		if selected == "" {
			for _, entry := range catalog.Vaults {
				if entry.Status == vaultcatalog.StatusReady {
					selected = entry.ID
					break
				}
			}
		}
		if selected != "" {
			if err := catalog.SetActive(selected); err != nil {
				return vaultcatalog.Catalog{}, err
			}
			changed = true
		}
	}

	if err := catalog.Validate(); err != nil {
		return vaultcatalog.Catalog{}, err
	}
	if changed {
		if err := vaultcatalog.Save(catalogPath, catalog); err != nil {
			return vaultcatalog.Catalog{}, fmt.Errorf("guardar catálogo: %w", err)
		}
	}

	// A single pending operation takes precedence while it is being resumed.
	noSession := len(s.sessionPayload) == 0 &&
		len(s.sessionDEK) == 0 &&
		len(s.sessionEnvelope) == 0

	if noSession && len(s.pendingEnvelope) == 0 {
		if len(pendingIDs) == 1 {
			s.activeVaultID = pendingIDs[0]
		} else if catalog.ActiveVaultID != "" {
			s.activeVaultID = catalog.ActiveVaultID
		} else if s.activeVaultID == "" {
			s.activeVaultID = legacyVaultID
		}
	}

	return catalog, nil
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

// ListVaults returns display-safe metadata for all registered vaults.
func (s *VaultService) ListVaults() ([]VaultInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	catalog, err := s.loadCatalogLocked()
	if err != nil {
		return nil, err
	}

	result := make([]VaultInfo, 0, len(catalog.Vaults))
	for _, entry := range catalog.Vaults {
		result = append(result, VaultInfo{
			ID:        entry.ID,
			Name:      entry.Name,
			Status:    entry.Status,
			CreatedAt: entry.CreatedAt,
			Active:    entry.ID == catalog.ActiveVaultID,
		})
	}
	return result, nil
}

// RenameVault changes only catalog metadata, never the encrypted vault file.
func (s *VaultService) RenameVault(id, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	catalog, err := s.loadCatalogLocked()
	if err != nil {
		return err
	}
	entry, found := catalog.Find(id)
	if !found {
		return vaultcatalog.ErrNotFound
	}
	if entry.Status != vaultcatalog.StatusReady {
		return vaultcatalog.ErrVaultNotReady
	}
	if err := catalog.Rename(id, name); err != nil {
		return err
	}
	return vaultcatalog.Save(filepath.Join(s.configDir, "GEN2FA", catalogFileName), catalog)
}

// DeleteVaults removes one or more ready vaults using a durable deletion journal.
// Pending creations are never deleted through this operation.
func (s *VaultService) DeleteVaults(ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(ids) == 0 {
		return errors.New("selecciona al menos una bóveda para eliminar")
	}
	if len(ids) > vaultcatalog.MaxVaults {
		return vaultcatalog.ErrCatalogFull
	}

	catalog, err := s.loadCatalogLocked()
	if err != nil {
		return err
	}

	if len(s.pendingEnvelope) > 0 || len(s.pendingRecoveryData) > 0 || s.pendingStorageID != "" {
		return errors.New("reanuda o cancela la creación pendiente antes de eliminar bóvedas")
	}

	pendingIDs, err := vaultpending.List(s.configDir)
	if err != nil {
		return fmt.Errorf("comprobar creaciones pendientes: %w", err)
	}
	if len(pendingIDs) > 0 {
		return errors.New("reanuda o cancela las creaciones pendientes antes de eliminar bóvedas")
	}

	selected := make(map[string]bool, len(ids))

	// Validate the entire batch before changing the catalog or deleting files.
	for _, id := range ids {
		if !vaultcatalog.ValidID(id) {
			return vaultcatalog.ErrInvalidID
		}
		if selected[id] {
			return fmt.Errorf("identificador de bóveda duplicado: %s", id)
		}
		selected[id] = true

		entry, found := catalog.Find(id)
		if !found {
			return fmt.Errorf("bóveda %s: %w", id, vaultcatalog.ErrNotFound)
		}
		if entry.Status != vaultcatalog.StatusReady {
			return fmt.Errorf("bóveda %s: %w", id, vaultcatalog.ErrVaultNotReady)
		}

		path, err := vaultFilePath(s.configDir, id)
		if err != nil {
			return err
		}
		exists, err := vaultstore.Exists(path)
		if err != nil {
			return fmt.Errorf("comprobar bóveda %s: %w", id, err)
		}
		if !exists {
			return fmt.Errorf("bóveda %s: %w", id, errVaultNotFound)
		}
	}

	deletingActive := selected[catalog.ActiveVaultID] || selected[s.activeVaultID]
	fallbackID := ""

	if deletingActive {
		// Prefer the catalog's current active vault if it survives the batch.
		for _, entry := range catalog.Vaults {
			if entry.Status != vaultcatalog.StatusReady || selected[entry.ID] {
				continue
			}
			if entry.ID == catalog.ActiveVaultID {
				fallbackID = entry.ID
				break
			}
			if fallbackID == "" {
				fallbackID = entry.ID
			}
		}

		if err := catalog.ClearActive(); err != nil {
			return err
		}
	}

	// Persist the deletion journal before touching encrypted files.
	for _, id := range ids {
		if err := catalog.MarkDeleting(id); err != nil {
			return fmt.Errorf("preparar eliminación de bóveda %s: %w", id, err)
		}
	}

	if fallbackID != "" {
		if err := catalog.SetActive(fallbackID); err != nil {
			return fmt.Errorf("seleccionar bóveda alternativa: %w", err)
		}
	}

	catalogPath := filepath.Join(s.configDir, "GEN2FA", catalogFileName)
	if err := vaultcatalog.Save(catalogPath, catalog); err != nil {
		return fmt.Errorf("registrar eliminación de bóvedas: %w", err)
	}

	if deletingActive {
		s.clearSessionLocked()
		if fallbackID != "" {
			s.activeVaultID = fallbackID
		} else {
			// The legacy location remains the default path for a future creation.
			s.activeVaultID = legacyVaultID
		}
	}

	// Each completed file deletion is recorded independently. Any failure
	// leaves remaining entries in StatusDeleting for startup reconciliation.
	for _, id := range ids {
		path, err := vaultFilePath(s.configDir, id)
		if err != nil {
			return err
		}
		if err := vaultstore.Delete(path); err != nil {
			return fmt.Errorf("eliminar archivo cifrado de bóveda %s: %w", id, err)
		}
		if err := catalog.RemoveDeleting(id); err != nil {
			return fmt.Errorf("actualizar catálogo tras eliminar bóveda %s: %w", id, err)
		}
		if err := vaultcatalog.Save(catalogPath, catalog); err != nil {
			return fmt.Errorf("guardar catálogo tras eliminar bóveda %s: %w", id, err)
		}
	}

	return nil
}

// SelectVault persists the selection and clears the previous session before
// allowing the caller to unlock the selected vault.
func (s *VaultService) SelectVault(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	catalog, err := s.loadCatalogLocked()
	if err != nil {
		return err
	}

	if len(s.pendingEnvelope) > 0 || len(s.pendingRecoveryData) > 0 {
		return errors.New("reanuda o cancela la creación pendiente antes de cambiar de bóveda")
	}
	pendingIDs, err := vaultpending.List(s.configDir)
	if err != nil {
		return err
	}
	if len(pendingIDs) > 0 {
		return errors.New("reanuda o cancela la creación pendiente antes de cambiar de bóveda")
	}

	entry, found := catalog.Find(id)
	if !found {
		return vaultcatalog.ErrNotFound
	}
	if entry.Status != vaultcatalog.StatusReady {
		return vaultcatalog.ErrVaultNotReady
	}

	finalPath, err := vaultFilePath(s.configDir, id)
	if err != nil {
		return err
	}
	exists, err := vaultstore.Exists(finalPath)
	if err != nil {
		return err
	}
	if !exists {
		return errVaultNotFound
	}

	if catalog.ActiveVaultID == id && s.activeVaultID == id {
		return nil
	}
	if err := catalog.SetActive(id); err != nil {
		return err
	}
	if err := vaultcatalog.Save(filepath.Join(s.configDir, "GEN2FA", catalogFileName), catalog); err != nil {
		return fmt.Errorf("persistir selección de bóveda: %w", err)
	}

	s.clearSessionLocked()
	s.activeVaultID = id
	return nil
}

// GetStatus reports non-sensitive vault state. It never returns file paths,
// secrets, recovery material, or decrypted payloads.
func (s *VaultService) GetStatus() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, catalogErr := s.loadCatalogLocked()
	pendingIDs, pendingErr := vaultpending.List(s.configDir)

	storageReady := catalogErr == nil && pendingErr == nil
	path, pathErr := s.vaultPath()
	vaultExists := false

	if pathErr != nil {
		storageReady = false
	} else {
		var err error
		vaultExists, err = vaultstore.Exists(path)
		if err != nil {
			storageReady = false
		}
	}

	setupPending := len(s.pendingEnvelope) > 0 ||
		len(s.pendingRecoveryData) > 0 ||
		len(pendingIDs) > 0

	return map[string]bool{
		"vaultExists":  vaultExists,
		"unlocked":     len(s.sessionPayload) > 0 && len(s.sessionDEK) == 32,
		"setupPending": setupPending,
		"storageReady": storageReady,
	}
}

// CreateVault creates the legacy/default vault when no other selection is active.
func (s *VaultService) CreateVault(masterPassword string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.loadCatalogLocked(); err != nil {
		return "", err
	}
	id := s.activeVaultID
	if id == "" {
		id = legacyVaultID
	}
	return s.createVaultLocked(id, masterPassword)
}

// CreateVaultWithName registers a new independent vault before persisting its
// encrypted pending creation record.
func (s *VaultService) CreateVaultWithName(name, masterPassword string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	catalog, err := s.loadCatalogLocked()
	if err != nil {
		return "", err
	}
	if len(s.sessionPayload) > 0 || len(s.sessionDEK) > 0 || len(s.sessionEnvelope) > 0 {
		return "", errVaultAlreadyOpen
	}
	if len(s.pendingEnvelope) > 0 || len(s.pendingRecoveryData) > 0 {
		return "", errors.New("ya hay una creación de bóveda pendiente")
	}
	pendingIDs, err := vaultpending.List(s.configDir)
	if err != nil {
		return "", err
	}
	if len(pendingIDs) > 0 {
		return "", errors.New("reanuda o cancela la creación pendiente antes de crear otra bóveda")
	}

	id, err := vaultcatalog.NewID()
	if err != nil {
		return "", err
	}
	entry, err := vaultcatalog.NewPendingEntry(id, name, time.Now().UTC())
	if err != nil {
		return "", err
	}
	if err := catalog.Add(entry); err != nil {
		return "", err
	}
	catalogPath := filepath.Join(s.configDir, "GEN2FA", catalogFileName)
	if err := vaultcatalog.Save(catalogPath, catalog); err != nil {
		return "", fmt.Errorf("registrar nueva bóveda: %w", err)
	}

	previousID := s.activeVaultID
	s.activeVaultID = id

	recoveryCode, err := s.createVaultLocked(id, masterPassword)
	if err != nil {
		_ = vaultpending.Remove(s.configDir, id)
		_ = catalog.RemovePending(id)
		saveErr := vaultcatalog.Save(catalogPath, catalog)
		s.activeVaultID = previousID
		if saveErr != nil {
			return "", fmt.Errorf("%v; además falló la limpieza del catálogo: %w", err, saveErr)
		}
		return "", err
	}
	return recoveryCode, nil
}

func (s *VaultService) createVaultLocked(storageID, masterPassword string) (string, error) {
	if len(s.pendingEnvelope) > 0 || len(s.pendingRecoveryData) > 0 {
		return "", errors.New("ya hay una configuración de bóveda pendiente")
	}
	if len(s.sessionPayload) > 0 || len(s.sessionDEK) > 0 || len(s.sessionEnvelope) > 0 {
		return "", errVaultAlreadyOpen
	}
	if !vaultcatalog.ValidID(storageID) {
		return "", vaultcatalog.ErrInvalidID
	}

	pendingIDs, err := vaultpending.List(s.configDir)
	if err != nil {
		return "", fmt.Errorf("comprobar creaciones pendientes: %w", err)
	}
	if len(pendingIDs) > 0 {
		return "", errors.New("reanuda o cancela la creación pendiente antes de crear otra bóveda")
	}

	path, err := vaultFilePath(s.configDir, storageID)
	if err != nil {
		return "", err
	}
	exists, err := vaultstore.Exists(path)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errStorageUnavailable, err)
	}
	if exists {
		return "", errVaultExists
	}

	payload, err := json.Marshal(vaultPayload{
		SchemaVersion: vaultPayloadVersion,
		Accounts:      []vaultAccount{},
		Groups:        []vaultGroup{},
	})
	if err != nil {
		return "", fmt.Errorf("preparar contenido inicial de bóveda: %w", err)
	}

	envelope, recoveryCode, err := vaultcrypto.Create(payload, masterPassword)
	wipeBytes(payload)
	if err != nil {
		return "", err
	}

	recoveryData, err := vaultcrypto.SealPendingRecovery(envelope, recoveryCode, masterPassword)
	if err != nil {
		wipeBytes(envelope)
		recoveryCode = ""
		return "", fmt.Errorf("proteger clave de recuperación pendiente: %w", err)
	}
	defer wipeBytes(recoveryData)

	if err := vaultpending.Save(s.configDir, storageID, envelope, recoveryData); err != nil {
		wipeBytes(envelope)
		recoveryCode = ""
		return "", fmt.Errorf("persistir creación pendiente: %w", err)
	}

	s.pendingEnvelope = append([]byte(nil), envelope...)
	s.pendingRecoveryData = append([]byte(nil), recoveryData...)
	s.pendingStorageID = storageID
	wipeBytes(envelope)

	return recoveryCode, nil
}

// ConfirmRecoverySaved commits the pending encrypted envelope to disk.
func (s *VaultService) ConfirmRecoverySaved() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.pendingEnvelope) == 0 ||
		len(s.pendingRecoveryData) == 0 ||
		s.pendingStorageID == "" {
		return errNoPendingSetup
	}
	if s.pendingStorageID != s.activeVaultID {
		return errors.New("la creación pendiente no corresponde a la bóveda seleccionada")
	}

	storageID := s.pendingStorageID
	serializedVault, recoveryData, err := vaultpending.Load(s.configDir, storageID)
	if err != nil {
		return fmt.Errorf("verificar creación pendiente: %w", err)
	}
	defer wipeBytes(serializedVault)
	defer wipeBytes(recoveryData)

	if !bytes.Equal(serializedVault, s.pendingEnvelope) ||
		!bytes.Equal(recoveryData, s.pendingRecoveryData) {
		return errors.New("los datos de la creación pendiente cambiaron; reanuda la operación")
	}

	if err := vaultpending.Commit(s.configDir, storageID); err != nil {
		return fmt.Errorf("guardar bóveda cifrada: %w", err)
	}

	catalog, err := s.loadCatalogLocked()
	if err != nil {
		return fmt.Errorf("actualizar catálogo tras guardar la bóveda: %w", err)
	}
	entry, found := catalog.Find(storageID)
	if !found {
		return fmt.Errorf("%w: la bóveda confirmada no está registrada", vaultcatalog.ErrInvalidCatalog)
	}
	if entry.Status == vaultcatalog.StatusCreating {
		if err := catalog.MarkReady(storageID); err != nil {
			return err
		}
	}
	if err := catalog.SetActive(storageID); err != nil {
		return err
	}
	if err := vaultcatalog.Save(filepath.Join(s.configDir, "GEN2FA", catalogFileName), catalog); err != nil {
		return fmt.Errorf("persistir catálogo de bóvedas: %w", err)
	}

	if err := vaultpending.Remove(s.configDir, storageID); err != nil {
		return fmt.Errorf("bóveda guardada, pero no se pudo retirar el estado temporal: %w", err)
	}

	wipeBytes(s.pendingEnvelope)
	wipeBytes(s.pendingRecoveryData)
	s.pendingEnvelope = nil
	s.pendingRecoveryData = nil
	s.pendingStorageID = ""
	s.activeVaultID = storageID
	return nil
}

func (s *VaultService) CancelPendingSetup() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	pendingIDs, err := vaultpending.List(s.configDir)
	if err != nil {
		return fmt.Errorf("comprobar creación pendiente: %w", err)
	}

	storageID := s.pendingStorageID
	if storageID == "" && len(pendingIDs) > 0 {
		storageID, err = s.selectPendingStorageIDLocked(pendingIDs)
		if err != nil {
			return err
		}
	}

	if storageID != "" {
		finalPath, err := vaultFilePath(s.configDir, storageID)
		if err != nil {
			return err
		}
		exists, err := vaultstore.Exists(finalPath)
		if err != nil {
			return err
		}
		if exists {
			return errors.New("la bóveda ya fue guardada; no se puede cancelar esta creación")
		}
		if err := vaultpending.Remove(s.configDir, storageID); err != nil {
			return fmt.Errorf("cancelar creación pendiente: %w", err)
		}
	}

	wipeBytes(s.pendingEnvelope)
	wipeBytes(s.pendingRecoveryData)
	s.pendingEnvelope = nil
	s.pendingRecoveryData = nil
	s.pendingStorageID = ""

	catalog, err := s.loadCatalogLocked()
	if err != nil {
		return fmt.Errorf("actualizar catálogo tras cancelar: %w", err)
	}
	if catalog.ActiveVaultID != "" {
		s.activeVaultID = catalog.ActiveVaultID
	} else {
		s.activeVaultID = legacyVaultID
	}
	return nil
}

func (s *VaultService) ResumePendingSetup(masterPassword string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.loadCatalogLocked(); err != nil {
		return "", err
	}

	if len(s.sessionPayload) > 0 ||
		len(s.sessionDEK) > 0 ||
		len(s.sessionEnvelope) > 0 {
		return "", errVaultAlreadyOpen
	}

	pendingIDs, err := vaultpending.List(s.configDir)
	if err != nil {
		return "", fmt.Errorf("buscar creación pendiente: %w", err)
	}

	storageID, err := s.selectPendingStorageIDLocked(pendingIDs)
	if err != nil {
		return "", err
	}

	serializedVault, recoveryData, err := vaultpending.Load(
		s.configDir,
		storageID,
	)
	if err != nil {
		return "", fmt.Errorf("leer creación pendiente: %w", err)
	}
	defer wipeBytes(serializedVault)
	defer wipeBytes(recoveryData)

	recoveryCode, err := vaultcrypto.OpenPendingRecovery(
		serializedVault,
		recoveryData,
		masterPassword,
	)
	if err != nil {
		return "", err
	}

	wipeBytes(s.pendingEnvelope)
	wipeBytes(s.pendingRecoveryData)

	s.pendingEnvelope = append([]byte(nil), serializedVault...)
	s.pendingRecoveryData = append([]byte(nil), recoveryData...)
	s.pendingStorageID = storageID
	s.activeVaultID = storageID

	return recoveryCode, nil
}
func (s *VaultService) UnlockWithPassword(masterPassword string) error {
	return s.unlock(func(data []byte) ([]byte, []byte, error) {
		return vaultcrypto.OpenWithPasswordAndKey(data, masterPassword)
	})
}

func (s *VaultService) UnlockWithRecoveryCode(recoveryCode string) error {
	return s.unlock(func(data []byte) ([]byte, []byte, error) {
		return vaultcrypto.OpenWithRecoveryCodeAndKey(data, recoveryCode)
	})
}

func (s *VaultService) unlock(open func([]byte) ([]byte, []byte, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, err := s.loadCatalogLocked(); err != nil {
		return err
	}

	if len(s.sessionPayload) > 0 || len(s.sessionDEK) > 0 {
		return errVaultAlreadyOpen
	}
	pendingIDs, pendingErr := vaultpending.List(s.configDir)
	if pendingErr != nil {
		return fmt.Errorf("comprobar creaciones pendientes: %w", pendingErr)
	}
	if len(s.pendingEnvelope) > 0 ||
		len(s.pendingRecoveryData) > 0 ||
		len(pendingIDs) > 0 {
		return errors.New("reanuda o cancela primero la configuración pendiente")
	}
	path, err := s.vaultPath()
	if err != nil {
		return err
	}
	exists, err := vaultstore.Exists(path)
	if err != nil {
		return fmt.Errorf("%w: %v", errStorageUnavailable, err)
	}
	if !exists {
		return errVaultNotFound
	}
	envelope, err := vaultstore.Read(path)
	if err != nil {
		return fmt.Errorf("leer bóveda cifrada: %w", err)
	}
	defer wipeBytes(envelope)

	payload, dek, err := open(envelope)
	if err != nil {
		wipeBytes(dek)
		return err
	}
	if err := validatePayload(payload); err != nil {
		wipeBytes(payload)
		wipeBytes(dek)
		return err
	}
	decoded, err := decodeVaultPayload(payload)
	if err != nil {
		wipeBytes(payload)
		wipeBytes(dek)
		return err
	}
	s.sessionPayload = payload
	s.sessionDEK = dek
	s.sessionEnvelope = append([]byte(nil), envelope...)

	// v0.7 stored schema v1. Before upgrading it, preserve the original
	// encrypted envelope as a managed recovery backup. A failed backup or
	// migration leaves the original vault untouched and the session locked.
	if decoded.SchemaVersion == legacyVaultPayloadVersion {
		if err := s.createPreMigrationBackupLocked(envelope); err != nil {
			s.clearSessionLocked()
			return fmt.Errorf("no se pudo crear el respaldo previo a la migración: %w", err)
		}
		decoded.SchemaVersion = vaultPayloadVersion
		decoded.Groups = []vaultGroup{}
		for i := range decoded.Accounts {
			decoded.Accounts[i].SortOrder = i
			if decoded.Accounts[i].Tags == nil {
				decoded.Accounts[i].Tags = []string{}
			}
		}
		if err := s.persistPayloadLocked(decoded); err != nil {
			for i := range decoded.Accounts {
				decoded.Accounts[i].Secret = ""
			}
			s.clearSessionLocked()
			return fmt.Errorf("no se pudo actualizar el esquema de la bóveda: %w", err)
		}
	}
	for i := range decoded.Accounts {
		decoded.Accounts[i].Secret = ""
	}
	return nil
}

// ListAccounts returns display-safe metadata and current OTP values. Secret
// seeds remain in the Go backend and are never included in the response.
func (s *VaultService) ListAccounts() ([]AccountView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(payload.Accounts, func(i, j int) bool {
		return payload.Accounts[i].SortOrder < payload.Accounts[j].SortOrder
	})
	views := make([]AccountView, 0, len(payload.Accounts))
	now := time.Now()
	for i := range payload.Accounts {
		account := payload.Accounts[i]
		view, err := makeAccountView(account, now)
		payload.Accounts[i].Secret = ""
		if err != nil {
			return nil, fmt.Errorf("generar código de %s: %w", account.Account, err)
		}
		views = append(views, view)
	}
	return views, nil
}

// AddAccount stores an account supplied through the UI. The secret is accepted
// transiently by this Go method and persisted only inside the encrypted payload.
func (s *VaultService) AddAccount(kind, issuer, accountName, secret, algorithm string, digits int, period uint64, counterText string) (AccountView, error) {
	counter, err := strconv.ParseUint(strings.TrimSpace(counterText), 10, 64)
	if err != nil {
		return AccountView{}, errors.New("contador HOTP no válido")
	}
	candidate := otp.Account{
		Kind:      otp.Kind(strings.ToLower(strings.TrimSpace(kind))),
		Issuer:    strings.TrimSpace(issuer),
		Account:   strings.TrimSpace(accountName),
		Secret:    secret,
		Algorithm: otp.Algorithm(strings.ToUpper(strings.TrimSpace(algorithm))),
		Digits:    digits,
		Period:    period,
		Counter:   counter,
	}
	return s.addAccount(candidate)
}

// ImportOTPAuthURI parses a standard otpauth URI inside Go. The raw URI is
// handled transiently and is never logged or returned to the frontend.
func (s *VaultService) ImportOTPAuthURI(rawURI string) (AccountView, error) {
	if len(rawURI) > 4096 {
		return AccountView{}, errors.New("el URI otpauth supera el tamaño permitido")
	}
	account, err := otp.ParseOTPAuthURI(strings.TrimSpace(rawURI))
	if err != nil {
		return AccountView{}, err
	}
	return s.addAccount(account)
}

func (s *VaultService) addAccount(candidate otp.Account) (AccountView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return AccountView{}, err
	}

	issuer, err := normalizeDisplayField(candidate.Issuer, true)
	if err != nil {
		return AccountView{}, err
	}
	candidate.Issuer = issuer
	accountName, err := normalizeDisplayField(candidate.Account, false)
	if err != nil {
		return AccountView{}, err
	}
	candidate.Account = accountName
	secret, err := otp.NormalizeSecret(candidate.Secret)
	if err != nil {
		return AccountView{}, err
	}
	options, err := otp.NormalizeOptions(otp.Options{Algorithm: candidate.Algorithm, Digits: candidate.Digits, Period: candidate.Period})
	if err != nil {
		return AccountView{}, err
	}
	if candidate.Kind != otp.TOTP && candidate.Kind != otp.HOTP {
		return AccountView{}, errors.New("tipo de autenticador no válido")
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return AccountView{}, fmt.Errorf("generar identificador de cuenta: %w", err)
	}

	record := vaultAccount{
		ID:        hex.EncodeToString(idBytes),
		Issuer:    candidate.Issuer,
		Account:   candidate.Account,
		Kind:      candidate.Kind,
		Secret:    secret,
		Algorithm: options.Algorithm,
		Digits:    options.Digits,
		Period:    options.Period,
		Counter:   candidate.Counter,
		CreatedAt: time.Now().Unix(),
		SortOrder: nextAccountSortOrderFromPayload(s.sessionPayload),
		Tags:      []string{},
	}
	if _, err := makeAccountView(record, time.Now()); err != nil {
		return AccountView{}, err
	}

	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return AccountView{}, err
	}
	if len(payload.Accounts) >= maxAccounts {
		return AccountView{}, errors.New("se alcanzó el máximo de autenticadores de la bóveda")
	}
	payload.Accounts = append(payload.Accounts, record)
	if err := s.persistPayloadLocked(payload); err != nil {
		return AccountView{}, err
	}
	view, viewErr := makeAccountView(record, time.Now())
	for i := range payload.Accounts {
		payload.Accounts[i].Secret = ""
	}
	record.Secret = ""
	return view, viewErr
}

func (s *VaultService) DeleteAccount(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return err
	}
	index := findAccount(payload.Accounts, id)
	if index < 0 {
		return errors.New("no se encontró el autenticador solicitado")
	}
	payload.Accounts[index].Secret = ""
	payload.Accounts = append(payload.Accounts[:index], payload.Accounts[index+1:]...)
	return s.persistPayloadLocked(payload)
}

func (s *VaultService) SetAccountFavorite(id string, favorite bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return err
	}
	index := findAccount(payload.Accounts, id)
	if index < 0 {
		return errors.New("no se encontró el autenticador solicitado")
	}
	payload.Accounts[index].Favorite = favorite
	return s.persistPayloadLocked(payload)
}

// UpdateAccountAppearance changes only user-facing metadata. OTP parameters
// and the secret seed remain untouched inside the encrypted vault.
func (s *VaultService) UpdateAccountAppearance(id, customName, icon string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return err
	}
	index := findAccount(payload.Accounts, id)
	if index < 0 {
		return errors.New("no se encontró el autenticador solicitado")
	}
	name, err := normalizeDisplayField(customName, true)
	if err != nil {
		return err
	}
	if !isAllowedAccountIcon(icon) {
		return errors.New("el icono seleccionado no está permitido")
	}
	payload.Accounts[index].CustomName = name
	payload.Accounts[index].Icon = icon
	return s.persistPayloadLocked(payload)
}

// SetAccountOrder stores a complete, validated account order. Partial orders
// are rejected so filtering in the UI can never accidentally hide accounts.
func (s *VaultService) SetAccountOrder(ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return err
	}
	if len(ids) != len(payload.Accounts) {
		return errors.New("el nuevo orden debe incluir todos los autenticadores")
	}
	positions := make(map[string]int, len(ids))
	for index, id := range ids {
		if id == "" {
			return errors.New("el orden contiene un identificador vacío")
		}
		if _, exists := positions[id]; exists {
			return errors.New("el orden contiene autenticadores repetidos")
		}
		positions[id] = index
	}
	for i := range payload.Accounts {
		position, exists := positions[payload.Accounts[i].ID]
		if !exists {
			return errors.New("el nuevo orden no coincide con las cuentas de la bóveda")
		}
		payload.Accounts[i].SortOrder = position
	}
	return s.persistPayloadLocked(payload)
}

func isAllowedAccountIcon(icon string) bool {
	switch icon {
	case "", "globe", "mail", "shield", "cloud", "server", "code", "user", "phone", "wallet", "shopping-bag", "gamepad":
		return true
	default:
		return false
	}
}

func nextAccountSortOrderFromPayload(raw []byte) int {
	payload, err := decodeVaultPayload(raw)
	if err != nil {
		return 0
	}
	return nextAccountSortOrder(payload.Accounts)
}

func nextAccountSortOrder(accounts []vaultAccount) int {
	maxOrder := -1
	for _, account := range accounts {
		if account.SortOrder > maxOrder {
			maxOrder = account.SortOrder
		}
	}
	return maxOrder + 1
}

func (s *VaultService) createPreMigrationBackupLocked(envelope []byte) error {
	archive, _, err := backupfile.Encode(envelope, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("preparar respaldo cifrado: %w", err)
	}
	defer wipeBytes(archive)
	if s.configDir == "" {
		return errors.New("no se pudo determinar el directorio de datos del usuario")
	}
	dir := filepath.Join(s.configDir, "GEN2FA", "backups")
	id, err := newBackupID("pre-migration")
	if err != nil {
		return err
	}
	if err := vaultstore.CreateNewAtomic(filepath.Join(dir, id), archive); err != nil {
		return fmt.Errorf("guardar respaldo previo a la migración: %w", err)
	}
	return nil
}

// AdvanceHOTP advances an HOTP counter explicitly. It is never incremented by
// listing or displaying accounts, preventing accidental counter consumption.
func (s *VaultService) AdvanceHOTP(id string) (AccountView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return AccountView{}, err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return AccountView{}, err
	}
	index := findAccount(payload.Accounts, id)
	if index < 0 {
		return AccountView{}, errors.New("no se encontró el autenticador solicitado")
	}
	if payload.Accounts[index].Kind != otp.HOTP {
		return AccountView{}, errors.New("el contador solo se puede avanzar en cuentas HOTP")
	}
	if payload.Accounts[index].Counter == ^uint64(0) {
		return AccountView{}, errors.New("el contador HOTP alcanzó su límite")
	}
	payload.Accounts[index].Counter++
	if err := s.persistPayloadLocked(payload); err != nil {
		return AccountView{}, err
	}
	return makeAccountView(payload.Accounts[index], time.Now())
}

func (s *VaultService) persistPayloadLocked(payload vaultPayload) error {
	payload.SchemaVersion = vaultPayloadVersion
	if payload.Accounts == nil {
		payload.Accounts = []vaultAccount{}
	}
	if payload.Groups == nil {
		payload.Groups = []vaultGroup{}
	}
	if err := validateVaultPayload(payload); err != nil {
		return err
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("serializar contenido de bóveda: %w", err)
	}
	defer wipeBytes(plaintext)
	if len(plaintext) > 32<<20 {
		return errors.New("el contenido de la bóveda supera el tamaño permitido")
	}

	path, err := s.vaultPath()
	if err != nil {
		return err
	}
	currentEnvelope, err := vaultstore.Read(path)
	if err != nil {
		return fmt.Errorf("leer bóveda antes de actualizar: %w", err)
	}
	defer wipeBytes(currentEnvelope)
	if !bytes.Equal(currentEnvelope, s.sessionEnvelope) {
		return errVaultChanged
	}

	updatedEnvelope, err := vaultcrypto.EncryptPayloadWithKey(currentEnvelope, s.sessionDEK, plaintext)
	if err != nil {
		return fmt.Errorf("cifrar contenido actualizado: %w", err)
	}
	defer wipeBytes(updatedEnvelope)
	if err := vaultstore.ReplaceAtomic(path, updatedEnvelope); err != nil {
		return fmt.Errorf("guardar cambios de la bóveda: %w", err)
	}

	wipeBytes(s.sessionPayload)
	s.sessionPayload = append([]byte(nil), plaintext...)
	wipeBytes(s.sessionEnvelope)
	s.sessionEnvelope = append([]byte(nil), updatedEnvelope...)
	return nil
}

func (s *VaultService) Lock() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearSessionLocked()
	return nil
}

func (s *VaultService) ServiceShutdown() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.clearSessionLocked()

	// The encrypted pending record must survive application shutdown.
	wipeBytes(s.pendingEnvelope)
	wipeBytes(s.pendingRecoveryData)
	s.pendingEnvelope = nil
	s.pendingRecoveryData = nil
	s.pendingStorageID = ""

	return nil
}

func (s *VaultService) clearSessionLocked() {
	wipeBytes(s.sessionPayload)
	wipeBytes(s.sessionDEK)
	wipeBytes(s.sessionEnvelope)
	s.sessionPayload = nil
	s.sessionDEK = nil
	s.sessionEnvelope = nil
}

func (s *VaultService) requireUnlockedLocked() error {
	if len(s.sessionPayload) == 0 || len(s.sessionDEK) != 32 || len(s.sessionEnvelope) == 0 {
		return errVaultLocked
	}
	return nil
}

func (s *VaultService) setActiveVaultID(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if id == "" {
		return errors.New("identificador de bóveda vacío")
	}

	if id != legacyVaultID {
		if len(id) != 32 || strings.ToLower(id) != id {
			return errors.New("identificador de bóveda no válido")
		}
		if _, err := hex.DecodeString(id); err != nil {
			return errors.New("identificador de bóveda no válido")
		}
	}

	currentID := s.activeVaultID
	if currentID == "" {
		currentID = legacyVaultID
	}

	if id == currentID {
		return nil
	}

	pendingIDs, pendingErr := vaultpending.List(s.configDir)
	if pendingErr != nil {
		return fmt.Errorf("comprobar creaciones pendientes: %w", pendingErr)
	}

	if (len(s.pendingEnvelope) > 0 || len(s.pendingRecoveryData) > 0) &&
		id != s.pendingStorageID {
		return errors.New("reanuda o cancela primero la creación pendiente")
	}

	if len(pendingIDs) > 0 &&
		(len(pendingIDs) != 1 || pendingIDs[0] != id) {
		return errors.New("reanuda o cancela primero la creación pendiente")
	}

	if len(s.sessionPayload) > 0 ||
		len(s.sessionDEK) > 0 ||
		len(s.sessionEnvelope) > 0 {
		return errors.New("bloquea y limpia la bóveda activa antes de cambiar")
	}

	s.activeVaultID = id
	return nil
}

func (s *VaultService) vaultPath() (string, error) {
	return vaultFilePath(s.configDir, s.activeVaultID)
}

func (s *VaultService) selectPendingStorageIDLocked(ids []string) (string, error) {
	if len(ids) == 0 {
		return "", errNoPendingSetup
	}

	if s.pendingStorageID != "" {
		for _, id := range ids {
			if id == s.pendingStorageID {
				return id, nil
			}
		}
		return "", errors.New("la creación pendiente en memoria ya no existe en disco")
	}

	currentID := s.activeVaultID
	if currentID == "" {
		currentID = legacyVaultID
	}

	for _, id := range ids {
		if id == currentID {
			return id, nil
		}
	}

	if len(ids) == 1 {
		return ids[0], nil
	}

	return "", errors.New("hay varias creaciones pendientes; no se puede elegir una automáticamente")
}
func validatePayload(payload []byte) error {
	decoded, err := decodeVaultPayload(payload)
	if err != nil {
		return err
	}
	return validateVaultPayload(decoded)
}

func decodeVaultPayload(payload []byte) (vaultPayload, error) {
	var decoded vaultPayload
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return decoded, errors.New("el contenido descifrado de la bóveda no tiene un formato válido")
	}
	if (decoded.SchemaVersion != legacyVaultPayloadVersion && decoded.SchemaVersion != vaultPayloadVersion) || decoded.Accounts == nil {
		return decoded, errors.New("la versión de datos de la bóveda no es compatible")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return decoded, errors.New("el contenido de la bóveda contiene datos adicionales o inválidos")
	}
	if decoded.SchemaVersion == vaultPayloadVersion && decoded.Groups == nil {
		return decoded, errors.New("la bóveda no contiene la colección de grupos requerida")
	}
	return decoded, nil
}

func validateAccountList(accounts []vaultAccount) error {
	if len(accounts) > maxAccounts {
		return errors.New("la bóveda contiene demasiados autenticadores")
	}
	seen := make(map[string]struct{}, len(accounts))
	for _, account := range accounts {
		if len(account.ID) != 32 {
			return errors.New("identificador de autenticador no válido")
		}
		if _, err := hex.DecodeString(account.ID); err != nil {
			return errors.New("identificador de autenticador no válido")
		}
		if _, ok := seen[account.ID]; ok {
			return errors.New("la bóveda contiene identificadores de cuenta duplicados")
		}
		seen[account.ID] = struct{}{}
		if _, err := normalizeDisplayField(account.Issuer, true); err != nil {
			return err
		}
		if _, err := normalizeDisplayField(account.Account, false); err != nil {
			return err
		}
		if account.Kind != otp.TOTP && account.Kind != otp.HOTP {
			return errors.New("tipo de autenticador almacenado no válido")
		}
		secret, err := otp.NormalizeSecret(account.Secret)
		if err != nil || secret != account.Secret {
			return errors.New("semilla OTP almacenada no válida o no normalizada")
		}
		options, err := otp.NormalizeOptions(otp.Options{Algorithm: account.Algorithm, Digits: account.Digits, Period: account.Period})
		if err != nil || options.Algorithm != account.Algorithm || options.Digits != account.Digits || options.Period != account.Period {
			return errors.New("parámetros OTP almacenados no válidos")
		}
		if account.CreatedAt <= 0 {
			return errors.New("fecha de creación de autenticador no válida")
		}
		if _, err := normalizeDisplayField(account.CustomName, true); err != nil {
			return err
		}
		if !isAllowedAccountIcon(account.Icon) {
			return errors.New("icono de autenticador no válido")
		}
		if account.SortOrder < 0 || account.SortOrder > maxAccounts*10 {
			return errors.New("orden de autenticador no válido")
		}
		normalizedTags, err := normalizeAccountTags(account.Tags)
		if err != nil {
			return err
		}
		if len(normalizedTags) != len(account.Tags) {
			return errors.New("las etiquetas almacenadas no están normalizadas")
		}
		for tagIndex := range normalizedTags {
			if normalizedTags[tagIndex] != account.Tags[tagIndex] {
				return errors.New("las etiquetas almacenadas no están normalizadas")
			}
		}
	}
	return nil
}

func validateVaultPayload(payload vaultPayload) error {
	if err := validateAccountList(payload.Accounts); err != nil {
		return err
	}
	if payload.SchemaVersion == legacyVaultPayloadVersion {
		return nil
	}
	if len(payload.Groups) > 500 {
		return errors.New("la bóveda contiene demasiados grupos")
	}
	groupIDs := make(map[string]struct{}, len(payload.Groups))
	groupOrders := make(map[int]struct{}, len(payload.Groups))
	groupNames := make(map[string]struct{}, len(payload.Groups))
	for _, group := range payload.Groups {
		if len(group.ID) != 32 {
			return errors.New("identificador de grupo no válido")
		}
		if _, err := hex.DecodeString(group.ID); err != nil {
			return errors.New("identificador de grupo no válido")
		}
		if _, exists := groupIDs[group.ID]; exists {
			return errors.New("la bóveda contiene grupos duplicados")
		}
		groupIDs[group.ID] = struct{}{}
		if _, exists := groupOrders[group.SortOrder]; exists {
			return errors.New("la bóveda contiene posiciones de grupo duplicadas")
		}
		groupOrders[group.SortOrder] = struct{}{}
		name, err := normalizeDisplayField(group.Name, false)
		if err != nil {
			return err
		}
		if len([]rune(name)) > 48 {
			return errors.New("un nombre de grupo supera los 48 caracteres permitidos")
		}
		nameKey := strings.ToLower(name)
		if _, exists := groupNames[nameKey]; exists {
			return errors.New("la bóveda contiene nombres de grupo duplicados")
		}
		groupNames[nameKey] = struct{}{}
		if !isAllowedAccountIcon(group.Icon) {
			return errors.New("icono de grupo no válido")
		}
		if group.SortOrder < 0 || group.SortOrder > 500 {
			return errors.New("orden de grupo no válido")
		}
	}
	accountOrders := make(map[int]struct{}, len(payload.Accounts))
	for _, account := range payload.Accounts {
		if _, exists := accountOrders[account.SortOrder]; exists {
			return errors.New("la bóveda contiene posiciones de autenticador duplicadas")
		}
		accountOrders[account.SortOrder] = struct{}{}
		if account.GroupID != "" {
			if _, exists := groupIDs[account.GroupID]; !exists {
				return errors.New("un autenticador referencia un grupo inexistente")
			}
		}
	}
	return nil
}

func normalizeAccountTags(tags []string) ([]string, error) {
	if len(tags) > 16 {
		return nil, errors.New("un autenticador no puede tener más de 16 etiquetas")
	}
	result := make([]string, 0, len(tags))
	seen := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		normalized, err := normalizeDisplayField(tag, false)
		if err != nil {
			return nil, err
		}
		if len(normalized) > 48 {
			return nil, errors.New("una etiqueta supera los 48 caracteres permitidos")
		}
		key := strings.ToLower(normalized)
		if _, exists := seen[key]; exists {
			return nil, errors.New("el autenticador contiene etiquetas repetidas")
		}
		seen[key] = struct{}{}
		result = append(result, normalized)
	}
	return result, nil
}

func normalizeDisplayField(value string, allowEmpty bool) (string, error) {
	value = strings.TrimSpace(value)
	if !utf8.ValidString(value) || len(value) > maxAccountField {
		return "", errors.New("el nombre o emisor supera el tamaño permitido o no es UTF-8 válido")
	}
	if value == "" && !allowEmpty {
		return "", errors.New("el nombre de la cuenta es obligatorio")
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return "", errors.New("el nombre de la cuenta contiene caracteres de control")
		}
	}
	return value, nil
}

func findAccount(accounts []vaultAccount, id string) int {
	for i := range accounts {
		if accounts[i].ID == id {
			return i
		}
	}
	return -1
}

func makeAccountView(account vaultAccount, now time.Time) (AccountView, error) {
	options := otp.Options{Algorithm: account.Algorithm, Digits: account.Digits, Period: account.Period}
	var code string
	var err error
	remaining := 0
	if account.Kind == otp.TOTP {
		code, err = otp.GenerateTOTP(account.Secret, now, options)
		if account.Period > 0 {
			remaining = int(account.Period - uint64(now.Unix())%account.Period)
		}
	} else if account.Kind == otp.HOTP {
		code, err = otp.GenerateHOTP(account.Secret, account.Counter, options)
	} else {
		err = errors.New("tipo OTP no válido")
	}
	if err != nil {
		return AccountView{}, err
	}
	return AccountView{
		ID:               account.ID,
		Issuer:           account.Issuer,
		Account:          account.Account,
		Kind:             string(account.Kind),
		Code:             code,
		Algorithm:        string(account.Algorithm),
		Digits:           account.Digits,
		Period:           account.Period,
		RemainingSeconds: remaining,
		Counter:          strconv.FormatUint(account.Counter, 10),
		Favorite:         account.Favorite,
		CustomName:       account.CustomName,
		Icon:             account.Icon,
		SortOrder:        account.SortOrder,
		GroupID:          account.GroupID,
		Tags:             append([]string{}, account.Tags...),
	}, nil
}

func wipeBytes(data []byte) {
	for i := range data {
		data[i] = 0
	}
	runtime.KeepAlive(data)
}

// wipeVaultAccountSecrets clears decoded seed strings after temporary payload use.
func wipeVaultAccountSecrets(accounts []vaultAccount) {
	for i := range accounts {
		accounts[i].Secret = ""
	}
}
