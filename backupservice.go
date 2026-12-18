package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gen2fa.local/desktop/internal/backupfile"
	"gen2fa.local/desktop/internal/vaultcrypto"
	"gen2fa.local/desktop/internal/vaultstore"
	"github.com/wailsapp/wails/v3/pkg/application"
)

const maxManagedBackupBytes = backupfile.MaxVaultBytes + 128

var backupIDPattern = regexp.MustCompile(`^gen2fa-(manual|imported|pre-restore|pre-migration)-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{8}\.g2fabak$`)

// BackupRecord contains safe metadata only. It never contains vault contents,
// account names, OTP values, seeds, passwords, or recovery credentials.
type BackupRecord struct {
	ID          string `json:"id"`
	Kind        string `json:"kind"`
	CreatedAt   string `json:"createdAt"`
	SizeBytes   int64  `json:"sizeBytes"`
	Fingerprint string `json:"fingerprint"`
	Valid       bool   `json:"valid"`
	Issue       string `json:"issue"`
}

// BackupRestoreResult confirms restoration and identifies the automatic
// safety copy created before an existing vault was replaced.
type BackupRestoreResult struct {
	RestoredAt     string `json:"restoredAt"`
	SafetyBackupID string `json:"safetyBackupId"`
}

// BackupService manages portable encrypted backups in the user's GEN2FA data
// directory. File selection and export use native Wails dialogs.
type BackupService struct {
	mu        sync.Mutex
	vault     *VaultService
	configDir string
	app       *application.App
}

func NewBackupService(vault *VaultService) *BackupService {
	configDir, _ := os.UserConfigDir()
	return newBackupServiceAt(vault, configDir)
}

func newBackupServiceAt(vault *VaultService, configDir string) *BackupService {
	return &BackupService{vault: vault, configDir: configDir}
}

func (s *BackupService) setApplication(app *application.App) {
	s.mu.Lock()
	s.app = app
	s.mu.Unlock()
}

// ListBackups lists managed backup files and reports corrupt entries without
// exposing their contents. Corrupt files can still be deleted by the user.
func (s *BackupService) ListBackups() ([]BackupRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	dir, err := s.backupDirectory()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []BackupRecord{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("listar copias GEN2FA: %w", err)
	}

	records := make([]BackupRecord, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !backupIDPattern.MatchString(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		info, statErr := os.Lstat(path)
		record := BackupRecord{ID: entry.Name(), Kind: backupKind(entry.Name())}
		if statErr != nil || !info.Mode().IsRegular() {
			record.Issue = "El archivo no es un archivo regular accesible."
			records = append(records, record)
			continue
		}
		record.SizeBytes = info.Size()
		if info.Size() < 1 || info.Size() > maxManagedBackupBytes {
			record.Issue = "El archivo supera el tamaño permitido o está vacío."
			records = append(records, record)
			continue
		}
		data, readErr := readRegularFile(path, maxManagedBackupBytes)
		if readErr != nil {
			record.Issue = "No se pudo leer o validar el archivo."
			records = append(records, record)
			continue
		}
		envelope, metadata, decodeErr := backupfile.Decode(data)
		if decodeErr == nil {
			decodeErr = vaultcrypto.ValidateSerializedVault(envelope)
		}
		wipeBytes(envelope)
		wipeBytes(data)
		if decodeErr != nil {
			record.Issue = "La copia está dañada o no es compatible."
			records = append(records, record)
			continue
		}
		record.CreatedAt = metadata.CreatedAt.Format(time.RFC3339)
		record.Fingerprint = metadata.Fingerprint
		record.Valid = true
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].CreatedAt == records[j].CreatedAt {
			return records[i].ID > records[j].ID
		}
		return records[i].CreatedAt > records[j].CreatedAt
	})
	return records, nil
}

// CreateBackup creates a new local backup of the current encrypted vault.
// The vault may be locked; if unlocked, its on-disk envelope must still match
// the active session to avoid backing up an externally modified file.
func (s *BackupService) CreateBackup() (BackupRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vault == nil {
		return BackupRecord{}, errors.New("servicio de bóveda no disponible")
	}
	envelope, err := s.vault.backupEncryptedSnapshot()
	if err != nil {
		return BackupRecord{}, err
	}
	defer wipeBytes(envelope)
	archive, metadata, err := backupfile.Encode(envelope, time.Now().UTC())
	if err != nil {
		return BackupRecord{}, err
	}
	defer wipeBytes(archive)
	return s.saveManagedArchive("manual", archive, metadata)
}

// ImportBackup opens a native file picker, verifies the backup container and
// vault envelope, then copies the encrypted archive into GEN2FA's managed
// backup directory. An empty ID means the user cancelled the picker.
func (s *BackupService) ImportBackup() (BackupRecord, error) {
	app, err := s.application()
	if err != nil {
		return BackupRecord{}, err
	}
	path, err := app.Dialog.OpenFile().
		SetTitle("Importar copia cifrada de GEN2FA").
		AddFilter("Copias GEN2FA", "*.g2fabak").
		PromptForSingleSelection()
	if err != nil {
		return BackupRecord{}, fmt.Errorf("seleccionar copia GEN2FA: %w", err)
	}
	if path == "" {
		return BackupRecord{}, nil
	}
	data, err := readRegularFile(path, maxManagedBackupBytes)
	if err != nil {
		return BackupRecord{}, fmt.Errorf("leer copia seleccionada: %w", err)
	}
	defer wipeBytes(data)
	envelope, metadata, err := backupfile.Decode(data)
	if err != nil {
		return BackupRecord{}, err
	}
	defer wipeBytes(envelope)
	if err := vaultcrypto.ValidateSerializedVault(envelope); err != nil {
		return BackupRecord{}, fmt.Errorf("la copia no contiene una bóveda GEN2FA compatible: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.saveManagedArchive("imported", data, metadata)
}

// ExportBackup opens a native save dialog and exports a managed encrypted
// backup without replacing an existing destination file.
func (s *BackupService) ExportBackup(id string) (bool, error) {
	data, _, err := s.readManagedArchive(id)
	if err != nil {
		return false, err
	}
	defer wipeBytes(data)

	app, err := s.application()
	if err != nil {
		return false, err
	}
	path, err := app.Dialog.SaveFile().
		SetMessage("Exportar copia cifrada de GEN2FA").
		SetFilename(id).
		AddFilter("Copias GEN2FA", "*.g2fabak").
		PromptForSingleSelection()
	if err != nil {
		return false, fmt.Errorf("seleccionar destino de exportación: %w", err)
	}
	if path == "" {
		return false, nil
	}
	if strings.ToLower(filepath.Ext(path)) != ".g2fabak" {
		path += ".g2fabak"
	}
	if err := writeNewAtomicExternal(path, data); err != nil {
		return false, fmt.Errorf("exportar copia cifrada: %w", err)
	}
	return true, nil
}

// RestoreBackupWithPassword verifies that the backup can be decrypted and that
// its payload is valid before creating a safety copy or replacing the current vault.
func (s *BackupService) RestoreBackupWithPassword(id, masterPassword string) (BackupRestoreResult, error) {
	return s.restoreBackupWithCredential(id, func(envelope []byte) ([]byte, error) {
		return vaultcrypto.OpenWithPassword(envelope, masterPassword)
	})
}

// RestoreBackupWithRecoveryCode verifies a backup with its independent recovery
// credential before creating a safety copy or replacing the current vault.
func (s *BackupService) RestoreBackupWithRecoveryCode(id, recoveryCode string) (BackupRestoreResult, error) {
	return s.restoreBackupWithCredential(id, func(envelope []byte) ([]byte, error) {
		return vaultcrypto.OpenWithRecoveryCode(envelope, recoveryCode)
	})
}

func (s *BackupService) restoreBackupWithCredential(id string, open func([]byte) ([]byte, error)) (BackupRestoreResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.vault == nil {
		return BackupRestoreResult{}, errors.New("servicio de bóveda no disponible")
	}
	data, _, err := s.readManagedArchiveLocked(id)
	if err != nil {
		return BackupRestoreResult{}, err
	}
	defer wipeBytes(data)
	envelope, _, err := backupfile.Decode(data)
	if err != nil {
		return BackupRestoreResult{}, err
	}
	defer wipeBytes(envelope)
	if err := vaultcrypto.ValidateSerializedVault(envelope); err != nil {
		return BackupRestoreResult{}, fmt.Errorf("la copia no contiene una bóveda GEN2FA compatible: %w", err)
	}

	// Authenticate and decrypt the selected backup before any local vault file
	// can be changed. Plaintext is validated and wiped immediately afterwards.
	plaintext, err := open(envelope)
	if err != nil {
		return BackupRestoreResult{}, errors.New("no se pudo verificar la credencial o la integridad de la copia")
	}
	payloadErr := validatePayload(plaintext)
	wipeBytes(plaintext)
	if payloadErr != nil {
		return BackupRestoreResult{}, errors.New("el contenido descifrado de la copia no es compatible con esta versión de GEN2FA")
	}

	dir, err := s.backupDirectory()
	if err != nil {
		return BackupRestoreResult{}, err
	}
	safetyID, err := newBackupID("pre-restore")
	if err != nil {
		return BackupRestoreResult{}, err
	}
	if err := s.vault.restoreEncryptedBackup(envelope, dir, safetyID); err != nil {
		return BackupRestoreResult{}, err
	}
	return BackupRestoreResult{
		RestoredAt:     time.Now().UTC().Format(time.RFC3339),
		SafetyBackupID: safetyIDIfExists(dir, safetyID),
	}, nil
}

// DeleteBackup removes one managed backup by its generated ID. It cannot be
// used to delete arbitrary user-selected files or directories.
func (s *BackupService) DeleteBackup(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	path, err := s.managedPath(id)
	if err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("localizar copia GEN2FA: %w", err)
	}
	if !info.Mode().IsRegular() {
		return errors.New("la copia seleccionada no es un archivo regular")
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("eliminar copia GEN2FA: %w", err)
	}
	return nil
}

func (s *BackupService) saveManagedArchive(kind string, archive []byte, metadata backupfile.Metadata) (BackupRecord, error) {
	dir, err := s.backupDirectory()
	if err != nil {
		return BackupRecord{}, err
	}
	id, err := newBackupID(kind)
	if err != nil {
		return BackupRecord{}, err
	}
	path := filepath.Join(dir, id)
	if err := vaultstore.CreateNewAtomic(path, archive); err != nil {
		return BackupRecord{}, fmt.Errorf("guardar copia GEN2FA: %w", err)
	}
	return BackupRecord{
		ID:          id,
		Kind:        kind,
		CreatedAt:   metadata.CreatedAt.Format(time.RFC3339),
		SizeBytes:   int64(len(archive)),
		Fingerprint: metadata.Fingerprint,
		Valid:       true,
	}, nil
}

func (s *BackupService) readManagedArchive(id string) ([]byte, backupfile.Metadata, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readManagedArchiveLocked(id)
}

func (s *BackupService) readManagedArchiveLocked(id string) ([]byte, backupfile.Metadata, error) {
	path, err := s.managedPath(id)
	if err != nil {
		return nil, backupfile.Metadata{}, err
	}
	data, err := readRegularFile(path, maxManagedBackupBytes)
	if err != nil {
		return nil, backupfile.Metadata{}, fmt.Errorf("leer copia GEN2FA: %w", err)
	}
	envelope, metadata, err := backupfile.Decode(data)
	if err == nil {
		err = vaultcrypto.ValidateSerializedVault(envelope)
	}
	wipeBytes(envelope)
	if err != nil {
		wipeBytes(data)
		return nil, backupfile.Metadata{}, err
	}
	return data, metadata, nil
}

func (s *BackupService) backupDirectory() (string, error) {
	if s.configDir == "" {
		return "", errors.New("no se pudo determinar el directorio de datos del usuario")
	}
	return filepath.Join(s.configDir, "GEN2FA", "backups"), nil
}

func (s *BackupService) managedPath(id string) (string, error) {
	if !backupIDPattern.MatchString(id) || filepath.Base(id) != id {
		return "", errors.New("identificador de copia GEN2FA no válido")
	}
	dir, err := s.backupDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, id), nil
}

func (s *BackupService) application() (*application.App, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.app == nil {
		return nil, errors.New("los diálogos nativos todavía no están disponibles")
	}
	return s.app, nil
}

func newBackupID(kind string) (string, error) {
	switch kind {
	case "manual", "imported", "pre-restore", "pre-migration":
	default:
		return "", errors.New("tipo de respaldo no válido")
	}
	var random [4]byte
	if _, err := io.ReadFull(rand.Reader, random[:]); err != nil {
		return "", fmt.Errorf("generar identificador de copia: %w", err)
	}
	stamp := time.Now().UTC().Format("20060102T150405Z")
	return fmt.Sprintf("gen2fa-%s-%s-%s.g2fabak", kind, stamp, hex.EncodeToString(random[:])), nil
}

func backupKind(id string) string {
	if strings.HasPrefix(id, "gen2fa-pre-restore-") {
		return "pre-restore"
	}
	if strings.HasPrefix(id, "gen2fa-pre-migration-") {
		return "pre-migration"
	}
	if strings.HasPrefix(id, "gen2fa-imported-") {
		return "imported"
	}
	return "manual"
}

func readRegularFile(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("el elemento seleccionado no es un archivo regular")
	}
	if info.Size() < 1 || info.Size() > maxBytes {
		return nil, errors.New("el archivo supera el tamaño permitido o está vacío")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || int64(len(data)) > maxBytes {
		wipeBytes(data)
		return nil, errors.New("el archivo supera el tamaño permitido")
	}
	return data, nil
}

func safetyIDIfExists(dir, id string) string {
	if _, err := os.Lstat(filepath.Join(dir, id)); err == nil {
		return id
	}
	return ""
}

// writeNewAtomicExternal writes a new export in the chosen directory without
// modifying that directory's ACL and without replacing an existing file.
func writeNewAtomicExternal(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".gen2fa-export-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := commitBackupExport(tmpName, path); err != nil {
		if errors.Is(err, os.ErrExist) || os.IsExist(err) {
			return errors.New("ya existe un archivo en el destino; elige otro nombre")
		}
		return fmt.Errorf("finalizar exportación sin sobrescribir: %w", err)
	}
	return nil
}
