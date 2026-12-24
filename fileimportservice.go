package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gen2fa.local/desktop/internal/migration"
	"gen2fa.local/desktop/internal/otp"
)

const (
	maxImportFilesPerBatch = 8
	maxImportItemsPerBatch = migration.MaxImportAccounts
)

// FileImportPreview contains metadata suitable for display. It intentionally
// excludes OTP seeds, raw URIs, file contents and absolute local paths.
type FileImportPreview struct {
	ID            string `json:"id"`
	SourceID      string `json:"sourceId,omitempty"`
	FileName      string `json:"fileName"`
	Format        string `json:"format"`
	Issuer        string `json:"issuer"`
	Account       string `json:"account"`
	Kind          string `json:"kind"`
	Algorithm     string `json:"algorithm"`
	Digits        int    `json:"digits"`
	Period        uint64 `json:"period"`
	Counter       string `json:"counter"`
	Status        string `json:"status"`
	DuplicateType string `json:"duplicateType"`
	Message       string `json:"message"`
}

type fileImportRef struct {
	Path            string
	Index           int
	Digest          [32]byte
	Encrypted       bool
	EncryptedFormat string
	SourceID        string
}

// FileImportService imports plaintext authenticator exports locally. It keeps
// only pending file references between preview and confirmation and reparses
// the files after verifying their SHA-256 digest.
type FileImportService struct {
	mu          sync.Mutex
	vault       *VaultService
	selectFiles func() ([]string, error)
	batchID     string
	pendingRefs map[string]fileImportRef
	unlocking   bool
}

func NewFileImportService(vault *VaultService) *FileImportService {
	return &FileImportService{vault: vault}
}

func (s *FileImportService) setFileSelector(selector func() ([]string, error)) {
	s.mu.Lock()
	s.selectFiles = selector
	s.mu.Unlock()
}

// SelectAndPreviewFiles opens the native picker and previews supported plaintext and password-protected Aegis and 2FAS exports.
func (s *FileImportService) SelectAndPreviewFiles() ([]FileImportPreview, error) {
	s.vault.mu.Lock()
	unlockErr := s.vault.requireUnlockedLocked()
	s.vault.mu.Unlock()
	if unlockErr != nil {
		return nil, unlockErr
	}

	s.mu.Lock()
	s.batchID = ""
	s.pendingRefs = nil
	selector := s.selectFiles
	s.mu.Unlock()
	if selector == nil {
		return nil, errors.New("el selector de archivos de importación todavía no está disponible")
	}
	paths, err := selector()
	if err != nil {
		return nil, fmt.Errorf("no se pudieron seleccionar los archivos: %w", err)
	}
	if len(paths) == 0 {
		return []FileImportPreview{}, nil
	}
	if len(paths) > maxImportFilesPerBatch {
		return nil, fmt.Errorf("selecciona como máximo %d archivos por importación", maxImportFilesPerBatch)
	}

	type scannedRow struct {
		preview FileImportPreview
		account *otp.Account
		ref     fileImportRef
	}
	var scanned []scannedRow
	defer func() {
		for i := range scanned {
			if scanned[i].account != nil {
				scanned[i].account.Secret = ""
			}
		}
	}()

	for _, path := range paths {
		data, digest, readErr := readMigrationFile(path)
		if readErr != nil {
			previewID, idErr := randomPreviewID()
			if idErr != nil {
				return nil, idErr
			}
			scanned = append(scanned, scannedRow{preview: FileImportPreview{
				ID: previewID, FileName: filepath.Base(path), Status: "invalid",
				Message: safeMigrationFileError(readErr),
			}})
			continue
		}
		candidates, parseErr := migration.ParseAuthenticatorFile(filepath.Base(path), data)
		encryptedFormat := ""
		if errors.Is(parseErr, migration.ErrEncryptedImport) {
			switch strings.ToLower(filepath.Ext(path)) {
			case ".json":
				if migration.IsAegisPasswordProtected(data) {
					encryptedFormat = "Aegis"
				}
			case ".2fas":
				if migration.IsTwoFASPasswordProtected(data) {
					encryptedFormat = "2FAS"
				}
			}
		}
		wipeBytes(data)
		defer func(rows []migration.FileCandidate) {
			for i := range rows {
				if rows[i].Account != nil {
					rows[i].Account.Secret = ""
				}
			}
		}(candidates)
		if parseErr != nil {
			if encryptedFormat != "" {
				previewID, idErr := randomPreviewID()
				if idErr != nil {
					return nil, idErr
				}
				ref := fileImportRef{Path: path, Index: -1, Digest: digest, Encrypted: true, EncryptedFormat: encryptedFormat, SourceID: previewID}
				preview := FileImportPreview{
					ID: previewID, SourceID: previewID,
					FileName: filepath.Base(path), Format: encryptedFormat,
					Status:  "locked",
					Message: "Copia cifrada. Introduce su contraseña para mostrar las cuentas.",
				}
				scanned = append(scanned, scannedRow{preview: preview, ref: ref})
				continue
			}
			status, message := importErrorPreview(parseErr)
			previewID, idErr := randomPreviewID()
			if idErr != nil {
				return nil, idErr
			}
			scanned = append(scanned, scannedRow{preview: FileImportPreview{
				ID: previewID, FileName: filepath.Base(path), Status: status, Message: message,
			}})
			continue
		}
		for index := range candidates {
			candidate := &candidates[index]
			previewID, idErr := randomPreviewID()
			if idErr != nil {
				return nil, idErr
			}
			preview := FileImportPreview{
				ID: previewID, FileName: filepath.Base(path), Format: candidate.Format,
				Issuer: candidate.Issuer, Account: candidate.Name, Kind: candidate.Kind,
				Algorithm: candidate.Algo, Digits: candidate.Digits, Period: candidate.Period,
				Counter: fmt.Sprint(candidate.Counter), Status: candidate.Status, Message: candidate.Message,
			}
			var account *otp.Account
			if candidate.Account != nil {
				copyAccount := *candidate.Account
				account = &copyAccount
				candidate.Account.Secret = ""
			}
			scanned = append(scanned, scannedRow{preview: preview, account: account, ref: fileImportRef{Path: path, Index: index, Digest: digest}})
		}
		if len(scanned) > maxImportItemsPerBatch {
			return nil, fmt.Errorf("la selección contiene más de %d cuentas; divide la importación en varios grupos", maxImportItemsPerBatch)
		}
	}

	s.vault.mu.Lock()
	defer s.vault.mu.Unlock()
	if err := s.vault.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	payload, err := decodeVaultPayload(s.vault.sessionPayload)
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range payload.Accounts {
			payload.Accounts[i].Secret = ""
		}
	}()

	batchID, idErr := randomPreviewID()
	if idErr != nil {
		return nil, idErr
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchID = batchID
	s.pendingRefs = make(map[string]fileImportRef)
	accepted := make([]otp.Account, 0, len(scanned))
	defer func() {
		for i := range accepted {
			accepted[i].Secret = ""
		}
	}()
	previews := make([]FileImportPreview, 0, len(scanned))
	for _, item := range scanned {
		preview := item.preview
		if preview.Status == "locked" {
			s.pendingRefs[preview.ID] = item.ref
			previews = append(previews, preview)
			continue
		}
		if item.account == nil || preview.Status != "ready" {
			previews = append(previews, preview)
			continue
		}
		candidate := *item.account
		assessment := assessImportDuplicates(payload.Accounts, accepted, candidate)
		preview.Status = assessment.Status
		preview.DuplicateType = assessment.Type
		preview.Message = assessment.Message
		if assessment.Status != "duplicate" {
			accepted = append(accepted, candidate)
			s.pendingRefs[preview.ID] = item.ref
		}
		item.account.Secret = ""
		previews = append(previews, preview)
	}
	return previews, nil
}

// ConfirmImport reparses the selected plaintext files, verifies their hashes
// and writes all selected accounts in a single encrypted vault transaction.
func (s *FileImportService) ConfirmImport(ids []string) ([]AccountView, error) {
	return s.confirmImport(ids, nil)
}

// ConfirmImportWithPasswords imports password-protected Aegis and 2FAS exports.
func (s *FileImportService) ConfirmImportWithPasswords(ids []string, passwords map[string]string) ([]AccountView, error) {
	defer clearImportPasswords(passwords)
	if len(passwords) > maxImportFilesPerBatch {
		return nil, errors.New("demasiadas contraseñas para esta importación")
	}
	return s.confirmImport(ids, passwords)
}

func (s *FileImportService) confirmImport(ids []string, encryptedPasswords map[string]string) ([]AccountView, error) {
	if len(ids) == 0 || len(ids) > maxImportItemsPerBatch {
		return nil, fmt.Errorf("selecciona entre 1 y %d autenticadores válidos", maxImportItemsPerBatch)
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if len(id) != 32 {
			return nil, errors.New("identificador de vista previa no válido")
		}
		if _, ok := seen[id]; ok {
			return nil, errors.New("la selección contiene elementos repetidos")
		}
		seen[id] = struct{}{}
	}

	s.mu.Lock()
	batchID := s.batchID
	refs := make(map[string]fileImportRef, len(ids))
	for _, id := range ids {
		ref, ok := s.pendingRefs[id]
		if !ok {
			s.mu.Unlock()
			return nil, errors.New("la vista previa expiró; vuelve a seleccionar los archivos")
		}
		refs[id] = ref
	}
	s.mu.Unlock()
	if batchID == "" {
		return nil, errors.New("no hay una importación de archivos pendiente")
	}

	accounts := make(map[string]otp.Account, len(ids))
	defer clearAccountSecrets(accounts)
	parsedByPath := make(map[string][]migration.FileCandidate)
	defer func() {
		for path, candidates := range parsedByPath {
			for index := range candidates {
				if candidates[index].Account != nil {
					candidates[index].Account.Secret = ""
				}
			}
			delete(parsedByPath, path)
		}
	}()
	for id, ref := range refs {
		if ref.Encrypted {
			if password, ok := encryptedPasswords[ref.SourceID]; !ok || password == "" {
				return nil, errors.New("introduce nuevamente la contraseña de la copia cifrada seleccionada")
			}
		}
		candidates, ok := parsedByPath[ref.Path]
		if !ok {
			data, digest, err := readMigrationFile(ref.Path)
			if err != nil {
				return nil, fmt.Errorf("no se pudo verificar %s: %w", filepath.Base(ref.Path), err)
			}
			if digest != ref.Digest {
				wipeBytes(data)
				return nil, fmt.Errorf("el archivo %s cambió desde la vista previa; vuelve a seleccionarlo", filepath.Base(ref.Path))
			}
			if ref.Encrypted {
				x := []byte(encryptedPasswords[ref.SourceID])
				candidates, err = parseEncryptedImport(data, x, ref.EncryptedFormat)
				wipeBytes(x)
			} else {
				candidates, err = migration.ParseAuthenticatorFile(filepath.Base(ref.Path), data)
			}
			wipeBytes(data)
			if err != nil {
				if errors.Is(err, migration.ErrInvalidImportPassword) || errors.Is(err, migration.ErrEncryptedImportIntegrity) {
					return nil, errors.New("la contraseña es incorrecta o la copia cifrada no pudo autenticarse")
				}
				return nil, fmt.Errorf("no se pudo verificar el archivo %s", filepath.Base(ref.Path))
			}
			parsedByPath[ref.Path] = candidates
		}
		if ref.Index < 0 || ref.Index >= len(candidates) || candidates[ref.Index].Account == nil || candidates[ref.Index].Status != "ready" {
			return nil, errors.New("la cuenta seleccionada ya no coincide con la vista previa")
		}
		copyAccount := *candidates[ref.Index].Account
		accounts[id] = copyAccount
	}

	s.vault.mu.Lock()
	defer s.vault.mu.Unlock()
	if err := s.vault.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.batchID != batchID {
		return nil, errors.New("la vista previa cambió; vuelve a revisar la importación")
	}
	for id, ref := range refs {
		current, ok := s.pendingRefs[id]
		if !ok || current != ref {
			return nil, errors.New("la vista previa expiró; vuelve a seleccionar los archivos")
		}
	}

	payload, err := decodeVaultPayload(s.vault.sessionPayload)
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range payload.Accounts {
			payload.Accounts[i].Secret = ""
		}
	}()
	if len(payload.Accounts)+len(accounts) > maxAccounts {
		return nil, errors.New("la importación superaría el máximo de autenticadores de la bóveda")
	}
	newRecords := make([]vaultAccount, 0, len(ids))
	defer func() {
		for i := range newRecords {
			newRecords[i].Secret = ""
		}
	}()
	views := make([]AccountView, 0, len(ids))
	now := time.Now()
	for _, id := range ids {
		candidate := accounts[id]
		if duplicateInVault(payload.Accounts, candidate) || duplicateInBatchRecords(newRecords, candidate) {
			return nil, errors.New("una cuenta ya existe o está duplicada; cancela y vuelve a generar la vista previa")
		}
		issuer, err := normalizeDisplayField(candidate.Issuer, true)
		if err != nil {
			return nil, err
		}
		accountName, err := normalizeDisplayField(candidate.Account, false)
		if err != nil {
			return nil, err
		}
		secret, err := otp.NormalizeSecret(candidate.Secret)
		if err != nil {
			return nil, err
		}
		options, err := otp.NormalizeOptions(otp.Options{Algorithm: candidate.Algorithm, Digits: candidate.Digits, Period: candidate.Period})
		if err != nil {
			return nil, err
		}
		idBytes := make([]byte, 16)
		if _, err := rand.Read(idBytes); err != nil {
			return nil, fmt.Errorf("generar identificador de cuenta: %w", err)
		}
		record := vaultAccount{
			ID: hex.EncodeToString(idBytes), Issuer: issuer, Account: accountName,
			Kind: candidate.Kind, Secret: secret, Algorithm: options.Algorithm,
			Digits: options.Digits, Period: options.Period, Counter: candidate.Counter,
			CreatedAt: time.Now().Unix(), SortOrder: nextAccountSortOrder(payload.Accounts) + len(newRecords),
			Tags: []string{},
		}
		if record.Kind != otp.TOTP && record.Kind != otp.HOTP {
			return nil, errors.New("tipo de autenticador no válido")
		}
		// Build each frontend view exactly once, before changing the encrypted vault.
		// Any view-construction error must abort the import before persistence.
		view, err := makeAccountView(record, now)
		if err != nil {
			return nil, err
		}
		views = append(views, view)
		newRecords = append(newRecords, record)
	}
	payload.Accounts = append(payload.Accounts, newRecords...)
	if err := s.vault.persistPayloadLocked(payload); err != nil {
		return nil, err
	}
	clearAccountSecrets(accounts)
	s.batchID = ""
	s.pendingRefs = nil
	return views, nil
}

func (s *FileImportService) CancelImport() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchID = ""
	s.pendingRefs = nil
	return nil
}

func (s *FileImportService) ServiceShutdown() error { return s.CancelImport() }

func readMigrationFile(path string) ([]byte, [32]byte, error) {
	var zero [32]byte
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".json", ".2fas", ".csv", ".txt", ".uri", ".otpauth":
	default:
		return nil, zero, errors.New("formato no compatible; selecciona JSON, 2FAS, CSV o TXT")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > migration.MaxImportFileBytes {
		return nil, zero, errors.New("el archivo está vacío, no es un archivo normal o supera 12 MiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, zero, errors.New("no se pudo abrir el archivo seleccionado")
	}
	opened, statErr := file.Stat()
	if statErr != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		_ = file.Close()
		return nil, zero, errors.New("el archivo seleccionado cambió durante la apertura")
	}
	data, readErr := io.ReadAll(io.LimitReader(file, migration.MaxImportFileBytes+1))
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(data) == 0 || len(data) > migration.MaxImportFileBytes {
		wipeBytes(data)
		return nil, zero, errors.New("no se pudo leer el archivo dentro del límite permitido")
	}
	return data, sha256.Sum256(data), nil
}

func importErrorPreview(err error) (string, string) {
	if errors.Is(err, migration.ErrEncryptedImport) {
		return "unsupported", "El archivo está protegido por contraseña. Exporta una copia sin contraseña desde la aplicación de origen para importarlo."
	}
	if errors.Is(err, migration.ErrUnsupportedImportFormat) {
		return "unsupported", "El formato de este archivo todavía no es compatible con GEN2FA."
	}
	return "invalid", "No se pudo interpretar el archivo. Comprueba que sea una exportación válida y no esté dañada."
}

func safeMigrationFileError(err error) string {
	if err == nil {
		return "No se pudo procesar el archivo."
	}
	return err.Error()
}
