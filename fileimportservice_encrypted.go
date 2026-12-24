package main

import (
	"errors"
	"fmt"
	"path/filepath"
	"unicode/utf8"

	"gen2fa.local/desktop/internal/migration"
	"gen2fa.local/desktop/internal/otp"
)

func clearImportPasswords(passwords map[string]string) {
	for id := range passwords {
		passwords[id] = ""
		delete(passwords, id)
	}
}

func clearMigrationCandidates(candidates []migration.FileCandidate) {
	for i := range candidates {
		if candidates[i].Account != nil {
			candidates[i].Account.Secret = ""
			candidates[i].Account = nil
		}
	}
}

func parseEncryptedImport(data, password []byte, format string) ([]migration.FileCandidate, error) {
	switch format {
	case "Aegis":
		return migration.ParseAegisWithPassword(data, password)
	case "2FAS":
		return migration.ParseTwoFASWithPassword(data, password)
	default:
		return nil, errors.New("formato cifrado no compatible")
	}
}

// UnlockEncryptedFile creates a safe preview for supported encrypted exports.
// Passwords and OTP seeds are not retained between unlocking and confirmation.
func (s *FileImportService) UnlockEncryptedFile(previewID, password string) ([]FileImportPreview, error) {
	if len(previewID) != 32 || password == "" ||
		len(password) > 1024 || !utf8.ValidString(password) {
		return nil, errors.New("identificador o contraseña no válidos")
	}

	s.mu.Lock()
	batchID := s.batchID
	ref, exists := s.pendingRefs[previewID]

	if batchID == "" || !exists || !ref.Encrypted ||
		ref.Index != -1 || ref.SourceID != previewID ||
		(ref.EncryptedFormat != "Aegis" && ref.EncryptedFormat != "2FAS") {
		s.mu.Unlock()
		return nil, errors.New("la vista previa cifrada expiró; vuelve a seleccionar el archivo")
	}

	if s.unlocking {
		s.mu.Unlock()
		return nil, errors.New("ya hay otro archivo cifrado en proceso de desbloqueo")
	}

	s.unlocking = true
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		s.unlocking = false
		s.mu.Unlock()
	}()

	data, digest, err := readMigrationFile(ref.Path)
	if err != nil {
		return nil, errors.New("no se pudo leer el archivo cifrado")
	}
	defer wipeBytes(data)

	if digest != ref.Digest {
		return nil, errors.New("el archivo cambió desde la vista previa; vuelve a seleccionarlo")
	}

	passwordBytes := []byte(password)
	candidates, err := parseEncryptedImport(data, passwordBytes, ref.EncryptedFormat)
	wipeBytes(passwordBytes)

	if err != nil {
		if errors.Is(err, migration.ErrInvalidImportPassword) ||
			errors.Is(err, migration.ErrEncryptedImportIntegrity) {
			return nil, errors.New("la contraseña es incorrecta o la copia cifrada no pudo autenticarse")
		}
		return nil, errors.New("no se pudo interpretar la copia cifrada")
	}
	defer clearMigrationCandidates(candidates)

	if len(candidates) == 0 || len(candidates) > maxImportItemsPerBatch {
		return nil, errors.New("la copia cifrada no contiene una selección válida de cuentas")
	}

	// Lock order: vault first, then import service.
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

	s.mu.Lock()
	defer s.mu.Unlock()

	current, exists := s.pendingRefs[previewID]
	if s.batchID != batchID || !exists || current != ref {
		return nil, errors.New("la vista previa cambió durante el desbloqueo")
	}

	previews := make([]FileImportPreview, 0, len(candidates))
	newRefs := make(map[string]fileImportRef)
	accepted := make([]otp.Account, 0, len(candidates))

	defer func() {
		for i := range accepted {
			accepted[i].Secret = ""
		}
	}()

	for index := range candidates {
		candidate := &candidates[index]

		id, err := randomPreviewID()
		if err != nil {
			return nil, err
		}

		preview := FileImportPreview{
			ID:        id,
			SourceID:  previewID,
			FileName:  filepath.Base(ref.Path),
			Format:    candidate.Format,
			Issuer:    candidate.Issuer,
			Account:   candidate.Name,
			Kind:      candidate.Kind,
			Algorithm: candidate.Algo,
			Digits:    candidate.Digits,
			Period:    candidate.Period,
			Counter:   fmt.Sprint(candidate.Counter),
			Status:    candidate.Status,
			Message:   candidate.Message,
		}

		if candidate.Account != nil && candidate.Status == "ready" {
			assessment := assessImportDuplicates(payload.Accounts, accepted, *candidate.Account)

			preview.Status = assessment.Status
			preview.DuplicateType = assessment.Type
			preview.Message = assessment.Message

			if assessment.Status != "duplicate" {
				accepted = append(accepted, *candidate.Account)
				newRefs[id] = fileImportRef{
					Path:            ref.Path,
					Index:           index,
					Digest:          digest,
					Encrypted:       true,
					EncryptedFormat: ref.EncryptedFormat,
					SourceID:        previewID,
				}
			}
		}

		previews = append(previews, preview)
	}

	if len(s.pendingRefs)-1+len(newRefs) > maxImportItemsPerBatch {
		return nil, fmt.Errorf("la selección supera el máximo de %d cuentas", maxImportItemsPerBatch)
	}

	delete(s.pendingRefs, previewID)

	for id, candidateRef := range newRefs {
		s.pendingRefs[id] = candidateRef
	}

	return previews, nil
}
