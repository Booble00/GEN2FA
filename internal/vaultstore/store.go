// Package vaultstore provides bounded, atomic storage for the encrypted GEN2FA
// vault envelope. It never receives or writes decrypted account data.
package vaultstore

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const MaxEnvelopeBytes = 48 << 20 // Must match the vaultcrypto envelope limit.

var (
	ErrAlreadyExists = errors.New("ya existe una bóveda en esta ubicación")
	ErrNotRegular    = errors.New("el archivo de la bóveda no es un archivo regular")
	ErrTooLarge      = errors.New("el archivo de la bóveda supera el tamaño permitido")
)

// Exists reports whether path exists. Non-regular files are rejected rather
// than treated as a vault.
func Exists(path string) (bool, error) {
	if err := ValidatePath(path); err != nil {
		return false, fmt.Errorf("validar ruta de bóveda: %w", err)
	}

	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("comprobar bóveda: %w", err)
	}
	if !info.Mode().IsRegular() {
		return false, ErrNotRegular
	}
	return true, nil
}

// Read returns the encrypted envelope only. It rejects symlinks, non-regular
// files, and files over the configured size limit.
func Read(path string) ([]byte, error) {
	if err := ValidatePath(path); err != nil {
		return nil, fmt.Errorf("validar ruta de bóveda: %w", err)
	}

	info, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("abrir bóveda: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if info.Size() < 1 || info.Size() > MaxEnvelopeBytes {
		return nil, ErrTooLarge
	}

	if err := restrictExistingPath(path, false); err != nil {
		return nil, fmt.Errorf("proteger permisos de la bóveda: %w", err)
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("leer bóveda: %w", err)
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, MaxEnvelopeBytes+1))
	if err != nil {
		return nil, fmt.Errorf("leer contenido de la bóveda: %w", err)
	}
	if len(data) == 0 || len(data) > MaxEnvelopeBytes {
		return nil, ErrTooLarge
	}
	return data, nil
}

// CreateNewAtomic writes a new encrypted envelope through a temporary file in
// the same directory, flushes it, and renames it into place. It refuses to
// replace an existing vault. The caller must serialize concurrent operations.
func CreateNewAtomic(path string, data []byte) error {
	if err := ValidatePath(path); err != nil {
		return fmt.Errorf("validar ruta antes de crear bóveda: %w", err)
	}

	if len(data) == 0 || len(data) > MaxEnvelopeBytes {
		return ErrTooLarge
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("crear directorio de bóveda: %w", err)
	}
	if err := ValidatePath(path); err != nil {
		return fmt.Errorf("validar ruta tras crear directorio: %w", err)
	}
	if err := restrictExistingPath(dir, true); err != nil {
		return fmt.Errorf("proteger directorio de bóveda: %w", err)
	}

	exists, err := Exists(path)
	if err != nil {
		return err
	}
	if exists {
		return ErrAlreadyExists
	}

	tmp, err := os.CreateTemp(dir, ".gen2fa-vault-*.tmp")
	if err != nil {
		return fmt.Errorf("crear archivo temporal: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("restringir permisos del temporal: %w", err)
	}
	if err := restrictExistingPath(tmpName, false); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("proteger archivo temporal: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("escribir bóveda temporal: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sincronizar bóveda temporal: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("cerrar bóveda temporal: %w", err)
	}

	// The service mutex and the preflight existence check prevent concurrent
	// writes inside this application. The destination is never intentionally
	// overwritten by this create-only operation.
	if err := commitNoReplace(tmpName, path); err != nil {
		if exists, statErr := Exists(path); statErr == nil && exists {
			return ErrAlreadyExists
		}
		return fmt.Errorf("finalizar creación de bóveda: %w", err)
	}
	if err := restrictExistingPath(path, false); err != nil {
		// Do not leave a newly-created file with uncertain access controls.
		_ = os.Remove(path)
		return fmt.Errorf("aplicar permisos finales a la bóveda: %w", err)
	}
	return nil
}

// ReplaceAtomic atomically replaces an existing encrypted vault envelope.
// The replacement is written to a restricted temporary file in the same
// directory, flushed, and then renamed over the destination. It refuses to
// create a new vault; use CreateNewAtomic for first-time creation.
// The caller must serialize concurrent vault mutations.
func ReplaceAtomic(path string, data []byte) error {
	if err := ValidatePath(path); err != nil {
		return fmt.Errorf("validar ruta antes de reemplazar bóveda: %w", err)
	}

	if len(data) == 0 || len(data) > MaxEnvelopeBytes {
		return ErrTooLarge
	}

	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("comprobar b\u00f3veda para reemplazo: %w", err)
	}
	if !info.Mode().IsRegular() {
		return ErrNotRegular
	}

	dir := filepath.Dir(path)
	if err := restrictExistingPath(dir, true); err != nil {
		return fmt.Errorf("proteger directorio de b\u00f3veda: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".gen2fa-vault-update-*.tmp")
	if err != nil {
		return fmt.Errorf("crear archivo temporal de actualizaci\u00f3n: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("restringir permisos del temporal: %w", err)
	}
	if err := restrictExistingPath(tmpName, false); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("proteger archivo temporal: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("escribir b\u00f3veda temporal: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sincronizar b\u00f3veda temporal: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("cerrar b\u00f3veda temporal: %w", err)
	}

	// The temporary file already has the final restrictive ACL/mode. Renaming
	// it preserves those permissions and avoids a window with inherited access.
	if err := replaceExisting(tmpName, path); err != nil {
		return fmt.Errorf("reemplazar b\u00f3veda cifrada: %w", err)
	}
	if err := syncDirectory(dir); err != nil {
		return fmt.Errorf("sincronizar directorio de b\u00f3veda: %w", err)
	}
	return nil
}
