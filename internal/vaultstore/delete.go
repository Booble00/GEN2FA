package vaultstore

import (
	"errors"
	"fmt"
	"os"
)

// Delete removes only an existing regular encrypted vault file.
// Missing files are accepted to support interrupted-delete recovery.
func Delete(path string) error {
	if path == "" {
		return errors.New("ruta de bóveda vacía")
	}

	info, err := os.Lstat(path)
	if err := ValidatePath(path); err != nil {
		return fmt.Errorf("validar ruta antes de eliminar bóveda: %w", err)
	}

	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("comprobar archivo antes de eliminar: %w", err)
	}
	if !info.Mode().IsRegular() {
		return ErrNotRegular
	}
	if err := os.Remove(path); err != nil {
		return fmt.Errorf("eliminar archivo cifrado: %w", err)
	}
	return nil
}
