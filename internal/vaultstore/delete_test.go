package vaultstore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDeleteEncryptedVaultFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "GEN2FA", "vault.g2fa")
	original := []byte("encrypted-test-envelope")

	if err := CreateNewAtomic(path, original); err != nil {
		t.Fatalf("CreateNewAtomic: %v", err)
	}

	if err := Delete(path); err != nil {
		t.Fatalf("Delete: %v", err)
	}

	exists, err := Exists(path)
	if err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("el archivo cifrado sigue existiendo")
	}

	if err := Delete(path); err != nil {
		t.Fatalf("Delete de archivo ausente debe ser idempotente: %v", err)
	}
}

func TestDeleteRejectsDirectoriesAndEmptyPaths(t *testing.T) {
	if err := Delete(""); err == nil {
		t.Fatal("se esperaba rechazo de una ruta vacía")
	}

	dir := t.TempDir()
	if err := Delete(dir); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("se esperaba ErrNotRegular, recibido %v", err)
	}

	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("el directorio no debe eliminarse: %v", err)
	}
}
