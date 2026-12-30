package vaultstore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestVaultOperationsRejectSymlinkedParent(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")

	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}

	original := filepath.Join(outside, "vault.g2fa")
	originalData := []byte("original-encrypted-envelope")
	if err := os.WriteFile(original, originalData, 0o600); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(root, "redirected")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("no se pudo crear el enlace simbólico: %v", err)
	}

	redirected := filepath.Join(link, "vault.g2fa")

	if err := ValidatePath(redirected); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("ValidatePath debía rechazar el enlace: %v", err)
	}
	if _, err := Exists(redirected); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Exists debía rechazar el enlace: %v", err)
	}
	if _, err := Read(redirected); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Read debía rechazar el enlace: %v", err)
	}
	if err := Delete(redirected); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Delete debía rechazar el enlace: %v", err)
	}
	if err := ReplaceAtomic(redirected, []byte("replacement")); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("ReplaceAtomic debía rechazar el enlace: %v", err)
	}
	if err := CreateNewAtomic(filepath.Join(link, "new-vault.g2fa"), []byte("new-envelope")); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("CreateNewAtomic debía rechazar el enlace: %v", err)
	}

	got, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(originalData) {
		t.Fatal("el archivo externo fue modificado")
	}

	if _, err := os.Stat(filepath.Join(outside, "new-vault.g2fa")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("se creó un archivo fuera del almacenamiento: %v", err)
	}
}

func TestVaultValidatePathRejectsSymlinkLeaf(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "target.g2fa")
	link := filepath.Join(root, "link.g2fa")

	if err := os.WriteFile(target, []byte("protected"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("no se pudo crear el enlace simbólico: %v", err)
	}

	if err := ValidatePath(link); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("se esperaba ErrUnsafePath: %v", err)
	}
	if err := Delete(link); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Delete debía rechazar el enlace: %v", err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("el archivo de destino fue afectado: %v", err)
	}
}
