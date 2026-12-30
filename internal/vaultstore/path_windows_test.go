//go:build windows

package vaultstore

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestVaultOperationsRejectWindowsDirectoryJunction(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside")

	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}

	original := filepath.Join(outside, "vault.g2fa")
	originalData := []byte("protected-outside-vault")
	if err := os.WriteFile(original, originalData, 0o600); err != nil {
		t.Fatal(err)
	}

	junction := filepath.Join(root, "junction")
	output, err := exec.Command("cmd.exe", "/c", "mklink", "/J", junction, outside).CombinedOutput()
	if err != nil {
		t.Skipf("no se pudo crear junction de prueba: %v: %s", err, output)
	}
	t.Cleanup(func() { _ = os.Remove(junction) })

	redirected := filepath.Join(junction, "vault.g2fa")

	if err := ValidatePath(redirected); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("ValidatePath debía rechazar junction: %v", err)
	}
	if _, err := Read(redirected); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Read debía rechazar junction: %v", err)
	}
	if err := Delete(redirected); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("Delete debía rechazar junction: %v", err)
	}
	if err := ReplaceAtomic(redirected, []byte("replacement")); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("ReplaceAtomic debía rechazar junction: %v", err)
	}
	if err := CreateNewAtomic(filepath.Join(junction, "new-vault.g2fa"), []byte("new-envelope")); !errors.Is(err, ErrUnsafePath) {
		t.Fatalf("CreateNewAtomic debía rechazar junction: %v", err)
	}

	got, err := os.ReadFile(original)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(originalData) {
		t.Fatal("el archivo externo fue modificado")
	}
}
