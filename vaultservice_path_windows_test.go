//go:build windows

package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"gen2fa.local/desktop/internal/vaultstore"
)

func TestVaultServiceRejectsRegisteredVaultDirectoryJunction(t *testing.T) {
	configDir := t.TempDir()
	service := newVaultServiceAt(configDir)
	defer service.ServiceShutdown()

	_, namedID := createDeletionTestVaults(t, service)

	vaultsDir := filepath.Join(configDir, "GEN2FA", "vaults")
	namedDir := filepath.Join(vaultsDir, namedID)
	outsideDir := filepath.Join(configDir, "outside-vault-"+namedID)
	junction := namedDir

	if err := os.Rename(namedDir, outsideDir); err != nil {
		t.Fatalf("mover directorio de prueba: %v", err)
	}

	t.Cleanup(func() {
		_ = os.Remove(junction)
		_ = os.Rename(outsideDir, namedDir)
	})

	vaultFile := filepath.Join(outsideDir, "vault.g2fa")
	before, err := os.ReadFile(vaultFile)
	if err != nil {
		t.Fatalf("leer bóveda original: %v", err)
	}

	output, err := exec.Command(
		"cmd.exe", "/c", "mklink", "/J", junction, outsideDir,
	).CombinedOutput()
	if err != nil {
		t.Skipf("no se pudo crear junction de prueba: %v: %s", err, output)
	}

	_, err = service.ListVaults()
	if !errors.Is(err, vaultstore.ErrUnsafePath) {
		t.Fatalf("ListVaults debía rechazar la junction con ErrUnsafePath; obtenido: %v", err)
	}

	after, err := os.ReadFile(vaultFile)
	if err != nil {
		t.Fatalf("leer bóveda original después del rechazo: %v", err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("la bóveda externa fue modificada durante el descubrimiento")
	}
}
