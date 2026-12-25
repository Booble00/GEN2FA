package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeOfficialEncryptedAegisFixture(t *testing.T) string {
	t.Helper()

	source := filepath.Join("internal", "migration", "testdata", "aegis_encrypted.json")
	data, err := os.ReadFile(source)
	if err != nil {
		t.Fatal(err)
	}
	return writeFileImportTest(t, "encrypted-aegis.json", string(data))
}

func selectEncryptedAegis(t *testing.T, service *FileImportService, path string) FileImportPreview {
	t.Helper()

	service.setFileSelector(func() ([]string, error) {
		return []string{path}, nil
	})

	previews, err := service.SelectAndPreviewFiles()
	if err != nil || len(previews) != 1 || previews[0].Status != "locked" {
		t.Fatalf("vista bloqueada inesperada: %#v, err=%v", previews, err)
	}
	return previews[0]
}

func TestFileImportServiceEncryptedAegisUnlockAndConfirm(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	service := NewFileImportService(vault)
	defer service.CancelImport()

	locked := selectEncryptedAegis(t, service, writeOfficialEncryptedAegisFixture(t))

	items, err := service.UnlockEncryptedFile(locked.ID, "test")
	if err != nil {
		t.Fatal(err)
	}

	var selected []string
	for _, item := range items {
		if item.Status == "ready" || item.Status == "review" {
			selected = append(selected, item.ID)
		}
	}
	if len(selected) == 0 {
		t.Fatalf("no hay cuentas seleccionables: %#v", items)
	}

	passwords := map[string]string{locked.ID: "test"}
	views, err := service.ConfirmImportWithPasswords(selected, passwords)
	if err != nil {
		t.Fatal(err)
	}

	if len(passwords) != 0 {
		t.Fatal("no se limpió el mapa temporal de contraseñas")
	}
	if len(views) != len(selected) {
		t.Fatalf("vistas = %d; esperadas = %d", len(views), len(selected))
	}

	accounts, err := vault.ListAccounts()
	if err != nil || len(accounts) != len(selected) {
		t.Fatalf("cuentas = %d, err=%v", len(accounts), err)
	}
}

func TestFileImportServiceEncryptedAegisWrongPasswordCanRetry(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	service := NewFileImportService(vault)
	defer service.CancelImport()

	locked := selectEncryptedAegis(t, service, writeOfficialEncryptedAegisFixture(t))

	if _, err := service.UnlockEncryptedFile(locked.ID, "incorrecta"); err == nil ||
		!strings.Contains(strings.ToLower(err.Error()), "contraseña") {
		t.Fatalf("se esperaba rechazo de contraseña: %v", err)
	}

	items, err := service.UnlockEncryptedFile(locked.ID, "test")
	if err != nil || len(items) == 0 {
		t.Fatalf("el reintento falló: %#v, err=%v", items, err)
	}
}

func TestFileImportServiceEncryptedAegisRejectsChangedSource(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	path := writeOfficialEncryptedAegisFixture(t)
	service := NewFileImportService(vault)
	defer service.CancelImport()

	locked := selectEncryptedAegis(t, service, path)

	items, err := service.UnlockEncryptedFile(locked.ID, "test")
	if err != nil {
		t.Fatal(err)
	}

	var selected []string
	for _, item := range items {
		if item.Status == "ready" || item.Status == "review" {
			selected = append(selected, item.ID)
		}
	}
	if len(selected) == 0 {
		t.Fatalf("no hay cuentas seleccionables: %#v", items)
	}

	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("\n")); err != nil {
		_ = file.Close()
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}

	passwords := map[string]string{locked.ID: "test"}
	_, err = service.ConfirmImportWithPasswords(selected, passwords)

	if err == nil || !strings.Contains(err.Error(), "cambió") {
		t.Fatalf("se esperaba rechazo por archivo modificado: %v", err)
	}

	accounts, err := vault.ListAccounts()
	if err != nil || len(accounts) != 0 {
		t.Fatalf("la bóveda cambió: cuentas=%d, err=%v", len(accounts), err)
	}
}
