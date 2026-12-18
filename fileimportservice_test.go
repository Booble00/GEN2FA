package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gen2fa.local/desktop/internal/otp"
)

const fileImportTestSecret = "JBSWY3DPEHPK3PXP"
const fileImportTestSecretTwo = "KRUGS4ZANFZSAYJA"

func writeFileImportTest(t *testing.T, name, contents string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func twoFASTestExport() string {
	return `{"services":[{"name":"GitHub","secret":"` + fileImportTestSecret + `","otp":{"label":"personal","account":"alice@example.com","issuer":"GitHub","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}},{"name":"Example","secret":"` + fileImportTestSecretTwo + `","otp":{"account":"bob@example.com","issuer":"Example","digits":8,"period":60,"algorithm":"SHA256","tokenType":"TOTP"}}]}`
}

func TestFileImportServicePreviewAndConfirmIsTransactional(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()
	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	path := writeFileImportTest(t, "backup.2fas", twoFASTestExport())
	service := NewFileImportService(vault)
	service.setFileSelector(func() ([]string, error) { return []string{path}, nil })

	previews, err := service.SelectAndPreviewFiles()
	if err != nil {
		t.Fatalf("SelectAndPreviewFiles: %v", err)
	}
	if len(previews) != 2 || previews[0].Status != "ready" || previews[1].Status != "ready" {
		t.Fatalf("unexpected previews: %#v", previews)
	}
	encoded, err := json.Marshal(previews)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), fileImportTestSecret) || strings.Contains(strings.ToLower(string(encoded)), "secret") {
		t.Fatalf("preview leaked seed field/data: %s", encoded)
	}

	views, err := service.ConfirmImport([]string{previews[0].ID, previews[1].ID})
	if err != nil {
		t.Fatalf("ConfirmImport: %v", err)
	}
	if len(views) != 2 {
		t.Fatalf("got %d imported views, want 2", len(views))
	}
	accounts, err := vault.ListAccounts()
	if err != nil || len(accounts) != 2 {
		t.Fatalf("ListAccounts got %d accounts, err=%v", len(accounts), err)
	}
	if accounts[0].Account != "alice@example.com" || accounts[1].Account != "bob@example.com" {
		t.Fatalf("wrong imported accounts/order: %#v", accounts)
	}
}

func TestFileImportServiceRejectsFileChangedAfterPreview(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()
	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	path := writeFileImportTest(t, "backup.2fas", twoFASTestExport())
	service := NewFileImportService(vault)
	service.setFileSelector(func() ([]string, error) { return []string{path}, nil })
	previews, err := service.SelectAndPreviewFiles()
	if err != nil || len(previews) == 0 {
		t.Fatalf("SelectAndPreviewFiles: previews=%#v err=%v", previews, err)
	}
	if err := os.WriteFile(path, []byte(strings.ReplaceAll(twoFASTestExport(), "alice@example.com", "changed@example.com")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ConfirmImport([]string{previews[0].ID}); err == nil || !strings.Contains(err.Error(), "cambió") {
		t.Fatalf("changed source file should be rejected, got %v", err)
	}
	accounts, err := vault.ListAccounts()
	if err != nil || len(accounts) != 0 {
		t.Fatalf("changed source file must not mutate vault: %#v, err=%v", accounts, err)
	}
}

func TestFileImportServiceDetectsExistingDuplicate(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()
	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.AddAccount("totp", "GitHub", "alice@example.com", fileImportTestSecret, "SHA1", 6, 30, "0"); err != nil {
		t.Fatal(err)
	}
	path := writeFileImportTest(t, "backup.2fas", twoFASTestExport())
	service := NewFileImportService(vault)
	service.setFileSelector(func() ([]string, error) { return []string{path}, nil })
	previews, err := service.SelectAndPreviewFiles()
	if err != nil {
		t.Fatal(err)
	}
	if previews[0].Status != "duplicate" || previews[1].Status != "ready" {
		t.Fatalf("expected duplicate detection for first item: %#v", previews)
	}
}

func TestFileImportServiceReportsEncryptedExportWithoutImporting(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()
	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	path := writeFileImportTest(t, "encrypted.json", `{"version":1,"header":{"slots":[],"params":{}},"db":"AQIDBA=="}`)
	service := NewFileImportService(vault)
	service.setFileSelector(func() ([]string, error) { return []string{path}, nil })
	previews, err := service.SelectAndPreviewFiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(previews) != 1 || previews[0].Status != "unsupported" || !strings.Contains(previews[0].Message, "contraseña") {
		t.Fatalf("encrypted export should be marked unsupported: %#v", previews)
	}
}

func TestFileImportServiceRequiresUnlockedVault(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()
	service := NewFileImportService(vault)
	service.setFileSelector(func() ([]string, error) { return nil, nil })
	if _, err := service.SelectAndPreviewFiles(); err == nil {
		t.Fatal("file import should require an unlocked vault")
	}
}

func TestFileImportPreviewTypeDoesNotCarrySeed(t *testing.T) {
	account := otp.Account{Kind: otp.TOTP, Issuer: "Example", Account: "user", Secret: fileImportTestSecret, Algorithm: otp.SHA1, Digits: 6, Period: 30}
	_ = account // The preview DTO is intentionally constructed only from safe fields.
	preview := FileImportPreview{ID: strings.Repeat("a", 32), FileName: "backup.2fas", Issuer: "Example", Account: "user", Kind: "totp", Algorithm: "SHA1", Digits: 6, Period: 30, Status: "ready"}
	data, err := json.Marshal(preview)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), fileImportTestSecret) || strings.Contains(strings.ToLower(string(data)), "secret") {
		t.Fatalf("preview DTO leaked seed data: %s", data)
	}
}

func TestFileImportServiceShowsReviewForSameAccountWithChangedSeed(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()
	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.AddAccount("totp", "GitHub", "alice@example.com", fileImportTestSecret, "SHA1", 6, 30, "0"); err != nil {
		t.Fatal(err)
	}
	changedSeed := "KRUGS4ZANFZSAYJA"
	export := `{"services":[{"name":"GitHub","secret":"` + changedSeed + `","otp":{"label":"personal","account":"alice@example.com","issuer":"GitHub","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP"}}]}`
	path := writeFileImportTest(t, "rotated.2fas", export)
	service := NewFileImportService(vault)
	service.setFileSelector(func() ([]string, error) { return []string{path}, nil })
	previews, err := service.SelectAndPreviewFiles()
	if err != nil {
		t.Fatal(err)
	}
	if len(previews) != 1 || previews[0].Status != "review" || previews[0].DuplicateType != "same_account" {
		t.Fatalf("expected same-account review: %#v", previews)
	}
	if _, err := service.ConfirmImport([]string{previews[0].ID}); err != nil {
		t.Fatalf("explicitly selected review row should be importable: %v", err)
	}
	accounts, err := vault.ListAccounts()
	if err != nil || len(accounts) != 2 {
		t.Fatalf("confirmed rotated seed was not imported: %#v, err=%v", accounts, err)
	}
}
