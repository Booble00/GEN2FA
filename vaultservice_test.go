package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gen2fa.local/desktop/internal/otp"
	"gen2fa.local/desktop/internal/vaultcrypto"
	"gen2fa.local/desktop/internal/vaultstore"
)

const testMasterPassword = "a strong test password with spaces"

func createTestVault(t *testing.T) (*VaultService, string, string) {
	t.Helper()
	service := newVaultServiceAt(t.TempDir())
	recovery, err := service.CreateVault(testMasterPassword)
	if err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	if err := service.ConfirmRecoverySaved(); err != nil {
		t.Fatalf("ConfirmRecoverySaved: %v", err)
	}
	return service, recovery, filepath.Join(service.configDir, "GEN2FA", "vault.g2fa")
}

func TestVaultServiceCreateUnlockLockAndRecovery(t *testing.T) {
	service, recovery, vaultFile := createTestVault(t)
	defer service.ServiceShutdown()

	status := service.GetStatus()
	if !status["vaultExists"] || status["unlocked"] || status["setupPending"] {
		t.Fatalf("unexpected persisted/locked status: %#v", status)
	}

	serialized, err := os.ReadFile(vaultFile)
	if err != nil {
		t.Fatalf("read serialized vault: %v", err)
	}
	if bytes.Contains(serialized, []byte(recovery)) || bytes.Contains(serialized, []byte("schema_version")) {
		t.Fatal("serialized vault contains recovery code or plaintext payload marker")
	}

	if err := service.UnlockWithPassword("incorrect test password"); err == nil {
		t.Fatal("wrong password unexpectedly unlocked the vault")
	}
	if service.GetStatus()["unlocked"] {
		t.Fatal("failed unlock must leave vault locked")
	}
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("UnlockWithPassword: %v", err)
	}
	if err := service.Lock(); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := service.UnlockWithRecoveryCode(recovery); err != nil {
		t.Fatalf("UnlockWithRecoveryCode: %v", err)
	}
}

func TestVaultServicePersistsAccountsWithoutChangingRecovery(t *testing.T) {
	service, recovery, vaultFile := createTestVault(t)
	defer service.ServiceShutdown()
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	secret, err := otp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	view, err := service.AddAccount("totp", "Example", "alice@example.com", secret, "SHA1", 6, 30, "0")
	if err != nil {
		t.Fatalf("AddAccount: %v", err)
	}
	if view.ID == "" || len(view.Code) != 6 || view.Kind != "totp" {
		t.Fatalf("unexpected account view: %#v", view)
	}

	viewJSON, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(viewJSON, []byte(secret)) || strings.Contains(string(viewJSON), "secret") {
		t.Fatalf("account response exposes secret material: %s", viewJSON)
	}

	serialized, err := os.ReadFile(vaultFile)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(serialized, []byte(secret)) || bytes.Contains(serialized, []byte("alice@example.com")) {
		t.Fatal("encrypted vault file contains plaintext account data")
	}

	accounts, err := service.ListAccounts()
	if err != nil || len(accounts) != 1 {
		t.Fatalf("ListAccounts = %d, err=%v", len(accounts), err)
	}
	if err := service.SetAccountFavorite(view.ID, true); err != nil {
		t.Fatalf("SetAccountFavorite: %v", err)
	}

	if err := service.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("reopen after mutation with master password: %v", err)
	}
	accounts, err = service.ListAccounts()
	if err != nil || len(accounts) != 1 || !accounts[0].Favorite {
		t.Fatalf("account did not persist correctly: %#v, err=%v", accounts, err)
	}

	if err := service.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := service.UnlockWithRecoveryCode(recovery); err != nil {
		t.Fatalf("recovery key stopped working after account update: %v", err)
	}
	if err := service.DeleteAccount(view.ID); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	accounts, err = service.ListAccounts()
	if err != nil || len(accounts) != 0 {
		t.Fatalf("account deletion did not persist: %#v, err=%v", accounts, err)
	}
}

func TestVaultServiceHOTPAdvancesOnlyOnExplicitCall(t *testing.T) {
	service, _, _ := createTestVault(t)
	defer service.ServiceShutdown()
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	secret, err := otp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	view, err := service.AddAccount("hotp", "Example", "hardware-token", secret, "SHA1", 6, 30, "7")
	if err != nil {
		t.Fatal(err)
	}
	first, err := service.ListAccounts()
	if err != nil || len(first) != 1 || first[0].Counter != "7" {
		t.Fatalf("unexpected initial HOTP view: %#v, err=%v", first, err)
	}
	again, err := service.ListAccounts()
	if err != nil || again[0].Counter != "7" || again[0].Code != first[0].Code {
		t.Fatalf("listing accounts consumed HOTP counter: %#v, err=%v", again, err)
	}
	advanced, err := service.AdvanceHOTP(view.ID)
	if err != nil {
		t.Fatalf("AdvanceHOTP: %v", err)
	}
	if advanced.Counter != "8" {
		t.Fatalf("counter after advance = %s, want 8", advanced.Counter)
	}
}

func TestVaultServiceImportsOTPAuthURI(t *testing.T) {
	service, _, _ := createTestVault(t)
	defer service.ServiceShutdown()
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	secret, err := otp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	uri, err := otp.BuildOTPAuthURI(otp.Account{
		Kind: otp.TOTP, Issuer: "Example", Account: "bob@example.com", Secret: secret,
		Algorithm: otp.SHA256, Digits: 8, Period: 45,
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err := service.ImportOTPAuthURI(uri)
	if err != nil {
		t.Fatalf("ImportOTPAuthURI: %v", err)
	}
	if view.Issuer != "Example" || view.Account != "bob@example.com" || view.Digits != 8 || view.Algorithm != "SHA256" {
		t.Fatalf("imported metadata mismatch: %#v", view)
	}
}

func TestVaultServiceDoesNotMutateAfterExternalVaultChange(t *testing.T) {
	service, _, vaultFile := createTestVault(t)
	defer service.ServiceShutdown()
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(vaultFile, []byte("externally changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	secret, err := otp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.AddAccount("totp", "Example", "conflict", secret, "SHA1", 6, 30, "0"); err == nil {
		t.Fatal("expected external-change conflict")
	}
}

func TestVaultServiceAccountAppearanceAndManualOrderPersist(t *testing.T) {
	service, _, _ := createTestVault(t)
	defer service.ServiceShutdown()
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	secretOne, err := otp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	secretTwo, err := otp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	first, err := service.AddAccount("totp", "Correo", "principal@example.com", secretOne, "SHA1", 6, 30, "0")
	if err != nil {
		t.Fatalf("AddAccount first: %v", err)
	}
	second, err := service.AddAccount("totp", "GitHub", "developer", secretTwo, "SHA1", 6, 30, "0")
	if err != nil {
		t.Fatalf("AddAccount second: %v", err)
	}

	if err := service.UpdateAccountAppearance(first.ID, "Correo principal", "mail"); err != nil {
		t.Fatalf("UpdateAccountAppearance: %v", err)
	}
	if err := service.UpdateAccountAppearance(second.ID, "GitHub trabajo", "shopping-bag"); err != nil {
		t.Fatalf("UpdateAccountAppearance second: %v", err)
	}
	if err := service.SetAccountOrder([]string{second.ID, first.ID}); err != nil {
		t.Fatalf("SetAccountOrder: %v", err)
	}

	accounts, err := service.ListAccounts()
	if err != nil || len(accounts) != 2 {
		t.Fatalf("ListAccounts = %d, err=%v", len(accounts), err)
	}
	if accounts[0].ID != second.ID || accounts[1].ID != first.ID {
		t.Fatalf("manual order was not applied: %#v", accounts)
	}
	if accounts[1].CustomName != "Correo principal" || accounts[1].Icon != "mail" || accounts[0].CustomName != "GitHub trabajo" {
		t.Fatalf("appearance metadata was not applied: %#v", accounts)
	}
	if err := service.SetAccountOrder([]string{first.ID}); err == nil {
		t.Fatal("partial account order unexpectedly accepted")
	}
	if err := service.SetAccountOrder([]string{first.ID, first.ID}); err == nil {
		t.Fatal("duplicate account IDs unexpectedly accepted")
	}
	if err := service.UpdateAccountAppearance(first.ID, "Correo principal", "unsupported-icon"); err == nil {
		t.Fatal("unsupported icon unexpectedly accepted")
	}

	encoded, err := json.Marshal(accounts)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encoded, []byte(secretOne)) || bytes.Contains(encoded, []byte(secretTwo)) || strings.Contains(string(encoded), `"secret"`) {
		t.Fatalf("account views expose seed material: %s", encoded)
	}

	if err := service.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("unlock after appearance/order changes: %v", err)
	}
	accounts, err = service.ListAccounts()
	if err != nil || len(accounts) != 2 {
		t.Fatalf("ListAccounts after reopen = %d, err=%v", len(accounts), err)
	}
	if accounts[0].ID != second.ID || accounts[1].ID != first.ID || accounts[1].CustomName != "Correo principal" || accounts[1].Icon != "mail" {
		t.Fatalf("appearance or manual order did not persist: %#v", accounts)
	}
}

func TestVaultServiceMigratesSchemaV1WithEncryptedPreMigrationBackup(t *testing.T) {
	service := newVaultServiceAt(t.TempDir())
	defer service.ServiceShutdown()

	secret, err := otp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	type legacyAccount struct {
		ID        string        `json:"id"`
		Issuer    string        `json:"issuer"`
		Account   string        `json:"account"`
		Kind      otp.Kind      `json:"kind"`
		Secret    string        `json:"secret"`
		Algorithm otp.Algorithm `json:"algorithm"`
		Digits    int           `json:"digits"`
		Period    uint64        `json:"period"`
		Counter   uint64        `json:"counter"`
		Favorite  bool          `json:"favorite"`
		CreatedAt int64         `json:"created_at"`
	}
	legacyPayload := struct {
		SchemaVersion int             `json:"schema_version"`
		Accounts      []legacyAccount `json:"accounts"`
	}{
		SchemaVersion: 1,
		Accounts: []legacyAccount{{
			ID: "0123456789abcdef0123456789abcdef", Issuer: "Example", Account: "legacy@example.com",
			Kind: otp.TOTP, Secret: secret, Algorithm: otp.SHA1, Digits: 6, Period: 30, CreatedAt: time.Now().Unix(),
		}},
	}
	plaintext, err := json.Marshal(legacyPayload)
	if err != nil {
		t.Fatal(err)
	}
	envelope, recoveryCode, err := vaultcrypto.Create(plaintext, testMasterPassword)
	for i := range plaintext {
		plaintext[i] = 0
	}
	if err != nil {
		t.Fatalf("create legacy encrypted vault: %v", err)
	}
	vaultPath, err := service.vaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := vaultstore.CreateNewAtomic(vaultPath, envelope); err != nil {
		t.Fatalf("write legacy envelope: %v", err)
	}
	for i := range envelope {
		envelope[i] = 0
	}

	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("unlock and migrate schema v1: %v", err)
	}
	accounts, err := service.ListAccounts()
	if err != nil || len(accounts) != 1 {
		t.Fatalf("migrated accounts = %d, err=%v", len(accounts), err)
	}
	if accounts[0].Issuer != "Example" || accounts[0].Account != "legacy@example.com" || accounts[0].SortOrder != 0 {
		t.Fatalf("legacy account data was not preserved: %#v", accounts[0])
	}

	backupPattern := filepath.Join(service.configDir, "GEN2FA", "backups", "gen2fa-pre-migration-*.g2fabak")
	backups, err := filepath.Glob(backupPattern)
	if err != nil || len(backups) != 1 {
		t.Fatalf("expected one encrypted pre-migration backup, found %d, err=%v", len(backups), err)
	}

	serialized, err := vaultstore.Read(vaultPath)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for i := range serialized {
			serialized[i] = 0
		}
	}()
	migratedPlaintext, migratedDEK, err := vaultcrypto.OpenWithPasswordAndKey(serialized, testMasterPassword)
	if err != nil {
		t.Fatalf("open migrated envelope: %v", err)
	}
	defer func() {
		for i := range migratedPlaintext {
			migratedPlaintext[i] = 0
		}
		for i := range migratedDEK {
			migratedDEK[i] = 0
		}
	}()
	var migrated map[string]any
	if err := json.Unmarshal(migratedPlaintext, &migrated); err != nil {
		t.Fatal(err)
	}
	if migrated["schema_version"] != float64(vaultPayloadVersion) {
		t.Fatalf("migrated schema version = %v, want %d", migrated["schema_version"], vaultPayloadVersion)
	}

	backupService := newBackupServiceAt(service, service.configDir)
	backupRecords, err := backupService.ListBackups()
	if err != nil || len(backupRecords) != 1 || backupRecords[0].Kind != "pre-migration" || !backupRecords[0].Valid {
		t.Fatalf("pre-migration backup is not recognized as valid: %#v, err=%v", backupRecords, err)
	}

	if err := service.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := service.UnlockWithRecoveryCode(recoveryCode); err != nil {
		t.Fatalf("recovery credential did not survive schema migration: %v", err)
	}
}
