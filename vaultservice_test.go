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
	"gen2fa.local/desktop/internal/vaultcatalog"
	"gen2fa.local/desktop/internal/vaultcrypto"
	"gen2fa.local/desktop/internal/vaultpending"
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

func TestVaultServiceCancelPendingSetupAllowsFreshCreation(t *testing.T) {
	service := newVaultServiceAt(t.TempDir())
	defer service.ServiceShutdown()

	if _, err := service.CreateVault(testMasterPassword); err != nil {
		t.Fatalf("CreateVault inicial: %v", err)
	}

	status := service.GetStatus()
	if !status["setupPending"] || status["vaultExists"] {
		t.Fatalf("estado inesperado antes de cancelar: %#v", status)
	}

	vaultPath := filepath.Join(service.configDir, "GEN2FA", "vault.g2fa")

	if err := service.CancelPendingSetup(); err != nil {
		t.Fatalf("CancelPendingSetup: %v", err)
	}

	status = service.GetStatus()
	if status["setupPending"] || status["vaultExists"] {
		t.Fatalf("cancelar dejó un estado pendiente: %#v", status)
	}

	if _, err := os.Stat(vaultPath); !os.IsNotExist(err) {
		t.Fatalf("cancelar no debía crear una bóveda; stat err=%v", err)
	}

	if _, err := service.CreateVault("another strong test password"); err != nil {
		t.Fatalf("crear una nueva bóveda después de cancelar: %v", err)
	}

	if err := service.ConfirmRecoverySaved(); err != nil {
		t.Fatalf("ConfirmRecoverySaved después de nueva creación: %v", err)
	}

	status = service.GetStatus()
	if !status["vaultExists"] || status["setupPending"] {
		t.Fatalf("estado inesperado después de guardar: %#v", status)
	}
}

func TestVaultServiceSelectsIndependentVaults(t *testing.T) {
	service := newVaultServiceAt(t.TempDir())
	defer service.ServiceShutdown()

	legacyPath := filepath.Join(service.configDir, "GEN2FA", "vault.g2fa")
	if _, err := service.CreateVault(testMasterPassword); err != nil {
		t.Fatalf("crear bóveda heredada: %v", err)
	}
	if err := service.ConfirmRecoverySaved(); err != nil {
		t.Fatalf("guardar bóveda heredada: %v", err)
	}

	if _, err := service.CreateVaultWithName("Trabajo", "another strong test password"); err != nil {
		t.Fatalf("crear bóveda independiente: %v", err)
	}
	if err := service.ConfirmRecoverySaved(); err != nil {
		t.Fatalf("confirmar bóveda independiente: %v", err)
	}

	vaults, err := service.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	if len(vaults) != 2 {
		t.Fatalf("se esperaban 2 bóvedas, encontradas %d: %#v", len(vaults), vaults)
	}

	newID := ""
	for _, vault := range vaults {
		if vault.Name == "Trabajo" {
			newID = vault.ID
		}
	}
	if newID == "" {
		t.Fatalf("no se encontró la bóveda independiente: %#v", vaults)
	}

	newPath, err := vaultFilePath(service.configDir, newID)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{legacyPath, newPath} {
		exists, err := vaultstore.Exists(path)
		if err != nil || !exists {
			t.Fatalf("bóveda no encontrada: %s, err=%v", path, err)
		}
	}

	if err := service.UnlockWithPassword("another strong test password"); err != nil {
		t.Fatalf("desbloquear bóveda independiente: %v", err)
	}
	if err := service.SelectVault(legacyVaultID); err != nil {
		t.Fatalf("cambiar a bóveda heredada: %v", err)
	}
	if service.GetStatus()["unlocked"] {
		t.Fatal("la sesión anterior no fue limpiada al cambiar de bóveda")
	}
	if err := service.SelectVault(newID); err != nil {
		t.Fatalf("volver a seleccionar bóveda independiente: %v", err)
	}

	if err := service.ServiceShutdown(); err != nil {
		t.Fatal(err)
	}

	restarted := newVaultServiceAt(service.configDir)
	defer restarted.ServiceShutdown()

	if _, err := restarted.ListVaults(); err != nil {
		t.Fatalf("leer catálogo después del reinicio: %v", err)
	}
	vaults, err = restarted.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	activeFound := false
	for _, vault := range vaults {
		if vault.ID == newID && vault.Active {
			activeFound = true
		}
	}
	if !activeFound {
		t.Fatalf("no se persistió la selección activa: %#v", vaults)
	}
	if err := restarted.UnlockWithPassword("another strong test password"); err != nil {
		t.Fatalf("desbloquear bóveda seleccionada después del reinicio: %v", err)
	}
}

func TestVaultServiceCannotSwitchDuringPendingCreation(t *testing.T) {
	service := newVaultServiceAt(t.TempDir())
	defer service.ServiceShutdown()

	if _, err := service.CreateVault(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	id := "0123456789abcdef0123456789abcdef"

	if err := service.setActiveVaultID(id); err == nil {
		t.Fatal("se permitió cambiar durante una creación pendiente")
	}

	if err := service.CancelPendingSetup(); err != nil {
		t.Fatal(err)
	}

	if err := service.setActiveVaultID(id); err != nil {
		t.Fatalf("no se permitió cambiar después de cancelar: %v", err)
	}
}

func TestVaultServiceRejectsInvalidVaultIDs(t *testing.T) {
	service := newVaultServiceAt(t.TempDir())
	defer service.ServiceShutdown()

	for _, id := range []string{
		"",
		"..",
		"../outside",
		"0123456789ABCDEF0123456789ABCDEF",
		"0123456789abcdef",
	} {
		if err := service.setActiveVaultID(id); err == nil {
			t.Errorf("se aceptó identificador inválido: %q", id)
		}
	}
}

func TestVaultServicePendingCreationSurvivesRestartAndResumes(t *testing.T) {
	configDir := t.TempDir()

	first := newVaultServiceAt(configDir)
	recoveryCode, err := first.CreateVault(testMasterPassword)
	if err != nil {
		t.Fatalf("CreateVault: %v", err)
	}

	pendingPath := filepath.Join(configDir, "GEN2FA", "creation.pending")
	finalPath := filepath.Join(configDir, "GEN2FA", "vault.g2fa")

	if _, err := os.Stat(pendingPath); err != nil {
		t.Fatalf("pending record was not persisted: %v", err)
	}
	if _, err := os.Stat(finalPath); !os.IsNotExist(err) {
		t.Fatalf("final vault must not exist before confirmation: %v", err)
	}

	if err := first.ServiceShutdown(); err != nil {
		t.Fatalf("first ServiceShutdown: %v", err)
	}

	second := newVaultServiceAt(configDir)
	defer second.ServiceShutdown()

	status := second.GetStatus()
	if !status["setupPending"] || status["vaultExists"] {
		t.Fatalf("pending state was not restored after restart: %#v", status)
	}

	if _, err := second.ResumePendingSetup("incorrect master password"); err == nil {
		t.Fatal("wrong password unexpectedly resumed pending creation")
	}

	restoredCode, err := second.ResumePendingSetup(testMasterPassword)
	if err != nil {
		t.Fatalf("ResumePendingSetup: %v", err)
	}
	if restoredCode != recoveryCode {
		t.Fatal("resumed recovery code differs from the original")
	}

	if err := second.ConfirmRecoverySaved(); err != nil {
		t.Fatalf("ConfirmRecoverySaved: %v", err)
	}

	if _, err := os.Stat(pendingPath); !os.IsNotExist(err) {
		t.Fatalf("pending record remains after confirmation: %v", err)
	}
	if _, err := os.Stat(finalPath); err != nil {
		t.Fatalf("final vault was not committed: %v", err)
	}

	status = second.GetStatus()
	if !status["vaultExists"] || status["setupPending"] {
		t.Fatalf("unexpected status after confirmation: %#v", status)
	}

	if err := second.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("unlock after resumed creation: %v", err)
	}
}

func TestVaultServicePendingCreationSurvivesRestartForIndependentVault(t *testing.T) {
	configDir := t.TempDir()
	storageID := "0123456789abcdef0123456789abcdef"

	first := newVaultServiceAt(configDir)
	if err := first.setActiveVaultID(storageID); err != nil {
		t.Fatalf("select independent vault: %v", err)
	}

	password := "another strong test password"
	recoveryCode, err := first.CreateVault(password)
	if err != nil {
		t.Fatalf("CreateVault: %v", err)
	}

	if err := first.ServiceShutdown(); err != nil {
		t.Fatal(err)
	}

	second := newVaultServiceAt(configDir)
	defer second.ServiceShutdown()

	status := second.GetStatus()
	if !status["setupPending"] {
		t.Fatalf("independent pending creation was not discovered: %#v", status)
	}

	restoredCode, err := second.ResumePendingSetup(password)
	if err != nil {
		t.Fatalf("ResumePendingSetup: %v", err)
	}
	if restoredCode != recoveryCode {
		t.Fatal("independent vault recovery code changed after restart")
	}

	if err := second.ConfirmRecoverySaved(); err != nil {
		t.Fatalf("ConfirmRecoverySaved: %v", err)
	}

	finalPath := filepath.Join(configDir, "GEN2FA", "vaults", storageID, "vault.g2fa")
	if _, err := os.Stat(finalPath); err != nil {
		t.Fatalf("independent vault was not committed: %v", err)
	}

	legacyPath := filepath.Join(configDir, "GEN2FA", "vault.g2fa")
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatalf("legacy vault path was unexpectedly created: %v", err)
	}

	if err := second.UnlockWithPassword(password); err != nil {
		t.Fatalf("unlock independent vault: %v", err)
	}
}

func TestVaultServiceCancelPendingCreationAfterRestart(t *testing.T) {
	configDir := t.TempDir()

	first := newVaultServiceAt(configDir)
	if _, err := first.CreateVault(testMasterPassword); err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	if err := first.ServiceShutdown(); err != nil {
		t.Fatal(err)
	}

	second := newVaultServiceAt(configDir)
	defer second.ServiceShutdown()

	if status := second.GetStatus(); !status["setupPending"] {
		t.Fatalf("pending creation was not found: %#v", status)
	}

	if err := second.CancelPendingSetup(); err != nil {
		t.Fatalf("CancelPendingSetup after restart: %v", err)
	}

	status := second.GetStatus()
	if status["setupPending"] || status["vaultExists"] {
		t.Fatalf("cancel left persisted state: %#v", status)
	}

	pendingPath := filepath.Join(configDir, "GEN2FA", "creation.pending")
	finalPath := filepath.Join(configDir, "GEN2FA", "vault.g2fa")

	if _, err := os.Stat(pendingPath); !os.IsNotExist(err) {
		t.Fatalf("pending record still exists after cancel: %v", err)
	}
	if _, err := os.Stat(finalPath); !os.IsNotExist(err) {
		t.Fatalf("cancel unexpectedly created a final vault: %v", err)
	}

	if _, err := second.CreateVault("another strong test password"); err != nil {
		t.Fatalf("fresh creation after restart cancellation: %v", err)
	}
	if err := second.ConfirmRecoverySaved(); err != nil {
		t.Fatalf("confirmation after fresh creation: %v", err)
	}
}

func TestVaultServiceReconcilesCommittedPendingAfterRestart(t *testing.T) {
	configDir := t.TempDir()

	first := newVaultServiceAt(configDir)
	if _, err := first.CreateVault(testMasterPassword); err != nil {
		t.Fatalf("CreateVault: %v", err)
	}

	// Simulate process termination after final commit but before pending cleanup.
	if err := vaultpending.Commit(configDir, legacyVaultID); err != nil {
		t.Fatalf("simulated commit: %v", err)
	}
	if err := first.ServiceShutdown(); err != nil {
		t.Fatal(err)
	}

	second := newVaultServiceAt(configDir)
	defer second.ServiceShutdown()

	status := second.GetStatus()
	if !status["vaultExists"] {
		t.Fatalf("final vault was not detected: %#v", status)
	}
	if status["setupPending"] {
		t.Fatalf("stale pending record was not reconciled: %#v", status)
	}
	if !status["storageReady"] {
		t.Fatalf("storage reported unavailable after reconciliation: %#v", status)
	}

	pendingPath := filepath.Join(configDir, "GEN2FA", "creation.pending")
	if _, err := os.Stat(pendingPath); !os.IsNotExist(err) {
		t.Fatalf("stale pending record remains: %v", err)
	}

	if err := second.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("unlock after reconciliation: %v", err)
	}
}

func TestVaultServiceCatalogMigratesLegacyWithoutRewritingVault(t *testing.T) {
	configDir := t.TempDir()
	first := newVaultServiceAt(configDir)

	if _, err := first.CreateVault(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	if err := first.ConfirmRecoverySaved(); err != nil {
		t.Fatal(err)
	}
	if err := first.ServiceShutdown(); err != nil {
		t.Fatal(err)
	}

	legacyPath := filepath.Join(configDir, "GEN2FA", "vault.g2fa")
	before, err := vaultstore.Read(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	catalogPath := filepath.Join(configDir, "GEN2FA", catalogFileName)
	if err := os.Remove(catalogPath); err != nil {
		t.Fatal(err)
	}

	migrated := newVaultServiceAt(configDir)
	defer migrated.ServiceShutdown()

	vaults, err := migrated.ListVaults()
	if err != nil {
		t.Fatalf("migrar catálogo: %v", err)
	}
	if len(vaults) != 1 || vaults[0].ID != legacyVaultID || vaults[0].Name != "Bóveda principal" {
		t.Fatalf("migración inesperada: %#v", vaults)
	}

	after, err := vaultstore.Read(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("la migración modificó el archivo cifrado heredado")
	}
	wipeBytes(before)
	wipeBytes(after)
}

func TestVaultServiceCancelsNamedPendingVaultAndRemovesCatalogEntry(t *testing.T) {
	service := newVaultServiceAt(t.TempDir())
	defer service.ServiceShutdown()

	if _, err := service.CreateVaultWithName("Temporal", testMasterPassword); err != nil {
		t.Fatal(err)
	}
	vaults, err := service.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	if len(vaults) != 1 || vaults[0].Status != vaultcatalog.StatusCreating {
		t.Fatalf("entrada pendiente no registrada: %#v", vaults)
	}

	if err := service.CancelPendingSetup(); err != nil {
		t.Fatal(err)
	}
	vaults, err = service.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	if len(vaults) != 0 {
		t.Fatalf("la entrada cancelada sigue en el catálogo: %#v", vaults)
	}
}

func createDeletionTestVaults(t *testing.T, service *VaultService) (string, string) {
	t.Helper()

	if _, err := service.CreateVault(testMasterPassword); err != nil {
		t.Fatalf("crear bóveda heredada: %v", err)
	}
	if err := service.ConfirmRecoverySaved(); err != nil {
		t.Fatalf("confirmar bóveda heredada: %v", err)
	}

	if _, err := service.CreateVaultWithName("Temporal", testMasterPassword); err != nil {
		t.Fatalf("crear bóveda independiente: %v", err)
	}
	if err := service.ConfirmRecoverySaved(); err != nil {
		t.Fatalf("confirmar bóveda independiente: %v", err)
	}

	vaults, err := service.ListVaults()
	if err != nil {
		t.Fatalf("ListVaults: %v", err)
	}

	legacyID, namedID := "", ""
	for _, vault := range vaults {
		switch vault.Name {
		case "Bóveda principal":
			legacyID = vault.ID
		case "Temporal":
			namedID = vault.ID
		}
	}
	if legacyID != legacyVaultID || namedID == "" {
		t.Fatalf("no se encontraron las dos bóvedas: %#v", vaults)
	}
	return legacyID, namedID
}

func TestVaultServiceDeleteVaultsInactiveAndPreservesOthers(t *testing.T) {
	service := newVaultServiceAt(t.TempDir())
	defer service.ServiceShutdown()

	legacyID, namedID := createDeletionTestVaults(t, service)

	if err := service.SelectVault(legacyID); err != nil {
		t.Fatalf("seleccionar bóveda heredada: %v", err)
	}

	namedPath, err := vaultFilePath(service.configDir, namedID)
	if err != nil {
		t.Fatal(err)
	}
	legacyPath, err := vaultFilePath(service.configDir, legacyID)
	if err != nil {
		t.Fatal(err)
	}

	if err := service.DeleteVaults([]string{namedID}); err != nil {
		t.Fatalf("DeleteVaults: %v", err)
	}

	if exists, err := vaultstore.Exists(namedPath); err != nil || exists {
		t.Fatalf("la bóveda seleccionada para borrar sigue presente: exists=%v err=%v", exists, err)
	}
	if exists, err := vaultstore.Exists(legacyPath); err != nil || !exists {
		t.Fatalf("la bóveda no seleccionada no se conservó: exists=%v err=%v", exists, err)
	}

	vaults, err := service.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	if len(vaults) != 1 || vaults[0].ID != legacyID || !vaults[0].Active {
		t.Fatalf("catálogo inesperado tras borrar una bóveda: %#v", vaults)
	}
}

func TestVaultServiceDeleteActiveVaultLocksAndSelectsFallback(t *testing.T) {
	service := newVaultServiceAt(t.TempDir())
	defer service.ServiceShutdown()

	legacyID, namedID := createDeletionTestVaults(t, service)

	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("desbloquear bóveda activa: %v", err)
	}

	namedPath, err := vaultFilePath(service.configDir, namedID)
	if err != nil {
		t.Fatal(err)
	}

	if err := service.DeleteVaults([]string{namedID}); err != nil {
		t.Fatalf("DeleteVaults de activa: %v", err)
	}

	status := service.GetStatus()
	if status["unlocked"] {
		t.Fatal("la sesión permaneció desbloqueada tras eliminar la bóveda activa")
	}
	if !status["vaultExists"] {
		t.Fatal("la bóveda alternativa no quedó seleccionada")
	}
	if exists, err := vaultstore.Exists(namedPath); err != nil || exists {
		t.Fatalf("el archivo de la bóveda activa eliminada sigue presente: exists=%v err=%v", exists, err)
	}

	vaults, err := service.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	if len(vaults) != 1 || vaults[0].ID != legacyID || !vaults[0].Active {
		t.Fatalf("no se seleccionó la alternativa esperada: %#v", vaults)
	}
}

func TestVaultServiceDeleteMultipleIncludingAllVaults(t *testing.T) {
	service := newVaultServiceAt(t.TempDir())
	defer service.ServiceShutdown()

	legacyID, namedID := createDeletionTestVaults(t, service)

	if err := service.DeleteVaults([]string{legacyID, namedID}); err != nil {
		t.Fatalf("eliminar todas las bóvedas: %v", err)
	}

	vaults, err := service.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	if len(vaults) != 0 {
		t.Fatalf("quedaron bóvedas en el catálogo: %#v", vaults)
	}

	status := service.GetStatus()
	if status["vaultExists"] || status["unlocked"] {
		t.Fatalf("el estado debe quedar sin bóveda y bloqueado: %#v", status)
	}
}

func TestVaultServiceRecoversInterruptedVaultDeletion(t *testing.T) {
	configDir := t.TempDir()
	first := newVaultServiceAt(configDir)

	legacyID, namedID := createDeletionTestVaults(t, first)
	_ = legacyID

	catalogPath := filepath.Join(configDir, "GEN2FA", catalogFileName)
	catalog, exists, err := vaultcatalog.Load(catalogPath)
	if err != nil || !exists {
		t.Fatalf("cargar catálogo para simular interrupción: exists=%v err=%v", exists, err)
	}

	if err := catalog.ClearActive(); err != nil {
		t.Fatal(err)
	}
	if err := catalog.MarkDeleting(namedID); err != nil {
		t.Fatalf("registrar eliminación simulada: %v", err)
	}
	if err := catalog.SetActive(legacyVaultID); err != nil {
		t.Fatalf("mantener alternativa activa: %v", err)
	}
	if err := vaultcatalog.Save(catalogPath, catalog); err != nil {
		t.Fatalf("guardar diario simulado: %v", err)
	}
	if err := first.ServiceShutdown(); err != nil {
		t.Fatal(err)
	}

	restarted := newVaultServiceAt(configDir)
	defer restarted.ServiceShutdown()

	vaults, err := restarted.ListVaults()
	if err != nil {
		t.Fatalf("recuperar eliminación al arrancar: %v", err)
	}
	if len(vaults) != 1 || vaults[0].ID != legacyVaultID {
		t.Fatalf("catálogo inesperado tras recuperación: %#v", vaults)
	}

	namedPath, err := vaultFilePath(configDir, namedID)
	if err != nil {
		t.Fatal(err)
	}
	if exists, err := vaultstore.Exists(namedPath); err != nil || exists {
		t.Fatalf("el archivo pendiente no se eliminó al recuperar: exists=%v err=%v", exists, err)
	}
}

// Invalid batches must be rejected before the deletion journal is persisted.
func TestVaultServiceDeleteVaultsRejectsInvalidBatchWithoutChanges(t *testing.T) {
	service := newVaultServiceAt(t.TempDir())
	defer service.ServiceShutdown()

	legacyID, namedID := createDeletionTestVaults(t, service)
	if err := service.SelectVault(legacyID); err != nil {
		t.Fatalf("seleccionar bóveda alternativa: %v", err)
	}
	legacyPath, err := vaultFilePath(service.configDir, legacyID)
	if err != nil {
		t.Fatal(err)
	}
	namedPath, err := vaultFilePath(service.configDir, namedID)
	if err != nil {
		t.Fatal(err)
	}

	invalidBatches := [][]string{
		{namedID, "invalid/id"},
		{namedID, namedID},
	}

	for _, ids := range invalidBatches {
		if err := service.DeleteVaults(ids); err == nil {
			t.Fatalf("se esperaba rechazar el lote inválido %#v", ids)
		}
	}

	for _, path := range []string{legacyPath, namedPath} {
		exists, err := vaultstore.Exists(path)
		if err != nil {
			t.Fatalf("comprobar archivo %s: %v", path, err)
		}
		if !exists {
			t.Fatalf("un lote inválido eliminó un archivo: %s", path)
		}
	}

	catalogPath := filepath.Join(service.configDir, "GEN2FA", catalogFileName)
	catalog, exists, err := vaultcatalog.Load(catalogPath)
	if err != nil || !exists {
		t.Fatalf("cargar catálogo tras rechazar lotes: exists=%v err=%v", exists, err)
	}
	if catalog.ActiveVaultID != legacyID {
		t.Fatalf("cambió la bóveda activa tras un lote inválido: %q", catalog.ActiveVaultID)
	}

	for _, id := range []string{legacyID, namedID} {
		entry, found := catalog.Find(id)
		if !found || entry.Status != vaultcatalog.StatusReady {
			t.Fatalf("la bóveda %s cambió tras un lote inválido: %#v found=%v", id, entry, found)
		}
	}
}

// Recovery must finish when the encrypted file was removed immediately before
// the process stopped, but the catalog still contains the deletion journal.
func TestVaultServiceRecoversDeletionAfterFileWasRemoved(t *testing.T) {
	configDir := t.TempDir()
	first := newVaultServiceAt(configDir)

	legacyID, namedID := createDeletionTestVaults(t, first)
	if err := first.SelectVault(legacyID); err != nil {
		t.Fatalf("seleccionar bóveda alternativa: %v", err)
	}
	catalogPath := filepath.Join(configDir, "GEN2FA", catalogFileName)
	catalog, exists, err := vaultcatalog.Load(catalogPath)
	if err != nil || !exists {
		t.Fatalf("cargar catálogo: exists=%v err=%v", exists, err)
	}
	if err := catalog.MarkDeleting(namedID); err != nil {
		t.Fatalf("marcar eliminación: %v", err)
	}
	if err := vaultcatalog.Save(catalogPath, catalog); err != nil {
		t.Fatalf("guardar diario: %v", err)
	}

	namedPath, err := vaultFilePath(configDir, namedID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(namedPath); err != nil {
		t.Fatalf("simular archivo eliminado antes del cierre: %v", err)
	}
	if err := first.ServiceShutdown(); err != nil {
		t.Fatal(err)
	}

	restarted := newVaultServiceAt(configDir)
	defer restarted.ServiceShutdown()

	vaults, err := restarted.ListVaults()
	if err != nil {
		t.Fatalf("recuperar eliminación cuyo archivo ya no existe: %v", err)
	}
	if len(vaults) != 1 || vaults[0].ID != legacyID || !vaults[0].Active {
		t.Fatalf("catálogo inesperado tras recuperar: %#v", vaults)
	}

	catalog, exists, err = vaultcatalog.Load(catalogPath)
	if err != nil || !exists {
		t.Fatalf("recargar catálogo recuperado: exists=%v err=%v", exists, err)
	}
	if _, found := catalog.Find(namedID); found {
		t.Fatal("la entrada deleting no fue retirada del catálogo")
	}
}

// A filesystem error must preserve the deletion journal. Once the conflicting
// directory is removed, a retry must complete recovery without data loss.
func TestVaultServiceRetriesDeletionRecoveryAfterFilesystemError(t *testing.T) {
	configDir := t.TempDir()
	first := newVaultServiceAt(configDir)

	legacyID, namedID := createDeletionTestVaults(t, first)
	if err := first.SelectVault(legacyID); err != nil {
		t.Fatalf("seleccionar bóveda alternativa: %v", err)
	}
	catalogPath := filepath.Join(configDir, "GEN2FA", catalogFileName)
	catalog, exists, err := vaultcatalog.Load(catalogPath)
	if err != nil || !exists {
		t.Fatalf("cargar catálogo: exists=%v err=%v", exists, err)
	}
	if err := catalog.MarkDeleting(namedID); err != nil {
		t.Fatalf("marcar eliminación: %v", err)
	}
	if err := vaultcatalog.Save(catalogPath, catalog); err != nil {
		t.Fatalf("guardar diario: %v", err)
	}

	namedPath, err := vaultFilePath(configDir, namedID)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(namedPath); err != nil {
		t.Fatalf("retirar archivo de prueba: %v", err)
	}
	if err := os.Mkdir(namedPath, 0o700); err != nil {
		t.Fatalf("crear conflicto de filesystem: %v", err)
	}
	if err := first.ServiceShutdown(); err != nil {
		t.Fatal(err)
	}

	restarted := newVaultServiceAt(configDir)
	defer restarted.ServiceShutdown()

	if _, err := restarted.ListVaults(); err == nil {
		t.Fatal("se esperaba un error al encontrar un directorio en lugar del archivo")
	}

	catalog, exists, err = vaultcatalog.Load(catalogPath)
	if err != nil || !exists {
		t.Fatalf("cargar catálogo tras fallo: exists=%v err=%v", exists, err)
	}
	entry, found := catalog.Find(namedID)
	if !found || entry.Status != vaultcatalog.StatusDeleting {
		t.Fatalf("el diario no se conservó tras el fallo: %#v found=%v", entry, found)
	}
	if catalog.ActiveVaultID != legacyID {
		t.Fatalf("la bóveda alternativa dejó de estar activa: %q", catalog.ActiveVaultID)
	}

	if err := os.Remove(namedPath); err != nil {
		t.Fatalf("retirar directorio conflictivo: %v", err)
	}

	vaults, err := restarted.ListVaults()
	if err != nil {
		t.Fatalf("reintentar recuperación: %v", err)
	}
	if len(vaults) != 1 || vaults[0].ID != legacyID || !vaults[0].Active {
		t.Fatalf("catálogo inesperado tras reintento: %#v", vaults)
	}

	catalog, exists, err = vaultcatalog.Load(catalogPath)
	if err != nil || !exists {
		t.Fatalf("recargar catálogo final: exists=%v err=%v", exists, err)
	}
	if _, found := catalog.Find(namedID); found {
		t.Fatal("la entrada deleting permaneció tras completar la recuperación")
	}
}
func TestVaultServiceCancelNamedPendingRestoresPreviousVaultAfterRestart(t *testing.T) {
	configDir := t.TempDir()

	first := newVaultServiceAt(configDir)

	if _, err := first.CreateVault(testMasterPassword); err != nil {
		t.Fatalf("crear bóveda principal: %v", err)
	}
	if err := first.ConfirmRecoverySaved(); err != nil {
		t.Fatalf("confirmar bóveda principal: %v", err)
	}

	if _, err := first.CreateVaultWithName("Temporal", testMasterPassword); err != nil {
		t.Fatalf("iniciar creación de bóveda secundaria: %v", err)
	}

	if err := first.ServiceShutdown(); err != nil {
		t.Fatalf("cerrar primera instancia: %v", err)
	}

	second := newVaultServiceAt(configDir)
	defer second.ServiceShutdown()

	before := second.GetStatus()
	if !before["setupPending"] || before["vaultExists"] {
		t.Fatalf("se esperaba una creación pendiente sin archivo definitivo: %#v", before)
	}

	beforeVaults, err := second.ListVaults()
	if err != nil {
		t.Fatalf("listar bóvedas antes de cancelar: %v", err)
	}
	if len(beforeVaults) != 2 {
		t.Fatalf("la bóveda principal debe conservarse junto a la pendiente: %#v", beforeVaults)
	}

	foundMain := false
	foundPending := false
	for _, vault := range beforeVaults {
		if vault.Name == "Bóveda principal" && vault.Status == vaultcatalog.StatusReady {
			foundMain = true
		}
		if vault.Name == "Temporal" && vault.Status == vaultcatalog.StatusCreating {
			foundPending = true
		}
	}
	if !foundMain || !foundPending {
		t.Fatalf("el catálogo no conserva ambas entradas esperadas: %#v", beforeVaults)
	}

	if err := second.CancelPendingSetup(); err != nil {
		t.Fatalf("cancelar creación pendiente tras reiniciar: %v", err)
	}

	after := second.GetStatus()
	if after["setupPending"] || !after["vaultExists"] || after["unlocked"] {
		t.Fatalf("estado inesperado después de cancelar: %#v", after)
	}

	vaults, err := second.ListVaults()
	if err != nil {
		t.Fatalf("listar bóvedas después de cancelar: %v", err)
	}
	if len(vaults) != 1 || vaults[0].Name != "Bóveda principal" {
		t.Fatalf("la bóveda anterior no se conservó correctamente: %#v", vaults)
	}

	if err := second.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("desbloquear la bóveda principal restaurada: %v", err)
	}

	finalStatus := second.GetStatus()
	if !finalStatus["vaultExists"] || !finalStatus["unlocked"] || finalStatus["setupPending"] {
		t.Fatalf("estado final inesperado: %#v", finalStatus)
	}
}
