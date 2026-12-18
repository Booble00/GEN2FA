package main

import (
	"testing"
)

func createBackupTestVault(t *testing.T, dir string) (*VaultService, string) {
	t.Helper()
	vault := newVaultServiceAt(dir)
	recovery, err := vault.CreateVault("correct-horse-battery-staple-2026")
	if err != nil {
		t.Fatal(err)
	}
	if recovery == "" {
		t.Fatal("expected recovery code")
	}
	if err := vault.ConfirmRecoverySaved(); err != nil {
		t.Fatal(err)
	}
	if err := vault.UnlockWithPassword("correct-horse-battery-staple-2026"); err != nil {
		t.Fatal(err)
	}
	return vault, recovery
}

func TestBackupCreateRestoreAndSafetyCopy(t *testing.T) {
	configDir := t.TempDir()
	vault, _ := createBackupTestVault(t, configDir)

	if _, err := vault.AddAccount("totp", "Example", "first@example.local", "JBSWY3DPEHPK3PXP", "SHA1", 6, 30, "0"); err != nil {
		t.Fatal(err)
	}
	backups := newBackupServiceAt(vault, configDir)
	created, err := backups.CreateBackup()
	if err != nil {
		t.Fatal(err)
	}
	if !created.Valid || created.ID == "" {
		t.Fatalf("unexpected backup record: %#v", created)
	}

	if _, err := vault.AddAccount("totp", "Example", "second@example.local", "JBSWY3DPEHPK3PXP", "SHA1", 6, 30, "0"); err != nil {
		t.Fatal(err)
	}
	if err := vault.Lock(); err != nil {
		t.Fatal(err)
	}

	result, err := backups.RestoreBackupWithPassword(created.ID, "correct-horse-battery-staple-2026")
	if err != nil {
		t.Fatal(err)
	}
	if result.SafetyBackupID == "" {
		t.Fatal("expected automatic safety backup before replacement")
	}
	if err := vault.UnlockWithPassword("correct-horse-battery-staple-2026"); err != nil {
		t.Fatal(err)
	}
	accounts, err := vault.ListAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 || accounts[0].Account != "first@example.local" {
		t.Fatalf("restored account set does not match backup: %#v", accounts)
	}

	listed, err := backups.ListBackups()
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) < 2 {
		t.Fatalf("expected original and pre-restore safety backups, got %d", len(listed))
	}
}

func TestBackupRestoreRejectsWrongCredentialWithoutChangingVault(t *testing.T) {
	configDir := t.TempDir()
	vault, _ := createBackupTestVault(t, configDir)
	if _, err := vault.AddAccount("totp", "Example", "keep@example.local", "JBSWY3DPEHPK3PXP", "SHA1", 6, 30, "0"); err != nil {
		t.Fatal(err)
	}
	backups := newBackupServiceAt(vault, configDir)
	created, err := backups.CreateBackup()
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := backups.RestoreBackupWithPassword(created.ID, "incorrect-password-0000"); err == nil {
		t.Fatal("expected the wrong backup password to be rejected")
	}
	if err := vault.UnlockWithPassword("correct-horse-battery-staple-2026"); err != nil {
		t.Fatalf("current vault should remain unlockable after rejected restore: %v", err)
	}
	accounts, err := vault.ListAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 || accounts[0].Account != "keep@example.local" {
		t.Fatalf("current vault changed after rejected restore: %#v", accounts)
	}
}

func TestBackupRestoreRefusesUnlockedVault(t *testing.T) {
	configDir := t.TempDir()
	vault, _ := createBackupTestVault(t, configDir)
	backups := newBackupServiceAt(vault, configDir)
	created, err := backups.CreateBackup()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backups.RestoreBackupWithPassword(created.ID, "correct-horse-battery-staple-2026"); err == nil {
		t.Fatal("expected restore to refuse an unlocked vault")
	}
	status := vault.GetStatus()
	if !status["unlocked"] {
		t.Fatal("failed restore should not lock or alter the active session")
	}
}

func TestBackupRestoreWithRecoveryCode(t *testing.T) {
	configDir := t.TempDir()
	vault, recoveryCode := createBackupTestVault(t, configDir)
	if _, err := vault.AddAccount("totp", "Example", "recovery@example.local", "JBSWY3DPEHPK3PXP", "SHA1", 6, 30, "0"); err != nil {
		t.Fatal(err)
	}
	backups := newBackupServiceAt(vault, configDir)
	created, err := backups.CreateBackup()
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Lock(); err != nil {
		t.Fatal(err)
	}
	if _, err := backups.RestoreBackupWithRecoveryCode(created.ID, recoveryCode); err != nil {
		t.Fatalf("restore with the backup recovery credential failed: %v", err)
	}
	if err := vault.UnlockWithRecoveryCode(recoveryCode); err != nil {
		t.Fatalf("restored vault could not be unlocked with its recovery credential: %v", err)
	}
	accounts, err := vault.ListAccounts()
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 || accounts[0].Account != "recovery@example.local" {
		t.Fatalf("recovery restore returned an unexpected account set: %#v", accounts)
	}
}
