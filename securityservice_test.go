package main

import (
	"testing"

	"gen2fa.local/desktop/internal/otp"
)

func TestChangeMasterPasswordPreservesRecoveryAndAccounts(t *testing.T) {
	service := newVaultServiceAt(t.TempDir())

	recoveryCode, err := service.CreateVault("old-master-password-123")
	if err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	if err := service.ConfirmRecoverySaved(); err != nil {
		t.Fatalf("ConfirmRecoverySaved: %v", err)
	}
	if err := service.UnlockWithPassword("old-master-password-123"); err != nil {
		t.Fatalf("UnlockWithPassword: %v", err)
	}

	if _, err := service.AddAccount(
		string(otp.TOTP),
		"Demo",
		"demo@example.local",
		"JBSWY3DPEHPK3PXP",
		string(otp.SHA1),
		6,
		30,
		"0",
	); err != nil {
		t.Fatalf("AddAccount: %v", err)
	}

	if err := service.ChangeMasterPassword("old-master-password-123", "new-master-password-456"); err != nil {
		t.Fatalf("ChangeMasterPassword: %v", err)
	}

	accounts, err := service.ListAccounts()
	if err != nil {
		t.Fatalf("ListAccounts after password change: %v", err)
	}
	if len(accounts) != 1 || accounts[0].Account != "demo@example.local" {
		t.Fatalf("account was not preserved: %#v", accounts)
	}

	if err := service.Lock(); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := service.UnlockWithPassword("old-master-password-123"); err == nil {
		t.Fatal("old master password unexpectedly unlocked the vault")
	}
	if err := service.UnlockWithPassword("new-master-password-456"); err != nil {
		t.Fatalf("new master password did not unlock the vault: %v", err)
	}
	if err := service.Lock(); err != nil {
		t.Fatalf("second Lock: %v", err)
	}
	if err := service.UnlockWithRecoveryCode(recoveryCode); err != nil {
		t.Fatalf("original recovery code did not unlock after password change: %v", err)
	}

	accounts, err = service.ListAccounts()
	if err != nil {
		t.Fatalf("ListAccounts after recovery unlock: %v", err)
	}
	if len(accounts) != 1 {
		t.Fatalf("account missing after recovery unlock: %#v", accounts)
	}
}

func TestChangeMasterPasswordRejectsWrongCurrentPassword(t *testing.T) {
	service := newVaultServiceAt(t.TempDir())
	if _, err := service.CreateVault("old-master-password-123"); err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	if err := service.ConfirmRecoverySaved(); err != nil {
		t.Fatalf("ConfirmRecoverySaved: %v", err)
	}
	if err := service.UnlockWithPassword("old-master-password-123"); err != nil {
		t.Fatalf("UnlockWithPassword: %v", err)
	}
	if err := service.ChangeMasterPassword("incorrect-password-000", "new-master-password-456"); err == nil {
		t.Fatal("wrong current password unexpectedly changed the master password")
	}
	if err := service.Lock(); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	if err := service.UnlockWithPassword("old-master-password-123"); err != nil {
		t.Fatalf("original password should remain valid: %v", err)
	}
}

func TestSecuritySettingsValidation(t *testing.T) {
	valid := defaultSecuritySettings()
	if err := validateSecuritySettings(valid); err != nil {
		t.Fatalf("default settings rejected: %v", err)
	}
	for _, minutes := range []int{0, 1, 3, 5, 10, 15, 30} {
		candidate := valid
		candidate.AutoLockMinutes = minutes
		if err := validateSecuritySettings(candidate); err != nil {
			t.Errorf("valid auto-lock value %d rejected: %v", minutes, err)
		}
	}
	for _, seconds := range []int{10, 20, 30, 45, 60} {
		candidate := valid
		candidate.ClipboardClearSeconds = seconds
		if err := validateSecuritySettings(candidate); err != nil {
			t.Errorf("valid clipboard timeout %d rejected: %v", seconds, err)
		}
	}
	invalid := valid
	invalid.AutoLockMinutes = 2
	if err := validateSecuritySettings(invalid); err == nil {
		t.Fatal("invalid auto-lock value accepted")
	}
	invalid = valid
	invalid.ClipboardClearSeconds = 12
	if err := validateSecuritySettings(invalid); err == nil {
		t.Fatal("invalid clipboard timeout accepted")
	}
}

func TestSecuritySettingsPersistAndReload(t *testing.T) {
	configDir := t.TempDir()
	first := newSecurityServiceAt(configDir, nil)
	want := SecuritySettings{
		AutoLockMinutes:       10,
		ClipboardClearSeconds: 20,
		LockOnFocusLost:       true,
	}
	if err := first.UpdateSettings(want); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}

	second := newSecurityServiceAt(configDir, nil)
	if err := second.loadSettings(); err != nil {
		t.Fatalf("loadSettings: %v", err)
	}
	got := second.GetSettings()
	if got.AutoLockMinutes != want.AutoLockMinutes ||
		got.ClipboardClearSeconds != want.ClipboardClearSeconds ||
		got.LockOnFocusLost != want.LockOnFocusLost {
		t.Fatalf("settings mismatch: got %#v want %#v", got, want)
	}
}

func TestOTPClipboardCodeValidation(t *testing.T) {
	for _, code := range []string{"123456", "12345678"} {
		if !isOTPClipboardCode(code) {
			t.Errorf("valid OTP code rejected: %q", code)
		}
	}
	for _, code := range []string{"12345", "1234567", "123456789", "12 456", "abcdef"} {
		if isOTPClipboardCode(code) {
			t.Errorf("invalid OTP code accepted: %q", code)
		}
	}
}
