package vaultcrypto

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const testPassword = "correct horse battery staple"

func TestCreateOpenWithPasswordAndRecovery(t *testing.T) {
	want := []byte(`{"schema":1,"accounts":[{"issuer":"Example","secret":"NOT-A-REAL-SECRET"}]}`)
	serialized, recovery, err := Create(want, testPassword)
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if len(serialized) == 0 || strings.Contains(string(serialized), "NOT-A-REAL-SECRET") {
		t.Fatal("serialized vault is empty or contains the plaintext payload")
	}
	if got := strings.ReplaceAll(recovery, "-", ""); len(got) != 56 {
		t.Fatalf("recovery code compact length = %d, want 56", len(got))
	}

	got, err := OpenWithPassword(serialized, testPassword)
	if err != nil {
		t.Fatalf("OpenWithPassword() error = %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("password-open payload mismatch: got %q", got)
	}

	got, err = OpenWithRecoveryCode(serialized, recovery)
	if err != nil {
		t.Fatalf("OpenWithRecoveryCode() error = %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("recovery-open payload mismatch: got %q", got)
	}
}

func TestWrongCredentialsFailClosed(t *testing.T) {
	serialized, recovery, err := Create([]byte("test-payload"), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithPassword(serialized, "this is a wrong password"); !errors.Is(err, ErrUnlockFailed) {
		t.Fatalf("wrong password error = %v, want ErrUnlockFailed", err)
	}
	replacement := "A"
	if recovery[0] == 'A' {
		replacement = "B"
	}
	wrongRecovery := replacement + recovery[1:]
	if _, err := OpenWithRecoveryCode(serialized, wrongRecovery); err == nil {
		t.Fatal("wrong recovery code unexpectedly opened the vault")
	}
}

func TestRecoveryCodeAcceptsWhitespaceAndCase(t *testing.T) {
	serialized, recovery, err := Create([]byte("payload"), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	permissive := strings.ToLower(strings.ReplaceAll(recovery, "-", " "))
	got, err := OpenWithRecoveryCode(serialized, permissive)
	if err != nil {
		t.Fatalf("recovery code with spaces/lowercase failed: %v", err)
	}
	if string(got) != "payload" {
		t.Fatalf("recovered payload = %q", got)
	}
}

func TestChangeMasterPasswordPreservesRecovery(t *testing.T) {
	want := []byte("vault data")
	serialized, recovery, err := Create(want, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	newPassword := "a different strong master phrase"
	updated, err := ChangeMasterPassword(serialized, testPassword, newPassword)
	if err != nil {
		t.Fatalf("ChangeMasterPassword() error = %v", err)
	}
	if _, err := OpenWithPassword(updated, testPassword); !errors.Is(err, ErrUnlockFailed) {
		t.Fatalf("old password error = %v, want ErrUnlockFailed", err)
	}
	got, err := OpenWithPassword(updated, newPassword)
	if err != nil {
		t.Fatalf("new password could not open vault: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("new-password payload mismatch: %q", got)
	}
	got, err = OpenWithRecoveryCode(updated, recovery)
	if err != nil {
		t.Fatalf("recovery code stopped working after password change: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("recovery payload mismatch: %q", got)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	serialized, _, err := Create([]byte("sensitive"), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(serialized, &raw); err != nil {
		t.Fatal(err)
	}
	ciphertext := raw["ciphertext"].(string)
	if ciphertext[0] == 'A' {
		ciphertext = "B" + ciphertext[1:]
	} else {
		ciphertext = "A" + ciphertext[1:]
	}
	raw["ciphertext"] = ciphertext
	tampered, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithPassword(tampered, testPassword); !errors.Is(err, ErrUnlockFailed) {
		t.Fatalf("tampered vault error = %v, want ErrUnlockFailed", err)
	}
}

func TestRejectsShortPasswordAndInvalidEnvelope(t *testing.T) {
	if _, _, err := Create([]byte("payload"), "short"); !errors.Is(err, ErrPasswordTooShort) {
		t.Fatalf("short password error = %v, want ErrPasswordTooShort", err)
	}
	if _, err := OpenWithPassword([]byte(`{"format":"unknown"}`), testPassword); !errors.Is(err, ErrInvalidVault) {
		t.Fatalf("invalid envelope error = %v, want ErrInvalidVault", err)
	}
}

func TestKDFParametersCannotBeDowngradedOrInflated(t *testing.T) {
	serialized, _, err := Create([]byte("payload"), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	var e envelope
	if err := json.Unmarshal(serialized, &e); err != nil {
		t.Fatal(err)
	}
	e.KDFMemoryKiB = 1
	altered, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithPassword(altered, testPassword); !errors.Is(err, ErrInvalidVault) {
		t.Fatalf("altered KDF parameters error = %v, want ErrInvalidVault", err)
	}
}

func TestPayloadSizeLimit(t *testing.T) {
	payload := make([]byte, maxPayloadBytes+1)
	if _, _, err := Create(payload, testPassword); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversized payload error = %v, want ErrPayloadTooLarge", err)
	}
}

func TestReencryptPayloadPreservesBothUnlockMethods(t *testing.T) {
	originalPayload := []byte(`{"schema_version":1,"accounts":[]}`)
	updatedPayload := []byte(`{"schema_version":1,"accounts":[{"id":"0123456789abcdef0123456789abcdef"}]}`)
	serialized, recovery, err := Create(originalPayload, testPassword)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	opened, dek, err := OpenWithPasswordAndKey(serialized, testPassword)
	if err != nil {
		t.Fatalf("OpenWithPasswordAndKey: %v", err)
	}
	defer wipe(dek)
	if !bytes.Equal(opened, originalPayload) {
		t.Fatal("opened payload does not match original")
	}

	updated, err := EncryptPayloadWithKey(serialized, dek, updatedPayload)
	if err != nil {
		t.Fatalf("EncryptPayloadWithKey: %v", err)
	}
	if bytes.Equal(serialized, updated) {
		t.Fatal("updated envelope should differ from original")
	}

	got, err := OpenWithPassword(updated, testPassword)
	if err != nil {
		t.Fatalf("OpenWithPassword(updated): %v", err)
	}
	if !bytes.Equal(got, updatedPayload) {
		t.Fatalf("password open payload = %s, want %s", got, updatedPayload)
	}

	got, err = OpenWithRecoveryCode(updated, recovery)
	if err != nil {
		t.Fatalf("OpenWithRecoveryCode(updated): %v", err)
	}
	if !bytes.Equal(got, updatedPayload) {
		t.Fatalf("recovery open payload = %s, want %s", got, updatedPayload)
	}
}

func TestEncryptPayloadWithKeyRejectsInvalidKey(t *testing.T) {
	serialized, _, err := Create([]byte(`{"schema_version":1,"accounts":[]}`), testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EncryptPayloadWithKey(serialized, []byte("not a data key"), []byte(`{}`)); !errors.Is(err, ErrUnlockFailed) {
		t.Fatalf("expected ErrUnlockFailed, got %v", err)
	}
}
