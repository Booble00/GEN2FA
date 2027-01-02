package vaultcrypto

import (
	"bytes"
	"errors"
	"testing"
)

func TestPendingRecoveryRoundTrip(t *testing.T) {
	password := "correct horse battery staple"
	payload := []byte(`{"schema_version":1,"accounts":[]}`)

	serialized, recoveryCode, err := Create(payload, password)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	pending, err := SealPendingRecovery(serialized, recoveryCode, password)
	if err != nil {
		t.Fatalf("SealPendingRecovery: %v", err)
	}

	if bytes.Contains(pending, []byte(recoveryCode)) {
		t.Fatal("pending file contains the recovery code in plaintext")
	}

	raw, err := decodeRecoveryCode(recoveryCode)
	if err != nil {
		t.Fatal(err)
	}
	defer wipe(raw)

	if bytes.Contains(pending, raw) {
		t.Fatal("pending file contains the raw recovery entropy")
	}

	restored, err := OpenPendingRecovery(serialized, pending, password)
	if err != nil {
		t.Fatalf("OpenPendingRecovery: %v", err)
	}

	if restored != recoveryCode {
		t.Fatal("recovered code differs from the original recovery code")
	}
}

func TestPendingRecoveryRejectsWrongPassword(t *testing.T) {
	password := "correct horse battery staple"

	serialized, recoveryCode, err := Create([]byte("test payload"), password)
	if err != nil {
		t.Fatal(err)
	}

	pending, err := SealPendingRecovery(serialized, recoveryCode, password)
	if err != nil {
		t.Fatal(err)
	}

	_, err = OpenPendingRecovery(serialized, pending, "incorrect password")
	if !errors.Is(err, ErrUnlockFailed) {
		t.Fatalf("expected ErrUnlockFailed, received %v", err)
	}
}

func TestPendingRecoveryRejectsModifiedData(t *testing.T) {
	password := "correct horse battery staple"

	serialized, recoveryCode, err := Create([]byte("test payload"), password)
	if err != nil {
		t.Fatal(err)
	}

	pending, err := SealPendingRecovery(serialized, recoveryCode, password)
	if err != nil {
		t.Fatal(err)
	}

	modified := append([]byte(nil), pending...)
	modified[len(modified)-2] ^= 1

	if _, err := OpenPendingRecovery(serialized, modified, password); err == nil {
		t.Fatal("modified pending recovery data was accepted")
	}

	if _, err := OpenPendingRecovery(serialized, []byte(`{}`), password); !errors.Is(err, ErrInvalidPendingRecovery) {
		t.Fatalf("expected ErrInvalidPendingRecovery, received %v", err)
	}
}
