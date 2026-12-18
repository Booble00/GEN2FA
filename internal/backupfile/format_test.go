package backupfile

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestEncodeDecodeRoundTrip(t *testing.T) {
	payload := []byte(`{"format":"GEN2FA-VAULT","ciphertext":"test-only-encrypted-bytes"}`)
	createdAt := time.Date(2026, 12, 17, 18, 30, 0, 0, time.FixedZone("local", -4*60*60))

	archive, before, err := Encode(payload, createdAt)
	if err != nil {
		t.Fatal(err)
	}
	decoded, after, err := Decode(archive)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded, payload) {
		t.Fatal("decoded payload differs from original")
	}
	if !before.CreatedAt.Equal(after.CreatedAt) {
		t.Fatalf("timestamp changed: %s != %s", before.CreatedAt, after.CreatedAt)
	}
	if before.Fingerprint != after.Fingerprint {
		t.Fatal("fingerprint changed")
	}
}

func TestDecodeDetectsPayloadTampering(t *testing.T) {
	archive, _, err := Encode([]byte("encrypted-vault"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	archive[len(archive)-1] ^= 0x40
	if _, _, err := Decode(archive); err == nil {
		t.Fatal("expected tampering to be detected")
	}
}

func TestDecodeRejectsInvalidHeaderAndTrailingBytes(t *testing.T) {
	archive, _, err := Encode([]byte("encrypted-vault"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	badMagic := append([]byte(nil), archive...)
	badMagic[0] ^= 0x01
	if _, _, err := Decode(badMagic); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("expected invalid backup, got %v", err)
	}
	withTrailing := append(append([]byte(nil), archive...), 0)
	if _, _, err := Decode(withTrailing); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("expected trailing data rejection, got %v", err)
	}
}

func TestDecodeRejectsUnsupportedVersion(t *testing.T) {
	archive, _, err := Encode([]byte("encrypted-vault"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	archive[9] = byte(FormatVersion + 1)
	if _, _, err := Decode(archive); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("expected unsupported version rejection, got %v", err)
	}
}

func TestEncodeRejectsEmptyAndOversizedPayload(t *testing.T) {
	if _, _, err := Encode(nil, time.Now()); !errors.Is(err, ErrInvalidBackup) {
		t.Fatalf("expected empty payload rejection, got %v", err)
	}
	if _, _, err := Encode(make([]byte, MaxVaultBytes+1), time.Now()); !errors.Is(err, ErrBackupTooLarge) {
		t.Fatalf("expected oversized payload rejection, got %v", err)
	}
}
