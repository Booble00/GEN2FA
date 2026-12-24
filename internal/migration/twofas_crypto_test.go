package migration

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func loadTwoFASFixture(t *testing.T) []byte {
	t.Helper()

	data, err := os.ReadFile("testdata/twofas_encrypted.2fas")
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return data
}

func clearTwoFASCandidates(candidates []FileCandidate) {
	for i := range candidates {
		if candidates[i].Account != nil {
			candidates[i].Account.Secret = ""
			candidates[i].Account = nil
		}
	}
}

func TestIsTwoFASPasswordProtected(t *testing.T) {
	data := loadTwoFASFixture(t)

	if !IsTwoFASPasswordProtected(data) {
		t.Fatal("encrypted 2FAS fixture was not detected")
	}

	if IsTwoFASPasswordProtected([]byte(`{"services":[]}`)) {
		t.Fatal("plaintext 2FAS data was detected as encrypted")
	}
}

func TestParseTwoFASWithPasswordFixture(t *testing.T) {
	data := loadTwoFASFixture(t)

	candidates, err := ParseTwoFASWithPassword(data, []byte("example.com"))
	if err != nil {
		t.Fatalf("decrypt fixture: %v", err)
	}
	defer clearTwoFASCandidates(candidates)

	if len(candidates) != 5 {
		t.Fatalf("expected 5 services, got %d", len(candidates))
	}

	ready := 0
	for _, candidate := range candidates {
		if candidate.Status == "ready" && candidate.Account != nil {
			ready++
		}
	}

	if ready != 3 {
		t.Fatalf("expected 4 supported services, got %d", ready)
	}
}

func TestParseTwoFASWithWrongPassword(t *testing.T) {
	data := loadTwoFASFixture(t)

	candidates, err := ParseTwoFASWithPassword(data, []byte("wrong-password"))
	clearTwoFASCandidates(candidates)

	if !errors.Is(err, ErrInvalidImportPassword) {
		t.Fatalf("expected ErrInvalidImportPassword, got %v", err)
	}
}

func TestParseTwoFASTamperedCiphertext(t *testing.T) {
	data := loadTwoFASFixture(t)

	var envelope twoFASEncryptedEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(envelope.ServicesEncrypted, ":")
	if len(parts) != 3 {
		t.Fatal("fixture encrypted field is malformed")
	}

	ciphertext, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	ciphertext[0] ^= 0x01
	parts[0] = base64.StdEncoding.EncodeToString(ciphertext)
	wipeTwoFASBytes(ciphertext)

	envelope.ServicesEncrypted = strings.Join(parts, ":")
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}

	candidates, err := ParseTwoFASWithPassword(tampered, []byte("example.com"))
	clearTwoFASCandidates(candidates)

	if !errors.Is(err, ErrInvalidImportPassword) {
		t.Fatalf("expected authentication failure, got %v", err)
	}
}

func TestParseTwoFASRejectsMalformedEncryptedField(t *testing.T) {
	data := loadTwoFASFixture(t)

	var envelope twoFASEncryptedEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}

	envelope.ServicesEncrypted = "invalid"
	malformed, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}

	_, err = ParseTwoFASWithPassword(malformed, []byte("example.com"))
	if !errors.Is(err, ErrMalformedImport) {
		t.Fatalf("expected ErrMalformedImport, got %v", err)
	}
}

func TestParseTwoFASTamperedReference(t *testing.T) {
	data := loadTwoFASFixture(t)

	var envelope twoFASEncryptedEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}

	parts := strings.Split(envelope.Reference, ":")
	if len(parts) != 3 {
		t.Fatal("fixture reference field is malformed")
	}

	ciphertext, err := base64.StdEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatal(err)
	}
	ciphertext[0] ^= 0x01
	parts[0] = base64.StdEncoding.EncodeToString(ciphertext)
	wipeTwoFASBytes(ciphertext)

	envelope.Reference = strings.Join(parts, ":")
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}

	candidates, err := ParseTwoFASWithPassword(tampered, []byte("example.com"))
	clearTwoFASCandidates(candidates)

	if !errors.Is(err, ErrInvalidImportPassword) {
		t.Fatalf("expected reference authentication failure, got %v", err)
	}
}
