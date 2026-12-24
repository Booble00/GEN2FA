package migration

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/pbkdf2"
)

const (
	twoFASPBKDF2Iterations = 10_000
	twoFASKeySize          = 32
	twoFASSaltSize         = 256
	twoFASIVSize           = 12
	twoFASAuthTagSize      = 16
	twoFASMaxSchemaVersion = 4

	twoFASReferencePlaintext = "tRViSsLKzd86Hprh4ceC2OP7xazn4rrt4xhfEUbOjxLX8Rc3mkISXE0lWbmnWfggogbBJhtYgpK6fMl1D6mtsy92R3HkdGfwuXbzLebqVFJsR7IZ2w58t938iymwG4824igYy1wi6n2WDpO1Q1P69zwJGs2F5a1qP4MyIiDSD7NCV2OvidXQCBnDlGfmz0f1BQySRkkt4ryiJeCjD2o4QsveJ9uDBUn8ELyOrESv5R5DMDkD4iAF8TXU7KyoJujd"
)

type twoFASEncryptedEnvelope struct {
	SchemaVersion     int             `json:"schemaVersion"`
	Services          json.RawMessage `json:"services"`
	ServicesEncrypted string          `json:"servicesEncrypted"`
	Reference         string          `json:"reference"`
}

// IsTwoFASPasswordProtected detects a structurally valid encrypted 2FAS export.
func IsTwoFASPasswordProtected(data []byte) bool {
	if len(data) == 0 || len(data) > MaxImportFileBytes || !utf8.Valid(data) {
		return false
	}

	var envelope twoFASEncryptedEnvelope
	if err := decodeSingleJSON(data, &envelope); err != nil {
		return false
	}

	if envelope.SchemaVersion < 1 ||
		envelope.SchemaVersion > twoFASMaxSchemaVersion {
		return false
	}

	ciphertext, salt, iv, err := decodeTwoFASBlob(envelope.ServicesEncrypted)
	if err != nil {
		return false
	}
	wipeTwoFASBytes(ciphertext)
	wipeTwoFASBytes(iv)

	referenceCiphertext, referenceSalt, referenceIV, err := decodeTwoFASBlob(envelope.Reference)
	if err != nil {
		wipeTwoFASBytes(salt)
		return false
	}

	valid := bytes.Equal(salt, referenceSalt)

	wipeTwoFASBytes(ciphertext)
	wipeTwoFASBytes(salt)
	wipeTwoFASBytes(iv)
	wipeTwoFASBytes(referenceCiphertext)
	wipeTwoFASBytes(referenceSalt)
	wipeTwoFASBytes(referenceIV)

	return valid
}

// ParseTwoFASWithPassword authenticates the reference block, decrypts services,
// and delegates account validation to the existing plaintext 2FAS parser.
func ParseTwoFASWithPassword(data, password []byte) ([]FileCandidate, error) {
	if len(data) == 0 || len(data) > MaxImportFileBytes || !utf8.Valid(data) {
		return nil, ErrMalformedImport
	}
	if len(password) == 0 || len(password) > 1024 || !utf8.Valid(password) {
		return nil, ErrInvalidImportPassword
	}

	var envelope twoFASEncryptedEnvelope
	if err := decodeSingleJSON(data, &envelope); err != nil {
		return nil, err
	}

	if envelope.SchemaVersion < 1 ||
		envelope.SchemaVersion > twoFASMaxSchemaVersion {
		return nil, fmt.Errorf("%w: unsupported 2FAS schema version", ErrMalformedImport)
	}

	if strings.TrimSpace(envelope.ServicesEncrypted) == "" ||
		strings.TrimSpace(envelope.Reference) == "" {
		return nil, fmt.Errorf("%w: encrypted 2FAS fields are missing", ErrMalformedImport)
	}

	if len(envelope.Services) != 0 {
		services := bytes.TrimSpace(envelope.Services)
		if !bytes.Equal(services, []byte("[]")) &&
			!bytes.Equal(services, []byte("null")) {
			return nil, fmt.Errorf("%w: ambiguous 2FAS services payload", ErrMalformedImport)
		}
	}

	ciphertext, salt, iv, err := decodeTwoFASBlob(envelope.ServicesEncrypted)
	if err != nil {
		return nil, err
	}
	defer wipeTwoFASBytes(ciphertext)
	defer wipeTwoFASBytes(salt)
	defer wipeTwoFASBytes(iv)

	referenceCiphertext, referenceSalt, referenceIV, err := decodeTwoFASBlob(envelope.Reference)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid 2FAS reference", ErrMalformedImport)
	}
	defer wipeTwoFASBytes(referenceCiphertext)
	defer wipeTwoFASBytes(referenceSalt)
	defer wipeTwoFASBytes(referenceIV)

	if !bytes.Equal(salt, referenceSalt) {
		return nil, fmt.Errorf("%w: inconsistent 2FAS salts", ErrMalformedImport)
	}

	key := pbkdf2.Key(
		password,
		salt,
		twoFASPBKDF2Iterations,
		twoFASKeySize,
		sha256.New,
	)
	defer wipeTwoFASBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("%w: unable to initialize 2FAS cipher", ErrMalformedImport)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: unable to initialize 2FAS authentication", ErrMalformedImport)
	}

	// 2FAS encrypts a known static reference using the derived key and
	// a separate IV. This authenticates the password before processing services.
	referencePlaintext, err := gcm.Open(nil, referenceIV, referenceCiphertext, nil)
	if err != nil {
		return nil, ErrInvalidImportPassword
	}
	defer wipeTwoFASBytes(referencePlaintext)

	if !bytes.Equal(referencePlaintext, []byte(twoFASReferencePlaintext)) {
		return nil, ErrInvalidImportPassword
	}

	plaintext, err := gcm.Open(nil, iv, ciphertext, nil)
	if err != nil {
		return nil, ErrInvalidImportPassword
	}
	defer wipeTwoFASBytes(plaintext)

	trimmed := bytes.TrimSpace(plaintext)

	var services []json.RawMessage
	defer func() {
		for i := range services {
			wipeTwoFASBytes(services[i])
		}
	}()
	if err := decodeSingleJSON(trimmed, &services); err != nil {
		return nil, fmt.Errorf("%w: invalid decrypted 2FAS JSON", ErrMalformedImport)
	}
	if services == nil {
		return nil, fmt.Errorf("%w: 2FAS services array is missing", ErrMalformedImport)
	}
	if len(services) > MaxImportAccounts {
		return nil, fmt.Errorf("%w: more than %d services", ErrMalformedImport, MaxImportAccounts)
	}

	wrapped, err := json.Marshal(struct {
		Services json.RawMessage `json:"services"`
	}{
		Services: trimmed,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: unable to process decrypted 2FAS data", ErrMalformedImport)
	}
	defer wipeTwoFASBytes(wrapped)

	return parseTwoFAS(wrapped)
}

func decodeTwoFASBlob(value string) ([]byte, []byte, []byte, error) {
	parts := strings.Split(value, ":")
	if len(parts) != 3 {
		return nil, nil, nil, fmt.Errorf("%w: invalid 2FAS encrypted field", ErrMalformedImport)
	}

	decode := func(part string) ([]byte, error) {
		if part == "" || strings.TrimSpace(part) != part {
			return nil, ErrMalformedImport
		}
		return base64.StdEncoding.Strict().DecodeString(part)
	}

	ciphertext, err := decode(parts[0])
	if err != nil || len(ciphertext) <= twoFASAuthTagSize ||
		len(ciphertext) > MaxImportFileBytes {
		wipeTwoFASBytes(ciphertext)
		return nil, nil, nil, fmt.Errorf("%w: invalid 2FAS ciphertext", ErrMalformedImport)
	}

	salt, err := decode(parts[1])
	if err != nil || len(salt) != twoFASSaltSize {
		wipeTwoFASBytes(ciphertext)
		wipeTwoFASBytes(salt)
		return nil, nil, nil, fmt.Errorf("%w: invalid 2FAS salt", ErrMalformedImport)
	}

	iv, err := decode(parts[2])
	if err != nil || len(iv) != twoFASIVSize {
		wipeTwoFASBytes(ciphertext)
		wipeTwoFASBytes(salt)
		wipeTwoFASBytes(iv)
		return nil, nil, nil, fmt.Errorf("%w: invalid 2FAS IV", ErrMalformedImport)
	}

	return ciphertext, salt, iv, nil
}

func wipeTwoFASBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
	runtime.KeepAlive(value)
}
