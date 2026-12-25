package migration

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
)

const (
	maxAegisPasswordBytes = 1024
	maxAegisPasswordSlots = 16

	// These limits protect the desktop application from malicious KDF
	// parameters embedded in an untrusted import file.
	maxAegisScryptMemory uint64 = 128 << 20
	maxAegisScryptWork   uint64 = 4 << 20
)

var (
	ErrInvalidImportPassword    = errors.New("migration: incorrect Aegis password")
	ErrEncryptedImportIntegrity = errors.New("migration: encrypted Aegis data failed authentication")

	errAegisSlotAuthentication = errors.New("migration: Aegis password slot authentication failed")
)

type aegisEncryptedEnvelope struct {
	Version int `json:"version"`
	Header  struct {
		Slots  []json.RawMessage `json:"slots"`
		Params struct {
			Nonce string `json:"nonce"`
			Tag   string `json:"tag"`
		} `json:"params"`
	} `json:"header"`
	DB json.RawMessage `json:"db"`
}

type aegisPasswordSlot struct {
	Type      int    `json:"type"`
	Key       string `json:"key"`
	KeyParams struct {
		Nonce string `json:"nonce"`
		Tag   string `json:"tag"`
	} `json:"key_params"`
	N    uint64 `json:"n"`
	R    uint64 `json:"r"`
	P    uint64 `json:"p"`
	Salt string `json:"salt"`
}

// ParseAegisWithPassword decrypts an encrypted Aegis export in memory and
// passes the authenticated database to the existing Aegis parser.
//
// The caller retains responsibility for clearing returned account secrets.
func ParseAegisWithPassword(data, password []byte) ([]FileCandidate, error) {
	database, err := decryptAegisDatabase(data, password)
	if err != nil {
		return nil, err
	}
	defer wipeAegisBytes(database)

	// Reuse the existing plaintext parser and its account validation.
	wrapped := make([]byte, 0, len(database)+32)
	wrapped = append(wrapped, `{"version":1,"db":`...)
	wrapped = append(wrapped, database...)
	wrapped = append(wrapped, '}')
	defer wipeAegisBytes(wrapped)

	return parseAegis(wrapped)
}

func decryptAegisDatabase(data, password []byte) ([]byte, error) {
	if len(data) == 0 || len(data) > MaxImportFileBytes || !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: invalid encrypted Aegis file", ErrMalformedImport)
	}
	if len(password) == 0 || len(password) > maxAegisPasswordBytes || !utf8.Valid(password) {
		return nil, ErrInvalidImportPassword
	}

	var envelope aegisEncryptedEnvelope
	if err := decodeSingleJSON(data, &envelope); err != nil {
		return nil, err
	}
	if envelope.Version != 1 || len(envelope.DB) == 0 {
		return nil, fmt.Errorf("%w: unsupported Aegis vault envelope", ErrMalformedImport)
	}

	var encodedDB string
	if err := json.Unmarshal(envelope.DB, &encodedDB); err != nil || encodedDB == "" {
		return nil, ErrEncryptedImport
	}

	if len(envelope.Header.Slots) == 0 {
		return nil, ErrEncryptedImport
	}
	if len(envelope.Header.Slots) > maxAegisPasswordSlots {
		return nil, fmt.Errorf("%w: too many Aegis key slots", ErrMalformedImport)
	}

	dbNonce, err := decodeAegisHex(envelope.Header.Params.Nonce, 12)
	if err != nil {
		return nil, err
	}
	defer wipeAegisBytes(dbNonce)

	dbTag, err := decodeAegisHex(envelope.Header.Params.Tag, 16)
	if err != nil {
		return nil, err
	}
	defer wipeAegisBytes(dbTag)

	var masterKey []byte
	passwordSlotFound := false

	for _, rawSlot := range envelope.Header.Slots {
		var slotType struct {
			Type int `json:"type"`
		}
		if err := decodeSingleJSON(rawSlot, &slotType); err != nil {
			return nil, err
		}

		// Type 1 is the password-backed slot. Biometric and raw slots cannot
		// be unlocked using the user's Aegis password.
		if slotType.Type != 1 {
			continue
		}
		passwordSlotFound = true

		var slot aegisPasswordSlot
		if err := decodeSingleJSON(rawSlot, &slot); err != nil {
			return nil, err
		}

		if err := validateAegisScryptParams(slot.N, slot.R, slot.P); err != nil {
			return nil, err
		}

		candidate, slotErr := decryptAegisPasswordSlot(slot, password)
		if errors.Is(slotErr, errAegisSlotAuthentication) {
			continue
		}
		if slotErr != nil {
			return nil, slotErr
		}

		masterKey = candidate
		break
	}

	if !passwordSlotFound {
		return nil, ErrEncryptedImport
	}
	if masterKey == nil {
		return nil, ErrInvalidImportPassword
	}
	defer wipeAegisBytes(masterKey)

	// Aegis stores the database ciphertext as padded Base64 and stores the
	// GCM authentication tag separately in header.params.tag.
	if len(encodedDB) > base64.StdEncoding.EncodedLen(MaxImportFileBytes) {
		return nil, fmt.Errorf("%w: encrypted Aegis database exceeds the size limit", ErrMalformedImport)
	}

	ciphertext, err := base64.StdEncoding.Strict().DecodeString(encodedDB)
	if err != nil || len(ciphertext) == 0 || len(ciphertext) > MaxImportFileBytes {
		wipeAegisBytes(ciphertext)
		return nil, fmt.Errorf("%w: invalid encrypted Aegis database", ErrMalformedImport)
	}
	defer wipeAegisBytes(ciphertext)

	sealed := make([]byte, 0, len(ciphertext)+len(dbTag))
	sealed = append(sealed, ciphertext...)
	sealed = append(sealed, dbTag...)
	defer wipeAegisBytes(sealed)

	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid Aegis master key", ErrMalformedImport)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: AES-GCM is unavailable", ErrMalformedImport)
	}

	database, err := gcm.Open(nil, dbNonce, sealed, nil)
	if err != nil {
		return nil, ErrEncryptedImportIntegrity
	}

	if len(database) == 0 || len(database) > MaxImportFileBytes || !utf8.Valid(database) {
		wipeAegisBytes(database)
		return nil, fmt.Errorf("%w: decrypted Aegis database is invalid", ErrMalformedImport)
	}

	return database, nil
}

func decryptAegisPasswordSlot(slot aegisPasswordSlot, password []byte) ([]byte, error) {
	salt, err := decodeAegisHex(slot.Salt, 32)
	if err != nil {
		return nil, err
	}
	defer wipeAegisBytes(salt)

	encryptedKey, err := decodeAegisHex(slot.Key, 32)
	if err != nil {
		return nil, err
	}
	defer wipeAegisBytes(encryptedKey)

	nonce, err := decodeAegisHex(slot.KeyParams.Nonce, 12)
	if err != nil {
		return nil, err
	}
	defer wipeAegisBytes(nonce)

	tag, err := decodeAegisHex(slot.KeyParams.Tag, 16)
	if err != nil {
		return nil, err
	}
	defer wipeAegisBytes(tag)

	derivedKey, err := scrypt.Key(
		password,
		salt,
		int(slot.N),
		int(slot.R),
		int(slot.P),
		32,
	)
	if err != nil {
		return nil, fmt.Errorf("%w: scrypt derivation failed", ErrMalformedImport)
	}
	defer wipeAegisBytes(derivedKey)

	block, err := aes.NewCipher(derivedKey)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid derived key", ErrMalformedImport)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("%w: AES-GCM is unavailable", ErrMalformedImport)
	}

	sealed := make([]byte, 0, len(encryptedKey)+len(tag))
	sealed = append(sealed, encryptedKey...)
	sealed = append(sealed, tag...)
	defer wipeAegisBytes(sealed)

	masterKey, err := gcm.Open(nil, nonce, sealed, nil)
	if err != nil {
		return nil, errAegisSlotAuthentication
	}
	if len(masterKey) != 32 {
		wipeAegisBytes(masterKey)
		return nil, fmt.Errorf("%w: invalid Aegis master key length", ErrMalformedImport)
	}

	return masterKey, nil
}

func validateAegisScryptParams(n, r, p uint64) error {
	if n < 2 || n > 1<<20 || n&(n-1) != 0 {
		return fmt.Errorf("%w: invalid Aegis scrypt cost", ErrMalformedImport)
	}
	if r == 0 || r > 32 || p == 0 || p > 16 {
		return fmt.Errorf("%w: invalid Aegis scrypt parameters", ErrMalformedImport)
	}

	// The bounds above keep these multiplications safely within uint64.
	memoryCost := uint64(128)*n*r + uint64(256)*r*p
	workCost := n * r * p

	if memoryCost > maxAegisScryptMemory || workCost > maxAegisScryptWork {
		return fmt.Errorf("%w: Aegis scrypt parameters exceed resource limits", ErrMalformedImport)
	}

	return nil
}

func decodeAegisHex(value string, expectedBytes int) ([]byte, error) {
	if len(value) != expectedBytes*2 {
		return nil, fmt.Errorf("%w: invalid Aegis cryptographic field length", ErrMalformedImport)
	}

	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != expectedBytes {
		wipeAegisBytes(decoded)
		return nil, fmt.Errorf("%w: invalid Aegis hexadecimal field", ErrMalformedImport)
	}

	return decoded, nil
}

func wipeAegisBytes(value []byte) {
	for i := range value {
		value[i] = 0
	}
	runtime.KeepAlive(value)
}

// IsAegisPasswordProtected identifies an encrypted Aegis envelope
// with at least one password-backed key slot.
func IsAegisPasswordProtected(data []byte) bool {
	if len(data) == 0 || len(data) > MaxImportFileBytes || !utf8.Valid(data) {
		return false
	}

	var envelope aegisEncryptedEnvelope
	if decodeSingleJSON(data, &envelope) != nil ||
		envelope.Version != 1 ||
		len(envelope.DB) == 0 ||
		len(envelope.Header.Slots) == 0 ||
		len(envelope.Header.Slots) > maxAegisPasswordSlots {
		return false
	}

	var encryptedDB string
	if json.Unmarshal(envelope.DB, &encryptedDB) != nil || encryptedDB == "" {
		return false
	}

	for _, rawSlot := range envelope.Header.Slots {
		var slot struct {
			Type int `json:"type"`
		}
		if decodeSingleJSON(rawSlot, &slot) == nil && slot.Type == 1 {
			return true
		}
	}
	return false
}
