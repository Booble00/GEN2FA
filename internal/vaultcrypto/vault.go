// Package vaultcrypto implements the versioned cryptographic container used by
// GEN2FA. It encrypts opaque vault payloads; application models and disk I/O
// deliberately live in other packages.
package vaultcrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	formatID      = "GEN2FA-VAULT"
	formatVersion = 1

	// Argon2id parameters follow the memory-constrained recommendation in
	// RFC 9106: 64 MiB, three passes and four lanes. Benchmark on target PCs
	// before considering any future parameter change.
	argonTime        uint32 = 3
	argonMemoryKiB   uint32 = 64 * 1024
	argonThreads     uint8  = 4
	argonKeyLength   uint32 = 32
	saltSize                = 16
	nonceSize               = 12 // AES-GCM standard nonce size.
	dataKeySize             = 32 // AES-256.
	recoveryKeySize         = 32 // 256 bits of random entropy.
	minPasswordRunes        = 12
	maxPasswordBytes        = 1024
	maxPayloadBytes         = 32 << 20 // 32 MiB.
	maxEnvelopeBytes        = 48 << 20 // enough for base64 expansion of a 32 MiB payload.
)

var (
	// ErrInvalidVault means the serialized container is malformed or uses an
	// unsupported format. It is intentionally distinct from an unlock error.
	ErrInvalidVault = errors.New("bóveda inválida o formato no compatible")
	// ErrUnlockFailed is deliberately generic: it does not reveal whether the
	// password/recovery key was wrong or authenticated data was modified.
	ErrUnlockFailed        = errors.New("no se pudo desbloquear la bóveda: credencial incorrecta o datos dañados")
	ErrInvalidRecoveryCode = errors.New("código de recuperación inválido")
	ErrPasswordTooShort    = errors.New("la contraseña maestra debe tener al menos 12 caracteres")
	ErrPasswordTooLong     = errors.New("la contraseña maestra supera el límite permitido")
	ErrEmptyPassword       = errors.New("la contraseña maestra no puede estar vacía")
	ErrInvalidPassword     = errors.New("la contraseña maestra no es UTF-8 válido")
	ErrPayloadTooLarge     = errors.New("el contenido de la bóveda supera el tamaño permitido")
)

type envelope struct {
	Format             string `json:"format"`
	Version            int    `json:"version"`
	VaultID            string `json:"vault_id"`
	KDF                string `json:"kdf"`
	KDFTime            uint32 `json:"kdf_time"`
	KDFMemoryKiB       uint32 `json:"kdf_memory_kib"`
	KDFThreads         uint8  `json:"kdf_threads"`
	PasswordSalt       []byte `json:"password_salt"`
	PasswordNonce      []byte `json:"password_nonce"`
	PasswordWrappedKey []byte `json:"password_wrapped_key"`
	RecoverySalt       []byte `json:"recovery_salt"`
	RecoveryNonce      []byte `json:"recovery_nonce"`
	RecoveryWrappedKey []byte `json:"recovery_wrapped_key"`
	DataNonce          []byte `json:"data_nonce"`
	Ciphertext         []byte `json:"ciphertext"`
}

var recoveryEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// Create encrypts payload using a random data-encryption key (DEK). The DEK is
// independently wrapped by the master password and by a one-time recovery
// code. The caller must display and ask the user to safely store the recovery
// code before treating the vault as fully provisioned.
//
// The returned byte slice is a JSON envelope, not plaintext. No disk I/O is
// performed by this package.
func Create(payload []byte, masterPassword string) (serializedVault []byte, recoveryCode string, err error) {
	if err = validateNewPassword(masterPassword); err != nil {
		return nil, "", err
	}
	if len(payload) > maxPayloadBytes {
		return nil, "", ErrPayloadTooLarge
	}

	vaultIDBytes := make([]byte, 16)
	if _, err = io.ReadFull(rand.Reader, vaultIDBytes); err != nil {
		return nil, "", fmt.Errorf("generar identificador de bóveda: %w", err)
	}
	dek := make([]byte, dataKeySize)
	if _, err = io.ReadFull(rand.Reader, dek); err != nil {
		return nil, "", fmt.Errorf("generar clave de datos: %w", err)
	}
	defer wipe(dek)

	passwordSalt, err := randomBytes(saltSize)
	if err != nil {
		return nil, "", err
	}
	recoverySalt, err := randomBytes(saltSize)
	if err != nil {
		return nil, "", err
	}
	passwordNonce, err := randomBytes(nonceSize)
	if err != nil {
		return nil, "", err
	}
	recoveryNonce, err := randomBytes(nonceSize)
	if err != nil {
		return nil, "", err
	}
	dataNonce, err := randomBytes(nonceSize)
	if err != nil {
		return nil, "", err
	}

	recoveryRaw, err := randomBytes(recoveryKeySize)
	if err != nil {
		return nil, "", err
	}
	defer wipe(recoveryRaw)
	recoveryCode = encodeRecoveryCode(recoveryRaw)

	vaultID := hex.EncodeToString(vaultIDBytes)
	base := envelope{
		Format:       formatID,
		Version:      formatVersion,
		VaultID:      vaultID,
		KDF:          "argon2id",
		KDFTime:      argonTime,
		KDFMemoryKiB: argonMemoryKiB,
		KDFThreads:   argonThreads,
		PasswordSalt: passwordSalt,
		RecoverySalt: recoverySalt,
	}

	passwordKey := derivePasswordKey(masterPassword, passwordSalt)
	defer wipe(passwordKey)
	recoveryKey := deriveRecoveryKey(recoveryRaw, recoverySalt)
	defer wipe(recoveryKey)

	passwordGCM, err := newGCM(passwordKey)
	if err != nil {
		return nil, "", err
	}
	recoveryGCM, err := newGCM(recoveryKey)
	if err != nil {
		return nil, "", err
	}
	dataGCM, err := newGCM(dek)
	if err != nil {
		return nil, "", err
	}

	base.PasswordNonce = passwordNonce
	base.PasswordWrappedKey = passwordGCM.Seal(nil, passwordNonce, dek, aad(base, "password-wrap"))
	base.RecoveryNonce = recoveryNonce
	base.RecoveryWrappedKey = recoveryGCM.Seal(nil, recoveryNonce, dek, aad(base, "recovery-wrap"))
	base.DataNonce = dataNonce
	base.Ciphertext = dataGCM.Seal(nil, dataNonce, payload, aad(base, "vault-data"))

	serializedVault, err = json.Marshal(base)
	if err != nil {
		return nil, "", fmt.Errorf("serializar bóveda: %w", err)
	}
	if len(serializedVault) > maxEnvelopeBytes {
		return nil, "", ErrPayloadTooLarge
	}
	return serializedVault, recoveryCode, nil
}

// OpenWithPassword authenticates the master password, unwraps the DEK and
// decrypts the payload. On authentication failure it returns ErrUnlockFailed.
// OpenWithPassword decrypts the payload using the master password.
// The unwrapped data key is discarded before returning to the caller.
func OpenWithPassword(serializedVault []byte, masterPassword string) ([]byte, error) {
	payload, dataKey, err := OpenWithPasswordAndKey(serializedVault, masterPassword)
	wipe(dataKey)
	return payload, err
}

// OpenWithPasswordAndKey authenticates the master password and returns both
// the plaintext payload and the unwrapped data-encryption key (DEK). Callers
// must keep the DEK in trusted backend memory only and wipe it on lock/shutdown.
func OpenWithPasswordAndKey(serializedVault []byte, masterPassword string) ([]byte, []byte, error) {
	if err := validateUnlockPassword(masterPassword); err != nil {
		return nil, nil, err
	}
	e, err := parseEnvelope(serializedVault)
	if err != nil {
		return nil, nil, err
	}
	key := derivePasswordKey(masterPassword, e.PasswordSalt)
	defer wipe(key)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, nil, ErrUnlockFailed
	}
	dek, err := gcm.Open(nil, e.PasswordNonce, e.PasswordWrappedKey, aad(e, "password-wrap"))
	if err != nil || len(dek) != dataKeySize {
		wipe(dek)
		return nil, nil, ErrUnlockFailed
	}
	payload, err := decryptPayload(e, dek)
	if err != nil {
		wipe(dek)
		return nil, nil, err
	}
	return payload, dek, nil
}

// OpenWithRecoveryCode decrypts the payload using the independent recovery code.
// The unwrapped data key is discarded before returning to the caller.
func OpenWithRecoveryCode(serializedVault []byte, recoveryCode string) ([]byte, error) {
	payload, dataKey, err := OpenWithRecoveryCodeAndKey(serializedVault, recoveryCode)
	wipe(dataKey)
	return payload, err
}

// OpenWithRecoveryCodeAndKey authenticates the recovery credential and returns
// the plaintext payload plus the unwrapped DEK. The caller must protect and
// wipe the returned key in the same way as the password-based variant.
func OpenWithRecoveryCodeAndKey(serializedVault []byte, recoveryCode string) ([]byte, []byte, error) {
	recoveryRaw, err := decodeRecoveryCode(recoveryCode)
	if err != nil {
		return nil, nil, err
	}
	defer wipe(recoveryRaw)

	e, err := parseEnvelope(serializedVault)
	if err != nil {
		return nil, nil, err
	}
	key := deriveRecoveryKey(recoveryRaw, e.RecoverySalt)
	defer wipe(key)
	gcm, err := newGCM(key)
	if err != nil {
		return nil, nil, ErrUnlockFailed
	}
	dek, err := gcm.Open(nil, e.RecoveryNonce, e.RecoveryWrappedKey, aad(e, "recovery-wrap"))
	if err != nil || len(dek) != dataKeySize {
		wipe(dek)
		return nil, nil, ErrUnlockFailed
	}
	payload, err := decryptPayload(e, dek)
	if err != nil {
		wipe(dek)
		return nil, nil, err
	}
	return payload, dek, nil
}

// EncryptPayloadWithKey encrypts an updated plaintext payload with the existing
// vault DEK. It preserves the password and recovery wrappers, salts, vault ID,
// and KDF parameters. A fresh AES-GCM nonce is generated for every update.
// The caller must obtain dataKey from a successful Open*AndKey operation.
func EncryptPayloadWithKey(serializedVault, dataKey, payload []byte) ([]byte, error) {
	if len(dataKey) != dataKeySize {
		return nil, ErrUnlockFailed
	}
	if len(payload) > maxPayloadBytes {
		return nil, ErrPayloadTooLarge
	}
	e, err := parseEnvelope(serializedVault)
	if err != nil {
		return nil, err
	}
	gcm, err := newGCM(dataKey)
	if err != nil {
		return nil, ErrUnlockFailed
	}
	nonce, err := randomBytes(nonceSize)
	if err != nil {
		return nil, err
	}
	e.DataNonce = nonce
	e.Ciphertext = gcm.Seal(nil, nonce, payload, aad(e, "vault-data"))
	serialized, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("serializar b\u00f3veda actualizada: %w", err)
	}
	if len(serialized) > maxEnvelopeBytes {
		return nil, ErrPayloadTooLarge
	}
	return serialized, nil
}

// ChangeMasterPassword replaces only the password-wrapped copy of the DEK.
// The encrypted payload and recovery mechanism remain unchanged. The caller
// must persist the returned envelope atomically after this function succeeds.
func ChangeMasterPassword(serializedVault []byte, currentPassword, newPassword string) ([]byte, error) {
	if err := validateUnlockPassword(currentPassword); err != nil {
		return nil, err
	}
	if err := validateNewPassword(newPassword); err != nil {
		return nil, err
	}
	e, err := parseEnvelope(serializedVault)
	if err != nil {
		return nil, err
	}

	oldKey := derivePasswordKey(currentPassword, e.PasswordSalt)
	defer wipe(oldKey)
	oldGCM, err := newGCM(oldKey)
	if err != nil {
		return nil, ErrUnlockFailed
	}
	dek, err := oldGCM.Open(nil, e.PasswordNonce, e.PasswordWrappedKey, aad(e, "password-wrap"))
	if err != nil || len(dek) != dataKeySize {
		wipe(dek)
		return nil, ErrUnlockFailed
	}
	defer wipe(dek)

	newSalt, err := randomBytes(saltSize)
	if err != nil {
		return nil, err
	}
	newNonce, err := randomBytes(nonceSize)
	if err != nil {
		return nil, err
	}
	newKey := derivePasswordKey(newPassword, newSalt)
	defer wipe(newKey)
	newGCM, err := newGCM(newKey)
	if err != nil {
		return nil, err
	}

	e.PasswordSalt = newSalt
	e.PasswordNonce = newNonce
	e.PasswordWrappedKey = newGCM.Seal(nil, newNonce, dek, aad(e, "password-wrap"))
	updated, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("serializar cambio de contraseña: %w", err)
	}
	return updated, nil
}

func decryptPayload(e envelope, dek []byte) ([]byte, error) {
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, ErrUnlockFailed
	}
	plaintext, err := gcm.Open(nil, e.DataNonce, e.Ciphertext, aad(e, "vault-data"))
	if err != nil {
		return nil, ErrUnlockFailed
	}
	return plaintext, nil
}

func parseEnvelope(data []byte) (envelope, error) {
	var e envelope
	if len(data) == 0 || len(data) > maxEnvelopeBytes {
		return e, ErrInvalidVault
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&e); err != nil {
		return envelope{}, ErrInvalidVault
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return envelope{}, ErrInvalidVault
	}
	if err := validateEnvelope(e); err != nil {
		return envelope{}, err
	}
	return e, nil
}

func validateEnvelope(e envelope) error {
	id, err := hex.DecodeString(e.VaultID)
	if err != nil || len(id) != 16 || e.Format != formatID || e.Version != formatVersion {
		return ErrInvalidVault
	}
	// Never trust KDF parameters from an untrusted file: fixed, bounded values
	// prevent malicious files from requesting excessive memory or CPU time.
	if e.KDF != "argon2id" || e.KDFTime != argonTime || e.KDFMemoryKiB != argonMemoryKiB || e.KDFThreads != argonThreads {
		return ErrInvalidVault
	}
	if len(e.PasswordSalt) != saltSize || len(e.RecoverySalt) != saltSize ||
		len(e.PasswordNonce) != nonceSize || len(e.RecoveryNonce) != nonceSize || len(e.DataNonce) != nonceSize ||
		len(e.PasswordWrappedKey) != dataKeySize+16 || len(e.RecoveryWrappedKey) != dataKeySize+16 ||
		len(e.Ciphertext) < 16 || len(e.Ciphertext) > maxPayloadBytes+16 {
		return ErrInvalidVault
	}
	return nil
}

func validateNewPassword(password string) error {
	if err := validateUnlockPassword(password); err != nil {
		return err
	}
	if utf8.RuneCountInString(password) < minPasswordRunes {
		return ErrPasswordTooShort
	}
	return nil
}

func validateUnlockPassword(password string) error {
	if !utf8.ValidString(password) {
		return ErrInvalidPassword
	}
	if len(password) == 0 {
		return ErrEmptyPassword
	}
	if len(password) > maxPasswordBytes {
		return ErrPasswordTooLong
	}
	return nil
}

func derivePasswordKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyLength)
}

// deriveRecoveryKey is HKDF-SHA-256 (RFC 5869), implemented with HMAC to keep
// the dependency surface small. Recovery input already has 256 random bits.
func deriveRecoveryKey(secret, salt []byte) []byte {
	extract := hmac.New(sha256.New, salt)
	_, _ = extract.Write(secret)
	prk := extract.Sum(nil)
	defer wipe(prk)

	expand := hmac.New(sha256.New, prk)
	_, _ = expand.Write([]byte("GEN2FA recovery wrap key v1"))
	_, _ = expand.Write([]byte{1})
	return expand.Sum(nil)[:dataKeySize]
}

func encodeRecoveryCode(raw []byte) string {
	body := recoveryEncoding.EncodeToString(raw)
	check := sha256.Sum256(append([]byte("GEN2FA recovery code v1"), raw...))
	checksum := recoveryEncoding.EncodeToString(check[:2])
	combined := body + checksum
	groups := make([]string, 0, len(combined)/4)
	for i := 0; i < len(combined); i += 4 {
		groups = append(groups, combined[i:i+4])
	}
	return strings.Join(groups, "-")
}

func decodeRecoveryCode(code string) ([]byte, error) {
	var compact strings.Builder
	compact.Grow(56)
	for _, r := range strings.ToUpper(code) {
		if r == '-' || r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			continue
		}
		compact.WriteRune(r)
	}
	value := compact.String()
	if len(value) != 56 {
		return nil, ErrInvalidRecoveryCode
	}
	raw, err := recoveryEncoding.DecodeString(value[:52])
	if err != nil || len(raw) != recoveryKeySize {
		return nil, ErrInvalidRecoveryCode
	}
	providedCheck, err := recoveryEncoding.DecodeString(value[52:])
	if err != nil || len(providedCheck) != 2 {
		wipe(raw)
		return nil, ErrInvalidRecoveryCode
	}
	check := sha256.Sum256(append([]byte("GEN2FA recovery code v1"), raw...))
	if !hmac.Equal(providedCheck, check[:2]) {
		wipe(raw)
		return nil, ErrInvalidRecoveryCode
	}
	return raw, nil
}

func aad(e envelope, purpose string) []byte {
	return []byte(fmt.Sprintf("%s|%d|%s|%s", e.Format, e.Version, e.VaultID, purpose))
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("generar datos aleatorios: %w", err)
	}
	return b, nil
}

// wipe is best-effort only. Go does not guarantee that all copies of a value
// are removed from memory or that compiler/runtime copies can be erased.
func wipe(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
