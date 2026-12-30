package vaultcrypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	pendingRecoveryFormat  = "GEN2FA-PENDING-RECOVERY"
	pendingRecoveryVersion = 1
	maxPendingRecoverySize = 4 << 10
)

var ErrInvalidPendingRecovery = errors.New("pending recovery data is invalid")

type pendingRecoveryRecord struct {
	Format      string `json:"format"`
	Version     int    `json:"version"`
	VaultID     string `json:"vault_id"`
	VaultSHA256 []byte `json:"vault_sha256"`
	Nonce       []byte `json:"nonce"`
	Ciphertext  []byte `json:"ciphertext"`
}

// SealPendingRecovery encrypts the original recovery entropy for resumable
// vault creation. The master password must be the one used for this vault.
func SealPendingRecovery(serializedVault []byte, recoveryCode, masterPassword string) ([]byte, error) {
	e, err := parseEnvelope(serializedVault)
	if err != nil {
		return nil, err
	}

	recoveryRaw, err := decodeRecoveryCode(recoveryCode)
	if err != nil {
		return nil, ErrInvalidPendingRecovery
	}
	defer wipe(recoveryRaw)

	// Confirm that the supplied recovery code belongs to this envelope.
	payload, dek, err := OpenWithRecoveryCodeAndKey(serializedVault, recoveryCode)
	if err != nil {
		return nil, ErrInvalidPendingRecovery
	}
	wipe(payload)
	wipe(dek)

	passwordKey, err := pendingPasswordKey(e, masterPassword)
	if err != nil {
		return nil, err
	}
	defer wipe(passwordKey)

	pendingKey := derivePendingRecoveryKey(passwordKey, e.VaultID)
	defer wipe(pendingKey)

	gcm, err := newGCM(pendingKey)
	if err != nil {
		return nil, err
	}

	nonce, err := randomBytes(gcm.NonceSize())
	if err != nil {
		return nil, err
	}
	defer wipe(nonce)

	digest := sha256.Sum256(serializedVault)

	record := pendingRecoveryRecord{
		Format:      pendingRecoveryFormat,
		Version:     pendingRecoveryVersion,
		VaultID:     e.VaultID,
		VaultSHA256: append([]byte(nil), digest[:]...),
		Nonce:       append([]byte(nil), nonce...),
	}

	record.Ciphertext = gcm.Seal(
		nil,
		record.Nonce,
		recoveryRaw,
		pendingRecoveryAAD(record),
	)

	serialized, err := json.Marshal(record)
	if err != nil {
		return nil, fmt.Errorf("serialize pending recovery data: %w", err)
	}

	if len(serialized) == 0 || len(serialized) > maxPendingRecoverySize {
		wipe(serialized)
		return nil, ErrInvalidPendingRecovery
	}

	return serialized, nil
}

// OpenPendingRecovery restores and verifies the original recovery code.
func OpenPendingRecovery(serializedVault, pendingData []byte, masterPassword string) (string, error) {
	if len(pendingData) == 0 || len(pendingData) > maxPendingRecoverySize {
		return "", ErrInvalidPendingRecovery
	}

	decoder := json.NewDecoder(bytes.NewReader(pendingData))
	decoder.DisallowUnknownFields()

	var record pendingRecoveryRecord
	if err := decoder.Decode(&record); err != nil {
		return "", ErrInvalidPendingRecovery
	}

	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return "", ErrInvalidPendingRecovery
	}

	e, err := parseEnvelope(serializedVault)
	if err != nil {
		return "", ErrInvalidPendingRecovery
	}

	if record.Format != pendingRecoveryFormat ||
		record.Version != pendingRecoveryVersion ||
		record.VaultID != e.VaultID ||
		len(record.VaultSHA256) != sha256.Size ||
		len(record.Nonce) != nonceSize ||
		len(record.Ciphertext) != recoveryKeySize+16 {
		return "", ErrInvalidPendingRecovery
	}

	digest := sha256.Sum256(serializedVault)
	if !hmac.Equal(record.VaultSHA256, digest[:]) {
		return "", ErrInvalidPendingRecovery
	}

	passwordKey, err := pendingPasswordKey(e, masterPassword)
	if err != nil {
		return "", err
	}
	defer wipe(passwordKey)

	pendingKey := derivePendingRecoveryKey(passwordKey, e.VaultID)
	defer wipe(pendingKey)

	gcm, err := newGCM(pendingKey)
	if err != nil {
		return "", err
	}

	recoveryRaw, err := gcm.Open(
		nil,
		record.Nonce,
		record.Ciphertext,
		pendingRecoveryAAD(record),
	)
	if err != nil || len(recoveryRaw) != recoveryKeySize {
		wipe(recoveryRaw)
		return "", ErrInvalidPendingRecovery
	}
	defer wipe(recoveryRaw)

	recoveryCode := encodeRecoveryCode(recoveryRaw)

	// Verify that the recovered code really opens this exact vault.
	payload, dek, err := OpenWithRecoveryCodeAndKey(serializedVault, recoveryCode)
	if err != nil {
		return "", ErrInvalidPendingRecovery
	}
	wipe(payload)
	wipe(dek)

	return recoveryCode, nil
}

func pendingPasswordKey(e envelope, masterPassword string) ([]byte, error) {
	if err := validateUnlockPassword(masterPassword); err != nil {
		return nil, err
	}

	key := derivePasswordKey(masterPassword, e.PasswordSalt)

	gcm, err := newGCM(key)
	if err != nil {
		wipe(key)
		return nil, err
	}

	dek, err := gcm.Open(
		nil,
		e.PasswordNonce,
		e.PasswordWrappedKey,
		aad(e, "password-wrap"),
	)
	if err != nil || len(dek) != dataKeySize {
		wipe(key)
		wipe(dek)
		return nil, ErrUnlockFailed
	}

	wipe(dek)
	return key, nil
}

// Derive a separate key for pending recovery using a domain-separated
// HMAC-based extract-and-expand construction.
func derivePendingRecoveryKey(passwordKey []byte, vaultID string) []byte {
	extract := hmac.New(sha256.New, []byte("GEN2FA pending recovery salt v1"))
	_, _ = extract.Write(passwordKey)
	prk := extract.Sum(nil)
	defer wipe(prk)

	expand := hmac.New(sha256.New, prk)
	_, _ = expand.Write([]byte("GEN2FA pending recovery wrap key v1"))
	_, _ = expand.Write([]byte(vaultID))
	_, _ = expand.Write([]byte{1})

	result := expand.Sum(nil)
	defer wipe(result)

	return append([]byte(nil), result[:dataKeySize]...)
}

func pendingRecoveryAAD(record pendingRecoveryRecord) []byte {
	return []byte(fmt.Sprintf(
		"%s|%d|%s|%x",
		record.Format,
		record.Version,
		record.VaultID,
		record.VaultSHA256,
	))
}
