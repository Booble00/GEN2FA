// Package backupfile defines the portable GEN2FA encrypted-backup container.
// The container carries an already-encrypted vault envelope; it never receives
// or serializes plaintext account data, passwords, or recovery credentials.
package backupfile

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

const (
	FormatVersion uint16 = 1
	headerSize           = 8 + 2 + 8 + 8 + sha256.Size
	// Keep the complete backup container within vaultstore's 48 MiB file limit.
	MaxVaultBytes  = (48 << 20) - headerSize
	maxBackupBytes = headerSize + MaxVaultBytes
)

var (
	magic             = [8]byte{'G', '2', 'F', 'A', 'B', 'K', '0', '1'}
	ErrInvalidBackup  = errors.New("archivo de respaldo GEN2FA inválido o incompatible")
	ErrBackupTooLarge = errors.New("el archivo de respaldo GEN2FA supera el tamaño permitido")
)

// Metadata describes non-secret information stored in the backup header.
type Metadata struct {
	Version     uint16
	CreatedAt   time.Time
	PayloadSize int64
	Fingerprint string
	ArchiveSize int64
}

// Encode wraps an encrypted vault envelope in a versioned backup container.
// SHA-256 detects accidental file corruption; vault AES-GCM remains the
// cryptographic authenticity mechanism for the encrypted vault contents.
func Encode(envelope []byte, createdAt time.Time) ([]byte, Metadata, error) {
	var metadata Metadata
	if len(envelope) == 0 {
		return nil, metadata, ErrInvalidBackup
	}
	if len(envelope) > MaxVaultBytes {
		return nil, metadata, ErrBackupTooLarge
	}
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	createdAt = createdAt.UTC().Truncate(time.Second)
	if createdAt.Unix() < 0 {
		return nil, metadata, ErrInvalidBackup
	}

	archive := make([]byte, headerSize+len(envelope))
	copy(archive[:8], magic[:])
	binary.BigEndian.PutUint16(archive[8:10], FormatVersion)
	binary.BigEndian.PutUint64(archive[10:18], uint64(createdAt.Unix()))
	binary.BigEndian.PutUint64(archive[18:26], uint64(len(envelope)))
	digest := sha256.Sum256(envelope)
	copy(archive[26:58], digest[:])
	copy(archive[headerSize:], envelope)

	metadata = Metadata{
		Version:     FormatVersion,
		CreatedAt:   createdAt,
		PayloadSize: int64(len(envelope)),
		Fingerprint: hex.EncodeToString(digest[:]),
		ArchiveSize: int64(len(archive)),
	}
	return archive, metadata, nil
}

// Decode verifies the portable container and returns a copy of the encrypted
// vault envelope. Callers must still validate the vault envelope format before
// offering it for restoration.
func Decode(archive []byte) ([]byte, Metadata, error) {
	var metadata Metadata
	if len(archive) < headerSize {
		return nil, metadata, ErrInvalidBackup
	}
	if len(archive) > maxBackupBytes {
		return nil, metadata, ErrBackupTooLarge
	}
	if subtle.ConstantTimeCompare(archive[:8], magic[:]) != 1 {
		return nil, metadata, ErrInvalidBackup
	}
	version := binary.BigEndian.Uint16(archive[8:10])
	if version != FormatVersion {
		return nil, metadata, fmt.Errorf("%w: versión %d", ErrInvalidBackup, version)
	}
	unix := binary.BigEndian.Uint64(archive[10:18])
	if unix > uint64(^uint64(0)>>1) {
		return nil, metadata, ErrInvalidBackup
	}
	payloadSize := binary.BigEndian.Uint64(archive[18:26])
	if payloadSize == 0 || payloadSize > MaxVaultBytes || uint64(len(archive)-headerSize) != payloadSize {
		return nil, metadata, ErrInvalidBackup
	}
	payload := archive[headerSize:]
	digest := sha256.Sum256(payload)
	if subtle.ConstantTimeCompare(archive[26:58], digest[:]) != 1 {
		return nil, metadata, errors.New("la comprobación de integridad del respaldo no coincide")
	}

	copyOfPayload := append([]byte(nil), payload...)
	metadata = Metadata{
		Version:     version,
		CreatedAt:   time.Unix(int64(unix), 0).UTC(),
		PayloadSize: int64(payloadSize),
		Fingerprint: hex.EncodeToString(digest[:]),
		ArchiveSize: int64(len(archive)),
	}
	return copyOfPayload, metadata, nil
}
