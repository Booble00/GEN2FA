package migration

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"gen2fa.local/desktop/internal/otp"
)

var googleBase32NoPadding = base32.StdEncoding.WithPadding(base32.NoPadding)

const (
	// A Google migration QR contains at most 64 OTP accounts.
	maxGoogleExportAccountsPerQR = maxGoogleAccounts

	// Keep the total export within the number of shards accepted by the
	// existing Google migration importer.
	maxGoogleExportAccounts = maxGoogleExportAccountsPerQR * maxGoogleBatchSize

	// Google Authenticator migration currently represents TOTP with a
	// fixed 30-second period. The protobuf format has no period field.
	googleMigrationTOTPPeriod = uint64(30)
)

// EncodeGoogleMigration encodes OTP accounts as one or more raw Google
// Authenticator migration protobuf payloads.
//
// Each returned byte slice represents one QR shard. To create a migration
// URI, the caller must Base64-encode the payload and place it in the
// "data" query parameter of:
//
//     otpauth-migration://offline?data=
//
// Returned payloads contain plaintext OTP seed bytes. They are sensitive:
// callers must keep them inside the Go backend and wipe them as soon as
// they have been converted into the required QR images.
//
// Each shard contains at most 64 accounts. Multi-shard exports share one
// cryptographically random batch ID and carry their own zero-based index.
func EncodeGoogleMigration(accounts []otp.Account) ([][]byte, error) {
	if len(accounts) == 0 {
		return nil, fmt.Errorf(
			"%w: no accounts selected for export",
			ErrInvalidGoogleMigration,
		)
	}

	if len(accounts) > maxGoogleExportAccounts {
		return nil, fmt.Errorf(
			"%w: export exceeds the maximum of %d accounts",
			ErrUnsupportedGoogle,
			maxGoogleExportAccounts,
		)
	}

	batchCount := (len(accounts) + maxGoogleExportAccountsPerQR - 1) /
		maxGoogleExportAccountsPerQR

	if batchCount < 1 || batchCount > maxGoogleBatchSize {
		return nil, fmt.Errorf(
			"%w: unsupported number of migration QR shards",
			ErrUnsupportedGoogle,
		)
	}

	batchID, err := newGoogleBatchID()
	if err != nil {
		return nil, fmt.Errorf("migration: generate Google batch ID: %w", err)
	}

	payloads := make([][]byte, 0, batchCount)

	for batchIndex := 0; batchIndex < batchCount; batchIndex++ {
		start := batchIndex * maxGoogleExportAccountsPerQR
		end := start + maxGoogleExportAccountsPerQR

		if end > len(accounts) {
			end = len(accounts)
		}

		payload, encodeErr := encodeGoogleMigrationShard(
			accounts[start:end],
			int32(batchCount),
			int32(batchIndex),
			batchID,
		)
		if encodeErr != nil {
			wipeGoogleMigrationPayloads(payloads)
			return nil, encodeErr
		}

		payloads = append(payloads, payload)
	}

	return payloads, nil
}

// encodeGoogleMigrationShard encodes one migration protobuf message.
// It is intentionally deterministic when its batch metadata is supplied,
// which makes the binary format straightforward to test.
func encodeGoogleMigrationShard(
	accounts []otp.Account,
	batchSize int32,
	batchIndex int32,
	batchID int32,
) ([]byte, error) {
	if len(accounts) == 0 || len(accounts) > maxGoogleExportAccountsPerQR {
		return nil, fmt.Errorf(
			"%w: invalid number of accounts in migration shard",
			ErrInvalidGoogleMigration,
		)
	}

	if batchSize < 1 ||
		batchSize > maxGoogleBatchSize ||
		batchIndex < 0 ||
		batchIndex >= batchSize ||
		batchID <= 0 {
		return nil, fmt.Errorf(
			"%w: invalid migration shard metadata",
			ErrInvalidGoogleMigration,
		)
	}

	payload := make([]byte, 0, 1024)

	for _, account := range accounts {
		accountMessage, err := encodeGoogleOTPParameters(account)
		if err != nil {
			wipe(payload)
			return nil, err
		}

		payload = appendGoogleBytesField(payload, 1, accountMessage)

		// The nested message contains a plaintext seed. The payload now
		// owns its own copy, so clear the temporary nested buffer.
		wipe(accountMessage)

		if len(payload) > maxGooglePayloadBytes {
			wipe(payload)
			return nil, fmt.Errorf(
				"%w: migration shard exceeds the payload size limit",
				ErrUnsupportedGoogle,
			)
		}
	}

	// MigrationPayload.version = 1.
	payload = appendGoogleVarintField(payload, 2, 1)

	// MigrationPayload.batch_size.
	payload = appendGoogleVarintField(payload, 3, uint64(batchSize))

	// MigrationPayload.batch_index.
	payload = appendGoogleVarintField(payload, 4, uint64(batchIndex))

	// MigrationPayload.batch_id.
	payload = appendGoogleVarintField(payload, 5, uint64(batchID))

	if len(payload) == 0 || len(payload) > maxGooglePayloadBytes {
		wipe(payload)
		return nil, fmt.Errorf(
			"%w: migration payload exceeds the supported size",
			ErrUnsupportedGoogle,
		)
	}

	return payload, nil
}

// encodeGoogleOTPParameters converts one validated OTP account into the
// Google Authenticator OtpParameters protobuf message.
func encodeGoogleOTPParameters(account otp.Account) ([]byte, error) {
	issuer := strings.TrimSpace(account.Issuer)
	accountName := strings.TrimSpace(account.Account)

	if !utf8.ValidString(issuer) ||
		!utf8.ValidString(accountName) {
		return nil, fmt.Errorf(
			"%w: account metadata is not valid UTF-8",
			ErrInvalidGoogleMigration,
		)
	}

	if accountName == "" ||
		hasControl(issuer) ||
		hasControl(accountName) {
		return nil, fmt.Errorf(
			"%w: account name or issuer is invalid",
			ErrInvalidGoogleMigration,
		)
	}

	if len(issuer) > maxGoogleTextBytes ||
		len(accountName) > maxGoogleTextBytes {
		return nil, fmt.Errorf(
			"%w: account metadata exceeds the supported size",
			ErrUnsupportedGoogle,
		)
	}

	// The current importer interprets the first colon as an issuer
	// separator when the issuer protobuf field is empty. Reject this
	// ambiguous case instead of silently changing the account identity.
	if issuer == "" && strings.Contains(accountName, ":") {
		return nil, fmt.Errorf(
			"%w: account names containing ':' require an issuer",
			ErrUnsupportedGoogle,
		)
	}

	name := accountName
	if issuer != "" {
		name = issuer + ":" + accountName
	}

	if len(name) > maxGoogleTextBytes {
		return nil, fmt.Errorf(
			"%w: combined account label exceeds the supported size",
			ErrUnsupportedGoogle,
		)
	}

	normalizedSecret, err := otp.NormalizeSecret(account.Secret)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: invalid OTP seed",
			ErrInvalidGoogleMigration,
		)
	}

	secretBytes, err := googleBase32NoPadding.DecodeString(normalizedSecret)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: invalid normalized OTP seed",
			ErrInvalidGoogleMigration,
		)
	}
	defer wipe(secretBytes)

	options, err := otp.NormalizeOptions(otp.Options{
		Algorithm: account.Algorithm,
		Digits:    account.Digits,
		Period:    account.Period,
	})
	if err != nil {
		return nil, fmt.Errorf(
			"%w: unsupported OTP options",
			ErrUnsupportedGoogle,
		)
	}

	var algorithmValue uint64

	switch options.Algorithm {
	case otp.SHA1:
		algorithmValue = 1
	case otp.SHA256:
		algorithmValue = 2
	case otp.SHA512:
		algorithmValue = 3
	default:
		return nil, fmt.Errorf(
			"%w: unsupported hash algorithm",
			ErrUnsupportedGoogle,
		)
	}

	var digitsValue uint64

	switch options.Digits {
	case 6:
		digitsValue = 1
	case 8:
		digitsValue = 2
	default:
		return nil, fmt.Errorf(
			"%w: unsupported number of OTP digits",
			ErrUnsupportedGoogle,
		)
	}

	var kindValue uint64

	switch account.Kind {
	case otp.TOTP:
		kindValue = 2

		// Google migration does not carry a TOTP period field.
		// The existing importer assigns 30 seconds.
		if options.Period != googleMigrationTOTPPeriod {
			return nil, fmt.Errorf(
				"%w: Google migration cannot preserve a TOTP period other than 30 seconds",
				ErrUnsupportedGoogle,
			)
		}

	case otp.HOTP:
		kindValue = 1

		// The existing importer rejects counters above MaxInt64.
		if account.Counter > uint64(1<<63-1) {
			return nil, fmt.Errorf(
				"%w: HOTP counter exceeds the supported Google range",
				ErrUnsupportedGoogle,
			)
		}

	default:
		return nil, fmt.Errorf(
			"%w: unsupported OTP account type",
			ErrUnsupportedGoogle,
		)
	}

	message := make([]byte, 0, len(secretBytes)+len(name)+len(issuer)+64)

	// OtpParameters.secret.
	message = appendGoogleBytesField(message, 1, secretBytes)

	// OtpParameters.name.
	message = appendGoogleBytesField(message, 2, []byte(name))

	// OtpParameters.issuer is optional.
	if issuer != "" {
		message = appendGoogleBytesField(message, 3, []byte(issuer))
	}

	// OtpParameters.algorithm.
	message = appendGoogleVarintField(message, 4, algorithmValue)

	// OtpParameters.digits.
	message = appendGoogleVarintField(message, 5, digitsValue)

	// OtpParameters.type.
	message = appendGoogleVarintField(message, 6, kindValue)

	// OtpParameters.counter is relevant to HOTP.
	if account.Kind == otp.HOTP {
		message = appendGoogleVarintField(message, 7, account.Counter)
	}

	if len(message) > maxGooglePayloadBytes {
		wipe(message)
		return nil, fmt.Errorf(
			"%w: account protobuf message is too large",
			ErrUnsupportedGoogle,
		)
	}

	return message, nil
}

// newGoogleBatchID creates a positive, cryptographically random int32
// suitable for the Google migration batch_id field.
func newGoogleBatchID() (int32, error) {
	return newGoogleBatchIDFrom(rand.Reader)
}

// newGoogleBatchIDFrom is separated from the system random source so
// entropy failures can be tested without replacing global state.
func newGoogleBatchIDFrom(reader io.Reader) (int32, error) {
	if reader == nil {
		return 0, fmt.Errorf("migration: random source is unavailable")
	}

	var raw [4]byte

	if _, err := io.ReadFull(reader, raw[:]); err != nil {
		return 0, fmt.Errorf("migration: read random batch ID: %w", err)
	}

	// Keep the sign bit clear because the importer validates batch IDs
	// against the positive int32 range.
	value := binary.BigEndian.Uint32(raw[:]) & uint32(maxGoogleInt32)

	// Zero is valid protobuf data but is not useful as a generated batch
	// identifier. Replace it with a non-zero value.
	if value == 0 {
		value = 1
	}

	return int32(value), nil
}

// appendGoogleVarintField appends a protobuf wire-type-0 field.
func appendGoogleVarintField(dst []byte, field int, value uint64) []byte {
	dst = appendGoogleVarint(dst, uint64(field<<3))
	return appendGoogleVarint(dst, value)
}

// appendGoogleBytesField appends a protobuf wire-type-2 field.
func appendGoogleBytesField(dst []byte, field int, value []byte) []byte {
	dst = appendGoogleVarint(dst, uint64(field<<3|2))
	dst = appendGoogleVarint(dst, uint64(len(value)))
	return append(dst, value...)
}

// appendGoogleVarint appends an unsigned protobuf varint.
func appendGoogleVarint(dst []byte, value uint64) []byte {
	for value >= 0x80 {
		dst = append(dst, byte(value)|0x80)
		value >>= 7
	}

	return append(dst, byte(value))
}

// wipeGoogleMigrationPayloads clears all payloads returned by
// EncodeGoogleMigration. Callers should use this after QR generation.
func wipeGoogleMigrationPayloads(payloads [][]byte) {
	for i := range payloads {
		wipe(payloads[i])
	}
}
