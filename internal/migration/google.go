// Package migration decodes authenticator export formats into validated OTP
// accounts. Seeds returned by this package must remain inside the Go backend.
package migration

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"gen2fa.local/desktop/internal/otp"
)

const (
	maxGooglePayloadBytes = 256 << 10
	maxGoogleAccounts     = 64
	maxGoogleBatchSize    = 128
	maxGoogleTextBytes    = 512
	maxGoogleInt32        = uint64(1<<31 - 1)
)

var (
	ErrInvalidGoogleMigration = errors.New("migration: invalid Google Authenticator migration data")
	ErrUnsupportedGoogle      = errors.New("migration: unsupported Google Authenticator export feature")
)

// GoogleBatch identifies one QR shard in a Google Authenticator export.
// Digest is used only inside the Go backend to detect conflicting shard data.
type GoogleBatch struct {
	ID     int32
	Size   int32
	Index  int32
	Digest [32]byte
}

// GoogleMigration contains the accounts in one migration QR and its shard
// metadata. Account.Secret is sensitive and must never cross the backend.
type GoogleMigration struct {
	Accounts []otp.Account
	Batch    GoogleBatch
}

// ParseGoogleMigrationURI decodes otpauth-migration://offline?data=... URLs.
// It supports the protobuf field layout used by Google Authenticator exports.
func ParseGoogleMigrationURI(raw string) (GoogleMigration, error) {
	var result GoogleMigration
	if len(raw) > maxGooglePayloadBytes*2 {
		return result, fmt.Errorf("%w: URI exceeds size limit", ErrInvalidGoogleMigration)
	}

	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !strings.EqualFold(u.Scheme, "otpauth-migration") || !strings.EqualFold(u.Host, "offline") || u.User != nil || u.Path != "" || u.Fragment != "" {
		return result, fmt.Errorf("%w: invalid migration URI", ErrInvalidGoogleMigration)
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(query["data"]) != 1 {
		return result, fmt.Errorf("%w: missing or repeated data parameter", ErrInvalidGoogleMigration)
	}
	// Restore '+' before trimming: a trailing Base64 '+' is decoded by
	// ParseQuery as a space and would otherwise be lost by TrimSpace.
	encoded := strings.ReplaceAll(query.Get("data"), " ", "+")
	encoded = strings.TrimSpace(encoded)
	if encoded == "" || len(encoded) > maxGooglePayloadBytes*2 {
		return result, fmt.Errorf("%w: empty or oversized payload", ErrInvalidGoogleMigration)
	}

	var payload []byte
	for _, decoder := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		candidate, decodeErr := decoder.DecodeString(encoded)
		if decodeErr == nil {
			payload = candidate
			break
		}
	}
	if len(payload) == 0 || len(payload) > maxGooglePayloadBytes {
		wipe(payload)
		return result, fmt.Errorf("%w: invalid Base64 payload", ErrInvalidGoogleMigration)
	}
	defer wipe(payload)

	parsed, err := parseGooglePayload(payload)
	if err != nil {
		return result, err
	}
	parsed.Batch.Digest = sha256.Sum256(payload)
	return parsed, nil
}

func parseGooglePayload(data []byte) (GoogleMigration, error) {
	var result GoogleMigration
	fail := func(err error) (GoogleMigration, error) {
		for i := range result.Accounts {
			result.Accounts[i].Secret = ""
		}
		return GoogleMigration{}, err
	}
	var version int32
	var hasVersion, hasBatchSize, hasBatchIndex, hasBatchID bool
	seen := make(map[int]bool, 4)
	offset := 0

	for offset < len(data) {
		tag, err := readVarint(data, &offset)
		if err != nil || tag == 0 {
			return fail(fmt.Errorf("%w: malformed protobuf field tag", ErrInvalidGoogleMigration))
		}
		field, wire := int(tag>>3), int(tag&7)
		if field <= 0 || field > (1<<29)-1 || wire > 5 || wire == 3 || wire == 4 {
			return fail(fmt.Errorf("%w: invalid protobuf field", ErrInvalidGoogleMigration))
		}

		switch field {
		case 1: // repeated OtpParameters
			if wire != 2 {
				return fail(fmt.Errorf("%w: invalid account field", ErrInvalidGoogleMigration))
			}
			message, readErr := readBytes(data, &offset, maxGooglePayloadBytes)
			if readErr != nil {
				return fail(fmt.Errorf("%w: truncated account data", ErrInvalidGoogleMigration))
			}
			if len(result.Accounts) >= maxGoogleAccounts {
				return fail(fmt.Errorf("%w: export contains too many accounts", ErrUnsupportedGoogle))
			}
			account, parseErr := parseGoogleOTPParameters(message)
			if parseErr != nil {
				return fail(parseErr)
			}
			result.Accounts = append(result.Accounts, account)

		case 2, 3, 4, 5:
			if wire != 0 || seen[field] {
				return fail(fmt.Errorf("%w: repeated or malformed batch metadata", ErrInvalidGoogleMigration))
			}
			seen[field] = true
			value, readErr := readVarint(data, &offset)
			if readErr != nil {
				return fail(fmt.Errorf("%w: truncated batch metadata", ErrInvalidGoogleMigration))
			}
			if value > maxGoogleInt32 {
				return fail(fmt.Errorf("%w: batch metadata exceeds supported range", ErrInvalidGoogleMigration))
			}
			intValue := int32(value)
			switch field {
			case 2:
				version, hasVersion = intValue, true
			case 3:
				result.Batch.Size, hasBatchSize = intValue, true
			case 4:
				result.Batch.Index, hasBatchIndex = intValue, true
			case 5:
				result.Batch.ID, hasBatchID = intValue, true
			}

		default:
			if err := skipValue(data, &offset, wire); err != nil {
				return fail(fmt.Errorf("%w: malformed unknown protobuf field", ErrInvalidGoogleMigration))
			}
		}
	}

	if !hasVersion || version != 1 {
		return fail(fmt.Errorf("%w: export version is not supported", ErrUnsupportedGoogle))
	}
	if !hasBatchSize && !hasBatchIndex {
		// Some compatible single-QR exporters omit shard metadata entirely.
		result.Batch.Size = 1
		result.Batch.Index = 0
	} else if !hasBatchSize || !hasBatchIndex {
		return fail(fmt.Errorf("%w: incomplete batch metadata", ErrInvalidGoogleMigration))
	}
	if result.Batch.Size < 1 || result.Batch.Size > maxGoogleBatchSize || result.Batch.Index < 0 || result.Batch.Index >= result.Batch.Size {
		return fail(fmt.Errorf("%w: invalid batch index or size", ErrInvalidGoogleMigration))
	}
	if result.Batch.Size > 1 && !hasBatchID {
		return fail(fmt.Errorf("%w: multi-part export has no batch identifier", ErrInvalidGoogleMigration))
	}
	if len(result.Accounts) == 0 {
		return fail(fmt.Errorf("%w: export contains no accounts", ErrInvalidGoogleMigration))
	}
	return result, nil
}

func parseGoogleOTPParameters(data []byte) (otp.Account, error) {
	var result otp.Account
	var secret []byte
	var name, issuer string
	var algorithm, digits, kind int32
	var counter uint64
	seen := make(map[int]bool, 7)
	offset := 0

	for offset < len(data) {
		tag, err := readVarint(data, &offset)
		if err != nil || tag == 0 {
			return result, fmt.Errorf("%w: malformed account protobuf", ErrInvalidGoogleMigration)
		}
		field, wire := int(tag>>3), int(tag&7)
		if field <= 0 || field > (1<<29)-1 || wire > 5 || wire == 3 || wire == 4 {
			return result, fmt.Errorf("%w: invalid account protobuf field", ErrInvalidGoogleMigration)
		}
		if field >= 1 && field <= 7 && seen[field] {
			return result, fmt.Errorf("%w: repeated account field", ErrInvalidGoogleMigration)
		}
		if field >= 1 && field <= 7 {
			seen[field] = true
		}

		switch field {
		case 1, 2, 3:
			if wire != 2 {
				return result, fmt.Errorf("%w: invalid account text or secret field", ErrInvalidGoogleMigration)
			}
			value, readErr := readBytes(data, &offset, maxGoogleTextBytes)
			if readErr != nil {
				return result, fmt.Errorf("%w: truncated account field", ErrInvalidGoogleMigration)
			}
			switch field {
			case 1:
				secret = value
			case 2:
				if !utf8.Valid(value) {
					return result, fmt.Errorf("%w: account name is not valid UTF-8", ErrInvalidGoogleMigration)
				}
				name = string(value)
			case 3:
				if !utf8.Valid(value) {
					return result, fmt.Errorf("%w: issuer is not valid UTF-8", ErrInvalidGoogleMigration)
				}
				issuer = string(value)
			}

		case 4, 5, 6, 7:
			if wire != 0 {
				return result, fmt.Errorf("%w: invalid account parameter wire type", ErrInvalidGoogleMigration)
			}
			value, readErr := readVarint(data, &offset)
			if readErr != nil {
				return result, fmt.Errorf("%w: truncated account parameter", ErrInvalidGoogleMigration)
			}
			if field >= 4 && field <= 6 && value > maxGoogleInt32 {
				return result, fmt.Errorf("%w: account parameter exceeds supported range", ErrInvalidGoogleMigration)
			}
			switch field {
			case 4:
				algorithm = int32(value)
			case 5:
				digits = int32(value)
			case 6:
				kind = int32(value)
			case 7:
				if value > math.MaxInt64 {
					return result, fmt.Errorf("%w: HOTP counter exceeds supported range", ErrInvalidGoogleMigration)
				}
				counter = value
			}

		default:
			if err := skipValue(data, &offset, wire); err != nil {
				return result, fmt.Errorf("%w: malformed unknown account field", ErrInvalidGoogleMigration)
			}
		}
	}

	if len(secret) == 0 || strings.TrimSpace(name) == "" || hasControl(name) || hasControl(issuer) {
		return result, fmt.Errorf("%w: missing or invalid account name or secret", ErrInvalidGoogleMigration)
	}
	if len(name) > maxGoogleTextBytes || len(issuer) > maxGoogleTextBytes {
		return result, fmt.Errorf("%w: account metadata is too long", ErrInvalidGoogleMigration)
	}

	var algorithmValue otp.Algorithm
	switch algorithm {
	case 0, 1:
		algorithmValue = otp.SHA1
	case 2:
		algorithmValue = otp.SHA256
	case 3:
		algorithmValue = otp.SHA512
	case 4:
		return result, fmt.Errorf("%w: MD5 algorithm is not supported", ErrUnsupportedGoogle)
	default:
		return result, fmt.Errorf("%w: unknown hash algorithm", ErrUnsupportedGoogle)
	}

	digitCount := otp.DefaultDigits
	switch digits {
	case 0, 1:
		digitCount = 6
	case 2:
		digitCount = 8
	default:
		return result, fmt.Errorf("%w: unsupported number of digits", ErrUnsupportedGoogle)
	}

	var otpKind otp.Kind
	switch kind {
	case 1:
		otpKind = otp.HOTP
	case 2:
		otpKind = otp.TOTP
	case 0:
		return result, fmt.Errorf("%w: account type is unspecified", ErrUnsupportedGoogle)
	default:
		return result, fmt.Errorf("%w: unknown account type", ErrUnsupportedGoogle)
	}

	issuer, accountName := splitGoogleName(name, strings.TrimSpace(issuer))
	if strings.TrimSpace(accountName) == "" {
		return result, fmt.Errorf("%w: empty account label", ErrInvalidGoogleMigration)
	}
	secretText := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
	normalizedSecret, err := otp.NormalizeSecret(secretText)
	if err != nil {
		return result, fmt.Errorf("%w: OTP secret length or encoding is invalid", ErrInvalidGoogleMigration)
	}
	options, err := otp.NormalizeOptions(otp.Options{Algorithm: algorithmValue, Digits: digitCount, Period: otp.DefaultPeriod})
	if err != nil {
		return result, fmt.Errorf("%w: unsupported OTP parameters", ErrUnsupportedGoogle)
	}

	return otp.Account{
		Kind: otpKind, Issuer: issuer, Account: accountName, Secret: normalizedSecret,
		Algorithm: options.Algorithm, Digits: options.Digits, Period: options.Period,
		Counter: counter,
	}, nil
}

func splitGoogleName(name, issuer string) (string, string) {
	name = strings.TrimSpace(name)
	issuer = strings.TrimSpace(issuer)
	if issuer != "" {
		prefix := issuer + ":"
		if len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix) {
			name = strings.TrimSpace(name[len(prefix):])
		}
		return issuer, name
	}
	prefix, accountName, found := strings.Cut(name, ":")
	if found && strings.TrimSpace(prefix) != "" && strings.TrimSpace(accountName) != "" {
		return strings.TrimSpace(prefix), strings.TrimSpace(accountName)
	}
	return "", name
}

func hasControl(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func readVarint(data []byte, offset *int) (uint64, error) {
	var value uint64
	for index := 0; index < 10; index++ {
		if *offset >= len(data) {
			return 0, errors.New("truncated varint")
		}
		b := data[*offset]
		(*offset)++
		if index == 9 && b > 1 {
			return 0, errors.New("varint overflow")
		}
		value |= uint64(b&0x7f) << (7 * index)
		if b < 0x80 {
			return value, nil
		}
	}
	return 0, errors.New("varint overflow")
}

func readBytes(data []byte, offset *int, max int) ([]byte, error) {
	length, err := readVarint(data, offset)
	if err != nil || length > uint64(max) || length > uint64(len(data)-*offset) {
		return nil, errors.New("invalid length-delimited field")
	}
	start := *offset
	*offset += int(length)
	return data[start:*offset], nil
}

func skipValue(data []byte, offset *int, wire int) error {
	switch wire {
	case 0:
		_, err := readVarint(data, offset)
		return err
	case 1:
		if len(data)-*offset < 8 {
			return errors.New("truncated fixed64")
		}
		*offset += 8
		return nil
	case 2:
		_, err := readBytes(data, offset, maxGooglePayloadBytes)
		return err
	case 5:
		if len(data)-*offset < 4 {
			return errors.New("truncated fixed32")
		}
		*offset += 4
		return nil
	default:
		return errors.New("unsupported protobuf wire type")
	}
}

func wipe(value []byte) {
	for i := range value {
		value[i] = 0
	}
}
