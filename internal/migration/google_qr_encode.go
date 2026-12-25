package migration

import (
	"encoding/base64"
	"fmt"

	"gen2fa.local/desktop/internal/otp"
)

const (
	// A conservative limit for the complete otpauth-migration URI.
	// QR Version 40 at ECC Medium can accommodate more, but this limit
	// leaves room for QR encoding overhead and improves scan reliability.
	maxGoogleMigrationQRTextBytes = 2000

	googleMigrationURIBase = "otpauth-migration://offline?data="
)

// GoogleMigrationQRShard represents one physically sized Google migration
// QR payload. Payload contains plaintext OTP seed bytes and is sensitive.
type GoogleMigrationQRShard struct {
	Payload      []byte
	AccountCount int
}

// EncodeGoogleMigrationQRShards encodes accounts into Google migration
// protobuf payloads sized conservatively for physical QR generation.
//
// Unlike EncodeGoogleMigration, which follows the protocol's 64-account
// protobuf limit, this function also considers the size of the complete
// Base64/query-escaped migration URI.
//
// All shards share one random batch ID and contain consistent batch metadata.
// Callers must wipe every returned Payload after QR generation.
func EncodeGoogleMigrationQRShards(
	accounts []otp.Account,
) ([]GoogleMigrationQRShard, error) {
	if len(accounts) == 0 {
		return nil, fmt.Errorf(
			"%w: no accounts selected for QR export",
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

	batchID, err := newGoogleBatchID()
	if err != nil {
		return nil, fmt.Errorf(
			"migration: generate Google batch ID: %w",
			err,
		)
	}

	// Encode each account exactly once. These messages contain plaintext
	// seed bytes and are wiped when this function returns.
	messages := make([][]byte, 0, len(accounts))

	defer func() {
		for i := range messages {
			wipe(messages[i])
			messages[i] = nil
		}
	}()

	for i := range accounts {
		message, encodeErr := encodeGoogleOTPParameters(accounts[i])
		if encodeErr != nil {
			return nil, fmt.Errorf(
				"encode Google account %d: %w",
				i+1,
				encodeErr,
			)
		}

		messages = append(messages, message)
	}

	type accountRange struct {
		start int
		end   int
	}

	ranges := make([]accountRange, 0, 4)

	// During size estimation, use the largest valid metadata varints.
	// The final batch size/index and the random batch ID cannot require
	// more protobuf bytes than these conservative values.
	const estimatedBatchSize = int32(maxGoogleBatchSize)
	const estimatedBatchIndex = int32(maxGoogleBatchSize - 1)
	const estimatedBatchID = int32(maxGoogleInt32)

	start := 0

	for start < len(messages) {
		end := start

		for end < len(messages) &&
			end-start < maxGoogleExportAccountsPerQR {

			candidate, candidateErr := encodeGoogleMigrationShardMessages(
				messages[start:end+1],
				estimatedBatchSize,
				estimatedBatchIndex,
				estimatedBatchID,
			)
			if candidateErr != nil {
				return nil, candidateErr
			}

			uriLength := googleMigrationURITextLength(candidate)
			wipe(candidate)

			if uriLength > maxGoogleMigrationQRTextBytes {
				break
			}

			end++
		}

		if end == start {
			return nil, fmt.Errorf(
				"%w: account %d cannot fit in a QR migration symbol",
				ErrUnsupportedGoogle,
				start+1,
			)
		}

		ranges = append(ranges, accountRange{
			start: start,
			end:   end,
		})

		if len(ranges) > maxGoogleBatchSize {
			return nil, fmt.Errorf(
				"%w: export requires more than %d QR migration parts",
				ErrUnsupportedGoogle,
				maxGoogleBatchSize,
			)
		}

		start = end
	}

	batchCount := int32(len(ranges))

	shards := make(
		[]GoogleMigrationQRShard,
		0,
		len(ranges),
	)

	// Build final protobuf messages with their actual batch metadata.
	for index, accountRange := range ranges {
		payload, encodeErr := encodeGoogleMigrationShardMessages(
			messages[accountRange.start:accountRange.end],
			batchCount,
			int32(index),
			batchID,
		)
		if encodeErr != nil {
			wipeGoogleMigrationQRShardsPayloads(shards)
			return nil, encodeErr
		}

		if googleMigrationURITextLength(payload) >
			maxGoogleMigrationQRTextBytes {
			wipe(payload)
			wipeGoogleMigrationQRShardsPayloads(shards)

			return nil, fmt.Errorf(
				"%w: final QR migration part exceeds the safe text limit",
				ErrUnsupportedGoogle,
			)
		}

		shards = append(shards, GoogleMigrationQRShard{
			Payload:      payload,
			AccountCount: accountRange.end - accountRange.start,
		})
	}

	return shards, nil
}

// encodeGoogleMigrationShardMessages encodes already validated account
// protobuf messages into one Google MigrationPayload.
func encodeGoogleMigrationShardMessages(
	messages [][]byte,
	batchSize int32,
	batchIndex int32,
	batchID int32,
) ([]byte, error) {
	if len(messages) == 0 ||
		len(messages) > maxGoogleExportAccountsPerQR {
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

	for _, message := range messages {
		payload = appendGoogleBytesField(payload, 1, message)

		if len(payload) > maxGooglePayloadBytes {
			wipe(payload)
			return nil, fmt.Errorf(
				"%w: migration shard exceeds the payload size limit",
				ErrUnsupportedGoogle,
			)
		}
	}

	// MigrationPayload.version.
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

// googleMigrationURITextLength calculates the exact length of the
// Base64 and query-escaped Google migration URI without retaining a URI
// string containing the secret data.
func googleMigrationURITextLength(payload []byte) int {
	encoded := base64.StdEncoding.AppendEncode(nil, payload)
	defer wipe(encoded)

	length := len(googleMigrationURIBase) + len(encoded)

	// url.QueryEscape expands '+', '/' and '=' into three-character
	// percent-encoded sequences.
	for _, value := range encoded {
		switch value {
		case '+', '/', '=':
			length += 2
		}
	}

	return length
}

// wipeGoogleMigrationQRShardsPayloads clears every protobuf payload.
func wipeGoogleMigrationQRShardsPayloads(shards []GoogleMigrationQRShard) {
	for i := range shards {
		wipe(shards[i].Payload)
		shards[i].Payload = nil
		shards[i].AccountCount = 0
	}
}
