package migration

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image/png"
	"net/url"
	"strings"
	"testing"

	"gen2fa.local/desktop/internal/otp"

	"github.com/piglig/go-qr/v2"
)

func googleQRTestURI(payload []byte) string {
	encoded := base64.StdEncoding.EncodeToString(payload)

	return googleMigrationURIBase + url.QueryEscape(encoded)
}

func TestEncodeGoogleMigrationQRShardsRoundTripThroughPNG(t *testing.T) {
	const accountCount = maxGoogleExportAccountsPerQR + 1

	accounts := make([]otp.Account, accountCount)

	algorithms := []otp.Algorithm{
		otp.SHA1,
		otp.SHA256,
		otp.SHA512,
	}

	for i := range accounts {
		kind := otp.TOTP
		if i%5 == 0 {
			kind = otp.HOTP
		}

		digits := 6
		if i%2 == 0 {
			digits = 8
		}

		counter := uint64(0)
		if kind == otp.HOTP {
			counter = uint64(1000 + i)
		}

		accounts[i] = googleEncodeTestAccount(
			fmt.Sprintf(
				"user-%03d-%s",
				i,
				strings.Repeat("x", 115),
			),
			"Example-Service",
			kind,
			algorithms[i%len(algorithms)],
			digits,
			30,
			counter,
		)
	}

	shards, err := EncodeGoogleMigrationQRShards(accounts)
	if err != nil {
		t.Fatalf("EncodeGoogleMigrationQRShards: %v", err)
	}
	defer wipeGoogleMigrationQRShardsPayloads(shards)

	if len(shards) < 2 {
		t.Fatalf(
			"expected multiple physical QR shards, got %d",
			len(shards),
		)
	}

	if len(shards) > maxGoogleBatchSize {
		t.Fatalf(
			"too many QR shards: got %d, maximum %d",
			len(shards),
			maxGoogleBatchSize,
		)
	}

	var commonBatchID int32
	totalAccounts := 0

	for shardIndex, shard := range shards {
		if shard.AccountCount < 1 ||
			shard.AccountCount > maxGoogleExportAccountsPerQR {
			t.Fatalf(
				"shard %d has invalid account count %d",
				shardIndex,
				shard.AccountCount,
			)
		}

		uri := googleQRTestURI(shard.Payload)

		if len(uri) > maxGoogleMigrationQRTextBytes {
			t.Fatalf(
				"shard %d URI has %d bytes; maximum %d",
				shardIndex,
				len(uri),
				maxGoogleMigrationQRTextBytes,
			)
		}

		// Encode the actual migration URI into a QR symbol.
		code, err := qr.Encode(uri)
		if err != nil {
			t.Fatalf(
				"qr.Encode shard %d: %v",
				shardIndex,
				err,
			)
		}

		if err := code.Verify(qr.WithScale(4)); err != nil {
			t.Fatalf(
				"QR verification failed for shard %d: %v",
				shardIndex,
				err,
			)
		}

		pngBytes, err := code.PNG(qr.WithScale(4))
		if err != nil {
			t.Fatalf(
				"PNG generation failed for shard %d: %v",
				shardIndex,
				err,
			)
		}

		if len(pngBytes) == 0 {
			t.Fatalf("shard %d generated an empty PNG", shardIndex)
		}

		img, err := png.Decode(bytes.NewReader(pngBytes))
		wipe(pngBytes)

		if err != nil {
			t.Fatalf(
				"PNG decode failed for shard %d: %v",
				shardIndex,
				err,
			)
		}

		// Decode the physical QR image again.
		decoded, err := qr.Decode(img)
		if err != nil {
			t.Fatalf(
				"QR decode failed for shard %d: %v",
				shardIndex,
				err,
			)
		}

		if decoded.Text != uri {
			t.Fatalf(
				"shard %d QR text differs from original migration URI",
				shardIndex,
			)
		}

		// Reconstruct the migration accounts using the real importer parser.
		parsed, err := ParseGoogleMigrationURI(decoded.Text)
		if err != nil {
			t.Fatalf(
				"ParseGoogleMigrationURI shard %d: %v",
				shardIndex,
				err,
			)
		}

		if len(parsed.Accounts) != shard.AccountCount {
			t.Fatalf(
				"shard %d parsed %d accounts; metadata says %d",
				shardIndex,
				len(parsed.Accounts),
				shard.AccountCount,
			)
		}

		if parsed.Batch.Size != int32(len(shards)) {
			t.Errorf(
				"shard %d batch size = %d; expected %d",
				shardIndex,
				parsed.Batch.Size,
				len(shards),
			)
		}

		if parsed.Batch.Index != int32(shardIndex) {
			t.Errorf(
				"shard %d batch index = %d; expected %d",
				shardIndex,
				parsed.Batch.Index,
				shardIndex,
			)
		}

		if parsed.Batch.ID <= 0 {
			t.Errorf(
				"shard %d batch ID must be positive",
				shardIndex,
			)
		}

		if shardIndex == 0 {
			commonBatchID = parsed.Batch.ID
		} else if parsed.Batch.ID != commonBatchID {
			t.Errorf(
				"shard %d does not share the common batch ID",
				shardIndex,
			)
		}

		if totalAccounts+len(parsed.Accounts) > len(accounts) {
			t.Fatalf(
				"shard %d contains more accounts than expected",
				shardIndex,
			)
		}

		for accountIndex := range parsed.Accounts {
			expectedIndex := totalAccounts + accountIndex

			assertGoogleEncodedAccountEqual(
				t,
				parsed.Accounts[accountIndex],
				accounts[expectedIndex],
			)

			// Parsed seeds are sensitive; do not retain them in the test.
			parsed.Accounts[accountIndex].Secret = ""
		}

		totalAccounts += len(parsed.Accounts)
	}

	if totalAccounts != len(accounts) {
		t.Fatalf(
			"total reconstructed accounts = %d; expected %d",
			totalAccounts,
			len(accounts),
		)
	}
}

func TestEncodeGoogleMigrationQRShardsRejectsTooManyPhysicalParts(t *testing.T) {
	const accountCount = maxGoogleBatchSize*2 + 1

	accounts := make([]otp.Account, accountCount)

	for i := range accounts {
		accounts[i] = googleEncodeTestAccount(
			strings.Repeat("x", maxGoogleTextBytes),
			"",
			otp.TOTP,
			otp.SHA1,
			6,
			30,
			0,
		)
	}

	shards, err := EncodeGoogleMigrationQRShards(accounts)

	if err == nil {
		wipeGoogleMigrationQRShardsPayloads(shards)

		t.Fatal(
			"expected export requiring more than 128 physical QR parts to fail",
		)
	}

	if !strings.Contains(err.Error(), "unsupported") &&
		!strings.Contains(err.Error(), "exceeds") {
		t.Fatalf(
			"unexpected error for excessive physical QR parts: %v",
			err,
		)
	}
}
