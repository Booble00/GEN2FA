package migration

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"gen2fa.local/desktop/internal/otp"
)

func googleEncodeTestSecret() string {
	return googleBase32NoPadding.EncodeToString(
		[]byte("0123456789abcdef0123"),
	)
}

func googleEncodeTestAccount(
	name string,
	issuer string,
	kind otp.Kind,
	algorithm otp.Algorithm,
	digits int,
	period uint64,
	counter uint64,
) otp.Account {
	return otp.Account{
		Kind:      kind,
		Issuer:    issuer,
		Account:   name,
		Secret:    googleEncodeTestSecret(),
		Algorithm: algorithm,
		Digits:    digits,
		Period:    period,
		Counter:   counter,
	}
}

func assertGoogleEncodedAccountEqual(
	t *testing.T,
	got otp.Account,
	want otp.Account,
) {
	t.Helper()

	if got.Kind != want.Kind {
		t.Errorf("Kind: got %q, want %q", got.Kind, want.Kind)
	}

	if got.Issuer != want.Issuer {
		t.Errorf("Issuer: got %q, want %q", got.Issuer, want.Issuer)
	}

	if got.Account != want.Account {
		t.Errorf("Account: got %q, want %q", got.Account, want.Account)
	}

	if got.Secret != want.Secret {
		t.Errorf("Secret: seeds do not match")
	}

	if got.Algorithm != want.Algorithm {
		t.Errorf(
			"Algorithm: got %q, want %q",
			got.Algorithm,
			want.Algorithm,
		)
	}

	if got.Digits != want.Digits {
		t.Errorf("Digits: got %d, want %d", got.Digits, want.Digits)
	}

	if got.Period != want.Period {
		t.Errorf("Period: got %d, want %d", got.Period, want.Period)
	}

	if got.Counter != want.Counter {
		t.Errorf(
			"Counter: got %d, want %d",
			got.Counter,
			want.Counter,
		)
	}
}

func TestEncodeGoogleMigrationRoundTrip(t *testing.T) {
	accounts := []otp.Account{
		googleEncodeTestAccount(
			"alice@example.com",
			"Example",
			otp.TOTP,
			otp.SHA1,
			6,
			30,
			0,
		),
		googleEncodeTestAccount(
			"service@example.net",
			"Example",
			otp.TOTP,
			otp.SHA256,
			8,
			30,
			0,
		),
		googleEncodeTestAccount(
			"hardware-token",
			"Secure",
			otp.HOTP,
			otp.SHA512,
			8,
			30,
			123456,
		),
	}

	payloads, err := EncodeGoogleMigration(accounts)
	if err != nil {
		t.Fatalf("EncodeGoogleMigration: %v", err)
	}
	defer wipeGoogleMigrationPayloads(payloads)

	if len(payloads) != 1 {
		t.Fatalf("expected one QR payload, got %d", len(payloads))
	}

	parsed, err := ParseGoogleMigrationURI(testGoogleURI(payloads[0]))
	if err != nil {
		t.Fatalf("ParseGoogleMigrationURI: %v", err)
	}

	defer func() {
		for i := range parsed.Accounts {
			parsed.Accounts[i].Secret = ""
		}
	}()

	if len(parsed.Accounts) != len(accounts) {
		t.Fatalf(
			"expected %d accounts, got %d",
			len(accounts),
			len(parsed.Accounts),
		)
	}

	if parsed.Batch.ID <= 0 ||
		parsed.Batch.Size != 1 ||
		parsed.Batch.Index != 0 {
		t.Fatalf("unexpected batch metadata: %#v", parsed.Batch)
	}

	for i := range accounts {
		assertGoogleEncodedAccountEqual(
			t,
			parsed.Accounts[i],
			accounts[i],
		)
	}
}

func TestEncodeGoogleMigrationDefaults(t *testing.T) {
	account := googleEncodeTestAccount(
		"alice",
		"",
		otp.TOTP,
		"",
		0,
		0,
		0,
	)

	payloads, err := EncodeGoogleMigration([]otp.Account{account})
	if err != nil {
		t.Fatalf("EncodeGoogleMigration with defaults: %v", err)
	}
	defer wipeGoogleMigrationPayloads(payloads)

	if len(payloads) != 1 {
		t.Fatalf("expected one payload, got %d", len(payloads))
	}

	parsed, err := ParseGoogleMigrationURI(testGoogleURI(payloads[0]))
	if err != nil {
		t.Fatalf("ParseGoogleMigrationURI: %v", err)
	}

	defer func() {
		for i := range parsed.Accounts {
			parsed.Accounts[i].Secret = ""
		}
	}()

	if len(parsed.Accounts) != 1 {
		t.Fatalf("expected one account, got %d", len(parsed.Accounts))
	}

	got := parsed.Accounts[0]

	if got.Kind != otp.TOTP {
		t.Fatalf("Kind: got %q, want %q", got.Kind, otp.TOTP)
	}

	if got.Algorithm != otp.SHA1 {
		t.Fatalf("Algorithm: got %q, want SHA1", got.Algorithm)
	}

	if got.Digits != otp.DefaultDigits {
		t.Fatalf("Digits: got %d, want %d", got.Digits, otp.DefaultDigits)
	}

	if got.Period != otp.DefaultPeriod {
		t.Fatalf("Period: got %d, want %d", got.Period, otp.DefaultPeriod)
	}

	if got.Issuer != "" || got.Account != "alice" {
		t.Fatalf("unexpected account label: %#v", got)
	}
}

func TestEncodeGoogleMigrationSplitsMultipleQRShards(t *testing.T) {
	const accountCount = maxGoogleExportAccountsPerQR + 1

	accounts := make([]otp.Account, accountCount)

	for i := range accounts {
		accounts[i] = googleEncodeTestAccount(
			fmt.Sprintf("user-%03d@example.com", i),
			"Example",
			otp.TOTP,
			otp.SHA1,
			6,
			30,
			0,
		)
	}

	payloads, err := EncodeGoogleMigration(accounts)
	if err != nil {
		t.Fatalf("EncodeGoogleMigration: %v", err)
	}
	defer wipeGoogleMigrationPayloads(payloads)

	if len(payloads) != 2 {
		t.Fatalf("expected two QR shards, got %d", len(payloads))
	}

	var commonBatchID int32
	totalAccounts := 0

	expectedShardAccounts := []int{
		maxGoogleExportAccountsPerQR,
		1,
	}

	for index, payload := range payloads {
		parsed, parseErr := ParseGoogleMigrationURI(testGoogleURI(payload))
		if parseErr != nil {
			t.Fatalf("parse shard %d: %v", index, parseErr)
		}

		if parsed.Batch.Size != 2 {
			t.Errorf(
				"shard %d: batch size got %d, want 2",
				index,
				parsed.Batch.Size,
			)
		}

		if parsed.Batch.Index != int32(index) {
			t.Errorf(
				"shard %d: batch index got %d, want %d",
				index,
				parsed.Batch.Index,
				index,
			)
		}

		if parsed.Batch.ID <= 0 {
			t.Errorf("shard %d: batch ID must be positive", index)
		}

		if index == 0 {
			commonBatchID = parsed.Batch.ID
		} else if parsed.Batch.ID != commonBatchID {
			t.Errorf(
				"shard %d: batch ID differs from first shard",
				index,
			)
		}

		if len(parsed.Accounts) != expectedShardAccounts[index] {
			t.Errorf(
				"shard %d: got %d accounts, want %d",
				index,
				len(parsed.Accounts),
				expectedShardAccounts[index],
			)
		}

		totalAccounts += len(parsed.Accounts)

		for i := range parsed.Accounts {
			parsed.Accounts[i].Secret = ""
		}
	}

	if totalAccounts != accountCount {
		t.Fatalf(
			"total accounts across shards: got %d, want %d",
			totalAccounts,
			accountCount,
		)
	}
}

func TestEncodeGoogleMigrationMaximumSingleQR(t *testing.T) {
	accounts := make([]otp.Account, maxGoogleExportAccountsPerQR)

	for i := range accounts {
		accounts[i] = googleEncodeTestAccount(
			fmt.Sprintf("user-%03d", i),
			"Example",
			otp.TOTP,
			otp.SHA1,
			6,
			30,
			0,
		)
	}

	payloads, err := EncodeGoogleMigration(accounts)
	if err != nil {
		t.Fatalf("EncodeGoogleMigration: %v", err)
	}
	defer wipeGoogleMigrationPayloads(payloads)

	if len(payloads) != 1 {
		t.Fatalf("expected one QR payload, got %d", len(payloads))
	}

	parsed, err := ParseGoogleMigrationURI(testGoogleURI(payloads[0]))
	if err != nil {
		t.Fatalf("ParseGoogleMigrationURI: %v", err)
	}

	if len(parsed.Accounts) != maxGoogleExportAccountsPerQR {
		t.Fatalf(
			"expected %d accounts, got %d",
			maxGoogleExportAccountsPerQR,
			len(parsed.Accounts),
		)
	}

	for i := range parsed.Accounts {
		parsed.Accounts[i].Secret = ""
	}
}

func TestEncodeGoogleMigrationRejectsInvalidAccounts(t *testing.T) {
	tests := []struct {
		name    string
		account otp.Account
		wantErr error
	}{
		{
			name: "empty account name",
			account: googleEncodeTestAccount(
				"",
				"Example",
				otp.TOTP,
				otp.SHA1,
				6,
				30,
				0,
			),
			wantErr: ErrInvalidGoogleMigration,
		},
		{
			name: "control character in account name",
			account: googleEncodeTestAccount(
				"alice\x00",
				"Example",
				otp.TOTP,
				otp.SHA1,
				6,
				30,
				0,
			),
			wantErr: ErrInvalidGoogleMigration,
		},
		{
			name: "invalid UTF-8 account name",
			account: googleEncodeTestAccount(
				string([]byte{0xff, 0xfe}),
				"Example",
				otp.TOTP,
				otp.SHA1,
				6,
				30,
				0,
			),
			wantErr: ErrInvalidGoogleMigration,
		},
		{
			name: "account name too long",
			account: googleEncodeTestAccount(
				strings.Repeat("a", maxGoogleTextBytes+1),
				"Example",
				otp.TOTP,
				otp.SHA1,
				6,
				30,
				0,
			),
			wantErr: ErrUnsupportedGoogle,
		},
		{
			name: "invalid secret",
			account: otp.Account{
				Kind:      otp.TOTP,
				Issuer:    "Example",
				Account:   "alice",
				Secret:    "INVALID*BASE32",
				Algorithm: otp.SHA1,
				Digits:    6,
				Period:    30,
			},
			wantErr: ErrInvalidGoogleMigration,
		},
		{
			name: "unsupported algorithm",
			account: googleEncodeTestAccount(
				"alice",
				"Example",
				otp.TOTP,
				otp.Algorithm("MD5"),
				6,
				30,
				0,
			),
			wantErr: ErrUnsupportedGoogle,
		},
		{
			name: "unsupported TOTP period",
			account: googleEncodeTestAccount(
				"alice",
				"Example",
				otp.TOTP,
				otp.SHA1,
				6,
				60,
				0,
			),
			wantErr: ErrUnsupportedGoogle,
		},
		{
			name: "unsupported HOTP counter",
			account: googleEncodeTestAccount(
				"alice",
				"Example",
				otp.HOTP,
				otp.SHA1,
				6,
				30,
				uint64(1<<63),
			),
			wantErr: ErrUnsupportedGoogle,
		},
		{
			name: "unsupported account kind",
			account: googleEncodeTestAccount(
				"alice",
				"Example",
				otp.Kind("unknown"),
				otp.SHA1,
				6,
				30,
				0,
			),
			wantErr: ErrUnsupportedGoogle,
		},
		{
			name: "colon without issuer",
			account: googleEncodeTestAccount(
				"Example:alice",
				"",
				otp.TOTP,
				otp.SHA1,
				6,
				30,
				0,
			),
			wantErr: ErrUnsupportedGoogle,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payloads, err := EncodeGoogleMigration([]otp.Account{tc.account})
			if err == nil {
				wipeGoogleMigrationPayloads(payloads)
				t.Fatal("expected invalid account to be rejected")
			}

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf(
					"expected error %v, got %v",
					tc.wantErr,
					err,
				)
			}
		})
	}
}

func TestEncodeGoogleMigrationRejectsEmptyAccountList(t *testing.T) {
	if _, err := EncodeGoogleMigration(nil); !errors.Is(err, ErrInvalidGoogleMigration) {
		t.Fatalf("expected invalid migration error, got %v", err)
	}

	if _, err := EncodeGoogleMigration([]otp.Account{}); !errors.Is(err, ErrInvalidGoogleMigration) {
		t.Fatalf("expected invalid migration error, got %v", err)
	}
}

func TestEncodeGoogleMigrationRejectsTooManyAccounts(t *testing.T) {
	accounts := make([]otp.Account, maxGoogleExportAccounts+1)

	_, err := EncodeGoogleMigration(accounts)
	if !errors.Is(err, ErrUnsupportedGoogle) {
		t.Fatalf("expected unsupported export error, got %v", err)
	}
}

func TestNewGoogleBatchIDFromReader(t *testing.T) {
	// Big-endian 0x12345678, which must remain positive.
	reader := strings.NewReader("\x12\x34\x56\x78")

	id, err := newGoogleBatchIDFrom(reader)
	if err != nil {
		t.Fatalf("newGoogleBatchIDFrom: %v", err)
	}

	if id != 0x12345678 {
		t.Fatalf("batch ID: got %d, want %d", id, 0x12345678)
	}
}

func TestNewGoogleBatchIDFromReaderMasksSignBit(t *testing.T) {
	// The high bit is cleared so the value fits in positive int32.
	reader := strings.NewReader("\xff\xff\xff\xff")

	id, err := newGoogleBatchIDFrom(reader)
	if err != nil {
		t.Fatalf("newGoogleBatchIDFrom: %v", err)
	}

	if id <= 0 {
		t.Fatalf("batch ID must be positive, got %d", id)
	}

	if id != int32(maxGoogleInt32) {
		t.Fatalf(
			"batch ID: got %d, want %d",
			id,
			maxGoogleInt32,
		)
	}
}

func TestNewGoogleBatchIDFromReaderReplacesZero(t *testing.T) {
	reader := strings.NewReader("\x00\x00\x00\x00")

	id, err := newGoogleBatchIDFrom(reader)
	if err != nil {
		t.Fatalf("newGoogleBatchIDFrom: %v", err)
	}

	if id != 1 {
		t.Fatalf("zero batch ID must become 1, got %d", id)
	}
}

func TestNewGoogleBatchIDFromReaderFailsClosed(t *testing.T) {
	reader := strings.NewReader("")

	if _, err := newGoogleBatchIDFrom(reader); err == nil {
		t.Fatal("expected entropy reader failure")
	}

	if _, err := newGoogleBatchIDFrom(nil); err == nil {
		t.Fatal("expected nil reader to fail")
	}
}

func TestEncodeGoogleMigrationRejectsInvalidShardMetadata(t *testing.T) {
	account := googleEncodeTestAccount(
		"alice",
		"Example",
		otp.TOTP,
		otp.SHA1,
		6,
		30,
		0,
	)

	tests := []struct {
		name       string
		batchSize  int32
		batchIndex int32
		batchID    int32
	}{
		{
			name:       "zero batch size",
			batchSize:  0,
			batchIndex: 0,
			batchID:    1,
		},
		{
			name:       "index equals batch size",
			batchSize:  1,
			batchIndex: 1,
			batchID:    1,
		},
		{
			name:       "negative batch index",
			batchSize:  1,
			batchIndex: -1,
			batchID:    1,
		},
		{
			name:       "zero batch ID",
			batchSize:  1,
			batchIndex: 0,
			batchID:    0,
		},
		{
			name:       "batch size too large",
			batchSize:  maxGoogleBatchSize + 1,
			batchIndex: 0,
			batchID:    1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := encodeGoogleMigrationShard(
				[]otp.Account{account},
				tc.batchSize,
				tc.batchIndex,
				tc.batchID,
			)

			if err == nil {
				wipe(payload)
				t.Fatal("expected invalid shard metadata to fail")
			}

			if !errors.Is(err, ErrInvalidGoogleMigration) {
				t.Fatalf(
					"expected invalid migration error, got %v",
					err,
				)
			}
		})
	}
}
