package migration

import (
	"encoding/base32"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"

	"gen2fa.local/desktop/internal/otp"
)

func appendTestVarint(dst []byte, value uint64) []byte {
	for value >= 0x80 {
		dst = append(dst, byte(value)|0x80)
		value >>= 7
	}
	return append(dst, byte(value))
}

func appendTestBytesField(dst []byte, field int, value []byte) []byte {
	dst = appendTestVarint(dst, uint64(field<<3|2))
	dst = appendTestVarint(dst, uint64(len(value)))
	return append(dst, value...)
}

func appendTestVarintField(dst []byte, field int, value uint64) []byte {
	dst = appendTestVarint(dst, uint64(field<<3))
	return appendTestVarint(dst, value)
}

func testGoogleAccount(name, issuer string, algorithm, digits, kind uint64, secret []byte, counter uint64) []byte {
	var account []byte
	account = appendTestBytesField(account, 1, secret)
	account = appendTestBytesField(account, 2, []byte(name))
	if issuer != "" {
		account = appendTestBytesField(account, 3, []byte(issuer))
	}
	account = appendTestVarintField(account, 4, algorithm)
	account = appendTestVarintField(account, 5, digits)
	account = appendTestVarintField(account, 6, kind)
	if kind == 1 {
		account = appendTestVarintField(account, 7, counter)
	}
	return account
}

func testGooglePayload(accounts [][]byte, version, batchSize, batchIndex, batchID uint64) []byte {
	var payload []byte
	for _, account := range accounts {
		payload = appendTestBytesField(payload, 1, account)
	}
	payload = appendTestVarintField(payload, 2, version)
	payload = appendTestVarintField(payload, 3, batchSize)
	payload = appendTestVarintField(payload, 4, batchIndex)
	payload = appendTestVarintField(payload, 5, batchID)
	return payload
}

func testGoogleURI(payload []byte) string {
	encoded := base64.RawStdEncoding.EncodeToString(payload)
	return "otpauth-migration://offline?data=" + url.QueryEscape(encoded)
}

func TestParseGoogleMigrationURIMultipleAccounts(t *testing.T) {
	secretA := []byte("0123456789abcdef0123")
	secretB := []byte("abcdefghijklmnopqrst")
	payload := testGooglePayload([][]byte{
		testGoogleAccount("Example:alice@example.com", "Example", 1, 1, 2, secretA, 0),
		testGoogleAccount("bob@example.net", "Other", 2, 2, 1, secretB, 42),
	}, 1, 2, 0, 99123)

	got, err := ParseGoogleMigrationURI(testGoogleURI(payload))
	if err != nil {
		t.Fatalf("ParseGoogleMigrationURI: %v", err)
	}
	if len(got.Accounts) != 2 {
		t.Fatalf("expected 2 accounts, got %d", len(got.Accounts))
	}
	first := got.Accounts[0]
	if first.Kind != otp.TOTP || first.Issuer != "Example" || first.Account != "alice@example.com" || first.Algorithm != otp.SHA1 || first.Digits != 6 || first.Period != 30 {
		t.Fatalf("unexpected first account: %#v", first)
	}
	second := got.Accounts[1]
	if second.Kind != otp.HOTP || second.Issuer != "Other" || second.Account != "bob@example.net" || second.Algorithm != otp.SHA256 || second.Digits != 8 || second.Counter != 42 {
		t.Fatalf("unexpected second account: %#v", second)
	}
	if got.Batch.ID != 99123 || got.Batch.Size != 2 || got.Batch.Index != 0 || got.Batch.Digest == ([32]byte{}) {
		t.Fatalf("unexpected batch metadata: %#v", got.Batch)
	}
	for _, account := range got.Accounts {
		decoded, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(account.Secret)
		if err != nil || len(decoded) != 20 {
			t.Fatalf("account secret was not normalized Base32: %q, %v", account.Secret, err)
		}
		account.Secret = ""
	}
}

func TestParseDocumentedGoogleMigrationExample(t *testing.T) {
	// This account is based on the public reverse-engineered example in the
	// qistoph/otp_export README, including its original Base32 secret.
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString("BUPSTXNQNT7Y4PI5GJHSX2URFZXX6DDFDCH6UTSNPZLNFURA2DUUBTCD")
	if err != nil {
		t.Fatalf("decode documented fixture secret: %v", err)
	}
	account := testGoogleAccount("Demo Issuer:Demo Account", "", 1, 1, 2, secret, 0)
	payload := testGooglePayload([][]byte{account}, 1, 1, 0, 1045125660)
	got, err := ParseGoogleMigrationURI(testGoogleURI(payload))
	if err != nil {
		t.Fatalf("ParseGoogleMigrationURI documented fixture: %v", err)
	}
	if len(got.Accounts) != 1 || got.Accounts[0].Issuer != "Demo Issuer" || got.Accounts[0].Account != "Demo Account" || got.Accounts[0].Secret != "BUPSTXNQNT7Y4PI5GJHSX2URFZXX6DDFDCH6UTSNPZLNFURA2DUUBTCD" {
		t.Fatalf("documented migration example did not decode as expected: %#v", got.Accounts)
	}
	got.Accounts[0].Secret = ""
}

func TestParseGoogleMigrationURIDefaultSingleBatchMetadata(t *testing.T) {
	account := testGoogleAccount("Mail:person", "", 0, 0, 2, []byte("0123456789abcdef0123"), 0)
	payload := appendTestBytesField(nil, 1, account)
	payload = appendTestVarintField(payload, 2, 1)

	got, err := ParseGoogleMigrationURI(testGoogleURI(payload))
	if err != nil {
		t.Fatalf("ParseGoogleMigrationURI: %v", err)
	}
	if got.Batch.Size != 1 || got.Batch.Index != 0 || got.Accounts[0].Issuer != "Mail" || got.Accounts[0].Account != "person" {
		t.Fatalf("unexpected default metadata/account: %#v", got)
	}
}

func TestParseGoogleMigrationRejectsTruncatedAndMalformedPayloads(t *testing.T) {
	cases := map[string]string{
		"truncated varint": "otpauth-migration://offline?data=CA",
		"invalid base64":   "otpauth-migration://offline?data=%%%",
		"bad host":         "otpauth-migration://elsewhere?data=CA",
		"no data":          "otpauth-migration://offline?x=1",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseGoogleMigrationURI(raw); err == nil {
				t.Fatal("expected malformed migration payload to fail")
			}
		})
	}
}

func TestParseGoogleMigrationRejectsUnsupportedMD5(t *testing.T) {
	account := testGoogleAccount("Example:alice", "Example", 4, 1, 2, []byte("0123456789abcdef0123"), 0)
	payload := testGooglePayload([][]byte{account}, 1, 1, 0, 1)
	_, err := ParseGoogleMigrationURI(testGoogleURI(payload))
	if !errors.Is(err, ErrUnsupportedGoogle) {
		t.Fatalf("expected unsupported algorithm error, got %v", err)
	}
}

func TestParseGoogleMigrationRejectsUnsupportedVersion(t *testing.T) {
	account := testGoogleAccount("Example:alice", "Example", 1, 1, 2, []byte("0123456789abcdef0123"), 0)
	payload := testGooglePayload([][]byte{account}, 2, 1, 0, 1)
	_, err := ParseGoogleMigrationURI(testGoogleURI(payload))
	if !errors.Is(err, ErrUnsupportedGoogle) {
		t.Fatalf("expected unsupported version error, got %v", err)
	}
}

func TestParseGoogleMigrationRejectsInvalidCounterAndEnums(t *testing.T) {
	account := testGoogleAccount("Example:alice", "Example", 1, 1, 1, []byte("0123456789abcdef0123"), ^uint64(0))
	payload := testGooglePayload([][]byte{account}, 1, 1, 0, 1)
	if _, err := ParseGoogleMigrationURI(testGoogleURI(payload)); err == nil {
		t.Fatal("expected out-of-range HOTP counter to fail")
	}

	account = testGoogleAccount("Example:alice", "Example", 1, 1, 3, []byte("0123456789abcdef0123"), 0)
	payload = testGooglePayload([][]byte{account}, 1, 1, 0, 1)
	if _, err := ParseGoogleMigrationURI(testGoogleURI(payload)); !errors.Is(err, ErrUnsupportedGoogle) {
		t.Fatalf("expected unsupported type error, got %v", err)
	}
}

func TestParseGoogleMigrationAcceptsPlusInBase64Query(t *testing.T) {
	account := testGoogleAccount("Issuer:user", "Issuer", 1, 1, 2, []byte("0123456789abcdef0123"), 0)
	basePayload := testGooglePayload([][]byte{account}, 1, 1, 0, 100)
	var payload []byte
	encoded := ""
	for pad := 0; pad < 8; pad++ {
		payload = append([]byte{}, basePayload...)
		if pad > 0 {
			payload = appendTestBytesField(payload, 8, make([]byte, pad))
		}
		payload = appendTestBytesField(payload, 8, []byte{0xf0, 0xf0, 0xbe})
		encoded = base64.StdEncoding.EncodeToString(payload)
		if strings.Contains(encoded, "+") {
			break
		}
	}
	if !strings.Contains(encoded, "+") {
		t.Fatal("could not construct a Base64 fixture containing '+'")
	}
	// Deliberately leave '+' unescaped to emulate a query value copied raw.
	encoded = strings.ReplaceAll(url.QueryEscape(encoded), "%2B", "+")
	raw := "otpauth-migration://offline?data=" + encoded
	parsedURL, parseURLErr := url.Parse(raw)
	parsedQuery, parseQueryErr := url.ParseQuery(parsedURL.RawQuery)
	restored := strings.ReplaceAll(parsedQuery.Get("data"), " ", "+")
	decoded, decodeErr := base64.StdEncoding.DecodeString(restored)
	if parseURLErr != nil || parseQueryErr != nil || decodeErr != nil || string(decoded) != string(payload) {
		t.Fatalf("query roundtrip failed: url=%v query=%v base64=%v equal=%t containsPlus=%t", parseURLErr, parseQueryErr, decodeErr, string(decoded) == string(payload), strings.Contains(encoded, "+"))
	}
	if _, err := ParseGoogleMigrationURI(raw); err != nil {
		t.Fatalf("ParseGoogleMigrationURI with plus sign: %v", err)
	}
}

func TestParseGoogleMigrationRejectsInt32Overflow(t *testing.T) {
	overflow := (uint64(1) << 32) + 1
	secret := []byte("0123456789abcdef0123")

	tests := []struct {
		name    string
		version uint64
		size    uint64
		index   uint64
		batchID uint64
	}{
		{"version overflow", overflow, 1, 0, 1},
		{"batch size overflow", 1, overflow, 0, 1},
		{"batch index overflow", 1, 1, overflow, 1},
		{"batch ID overflow", 1, 1, 0, overflow},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			account := testGoogleAccount(
				"Example:alice", "Example",
				1, 1, 2, secret, 0,
			)

			payload := testGooglePayload(
				[][]byte{account},
				tc.version, tc.size, tc.index, tc.batchID,
			)

			if _, err := ParseGoogleMigrationURI(testGoogleURI(payload)); err == nil {
				t.Fatal("expected int32 overflow to be rejected")
			}
		})
	}
}

func TestParseGoogleMigrationRejectsOTPEnumInt32Overflow(t *testing.T) {
	overflow := (uint64(1) << 32) + 1

	tests := []struct {
		name      string
		algorithm uint64
		digits    uint64
		kind      uint64
	}{
		{"algorithm overflow", overflow, 1, 2},
		{"digits overflow", 1, overflow, 2},
		{"kind overflow", 1, 1, overflow},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			account := testGoogleAccount(
				"Example:alice", "Example",
				tc.algorithm, tc.digits, tc.kind,
				[]byte("0123456789abcdef0123"), 0,
			)

			payload := testGooglePayload(
				[][]byte{account}, 1, 1, 0, 1,
			)

			if _, err := ParseGoogleMigrationURI(testGoogleURI(payload)); err == nil {
				t.Fatal("expected OTP enum overflow to be rejected")
			}
		})
	}
}
