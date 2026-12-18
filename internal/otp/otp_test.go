package otp

import (
	"encoding/base32"
	"fmt"
	"testing"
	"time"
)

func b32(value string) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString([]byte(value))
}

func TestHOTP_RFC4226(t *testing.T) {
	secret := b32("12345678901234567890")
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for counter, expected := range want {
		got, err := GenerateHOTP(secret, uint64(counter), Options{})
		if err != nil {
			t.Fatalf("counter %d: unexpected error: %v", counter, err)
		}
		if got != expected {
			t.Errorf("counter %d: got %s, want %s", counter, got, expected)
		}
	}
}

func TestTOTP_RFC6238(t *testing.T) {
	vectors := []struct {
		name      string
		secret    string
		algorithm Algorithm
		want      []string
	}{
		{
			name:      "SHA1",
			secret:    b32("12345678901234567890"),
			algorithm: SHA1,
			want:      []string{"94287082", "07081804", "14050471", "89005924", "69279037", "65353130"},
		},
		{
			name:      "SHA256",
			secret:    b32("12345678901234567890123456789012"),
			algorithm: SHA256,
			want:      []string{"46119246", "68084774", "67062674", "91819424", "90698825", "77737706"},
		},
		{
			name:      "SHA512",
			secret:    b32("1234567890123456789012345678901234567890123456789012345678901234"),
			algorithm: SHA512,
			want:      []string{"90693936", "25091201", "99943326", "93441116", "38618901", "47863826"},
		},
	}
	timestamps := []int64{59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000}
	for _, vector := range vectors {
		t.Run(vector.name, func(t *testing.T) {
			for i, timestamp := range timestamps {
				got, err := GenerateTOTP(vector.secret, time.Unix(timestamp, 0), Options{
					Algorithm: vector.algorithm,
					Digits:    8,
					Period:    30,
				})
				if err != nil {
					t.Fatalf("timestamp %d: unexpected error: %v", timestamp, err)
				}
				if got != vector.want[i] {
					t.Errorf("timestamp %d: got %s, want %s", timestamp, got, vector.want[i])
				}
			}
		})
	}
}

func TestValidateTOTPWindow(t *testing.T) {
	secret := b32("12345678901234567890")
	at := time.Unix(59, 0)
	code, err := GenerateTOTP(secret, at, Options{Digits: 8})
	if err != nil {
		t.Fatal(err)
	}
	ok, err := ValidateTOTP(code, secret, at.Add(30*time.Second), Options{Digits: 8}, 1)
	if err != nil || !ok {
		t.Fatalf("expected adjacent period to validate, got ok=%v err=%v", ok, err)
	}
	ok, err = ValidateTOTP("00000000", secret, at, Options{Digits: 8}, 0)
	if err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	if ok {
		t.Fatal("unexpectedly accepted incorrect code")
	}
}

func TestGenerateSecret(t *testing.T) {
	secret, err := GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := decodeSecret(secret)
	if err != nil {
		t.Fatalf("generated secret is invalid: %v", err)
	}
	if len(decoded) != 20 {
		t.Fatalf("got %d secret bytes, want 20", len(decoded))
	}
}

func TestOTPAuthURIRoundTrip(t *testing.T) {
	original := Account{
		Kind:      TOTP,
		Issuer:    "Example Service",
		Account:   "alice@example.com",
		Secret:    b32("12345678901234567890"),
		Algorithm: SHA256,
		Digits:    8,
		Period:    30,
	}
	uri, err := BuildOTPAuthURI(original)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseOTPAuthURI(uri)
	if err != nil {
		t.Fatalf("parse generated URI %q: %v", uri, err)
	}
	if parsed.Kind != original.Kind || parsed.Issuer != original.Issuer || parsed.Account != original.Account ||
		parsed.Secret != original.Secret || parsed.Algorithm != original.Algorithm || parsed.Digits != original.Digits || parsed.Period != original.Period {
		t.Fatalf("round trip mismatch:\n got: %#v\nwant: %#v\nURI: %s", parsed, original, uri)
	}
}

func TestParseHOTPURIRequiresCounter(t *testing.T) {
	uri := fmt.Sprintf("otpauth://hotp/Example%%3Aalice?secret=%s&issuer=Example", b32("12345678901234567890"))
	if _, err := ParseOTPAuthURI(uri); err == nil {
		t.Fatal("expected missing HOTP counter to be rejected")
	}
}

func TestRejectInvalidInputs(t *testing.T) {
	if _, err := GenerateTOTP("not-a-valid-secret", time.Now(), Options{}); err == nil {
		t.Fatal("expected invalid secret to fail")
	}
	if _, err := GenerateHOTP(b32("12345678901234567890"), 0, Options{Digits: 7}); err == nil {
		t.Fatal("expected invalid digits to fail")
	}
	if _, err := ParseOTPAuthURI("otpauth://totp/Example?secret=ABC&secret=DEF"); err == nil {
		t.Fatal("expected duplicate secret parameters to fail")
	}
}

func TestNormalizeSecret(t *testing.T) {
	input := "jbsw y3dp-ehpk3pxp"
	got, err := NormalizeSecret(input)
	if err != nil {
		t.Fatalf("NormalizeSecret: %v", err)
	}
	if got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("NormalizeSecret = %q", got)
	}
}
