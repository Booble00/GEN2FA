package main

import (
	"bytes"
	"image/png"
	"testing"

	"gen2fa.local/desktop/internal/otp"

	"github.com/piglig/go-qr/v2"
)

func TestQRExportOTPAuthPNGDecodesToOriginalAccount(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("UnlockWithPassword: %v", err)
	}

	tests := []struct {
		name      string
		kind      string
		issuer    string
		account   string
		algorithm string
		digits    int
		period    uint64
		counter   string
	}{
		{
			name:      "TOTP personalizado",
			kind:      "totp",
			issuer:    "Example",
			account:   "alice@example.com",
			algorithm: "SHA256",
			digits:    8,
			period:    45,
			counter:   "0",
		},
		{
			name:      "HOTP",
			kind:      "hotp",
			issuer:    "Hardware",
			account:   "security-token",
			algorithm: "SHA512",
			digits:    8,
			period:    30,
			counter:   "12345",
		},
	}

	service := NewQRExportService(vault)

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			secret, err := otp.GenerateSecret()
			if err != nil {
				t.Fatalf("GenerateSecret: %v", err)
			}

			view, err := vault.AddAccount(
				test.kind,
				test.issuer,
				test.account,
				secret,
				test.algorithm,
				test.digits,
				test.period,
				test.counter,
			)
			if err != nil {
				t.Fatalf("AddAccount: %v", err)
			}

			result, err := service.GenerateOTPAuthQR(view.ID, true)
			if err != nil {
				t.Fatalf("GenerateOTPAuthQR: %v", err)
			}

			if len(result.QRs) != 1 {
				t.Fatalf(
					"expected one QR image, got %d",
					len(result.QRs),
				)
			}

			pngData := result.QRs[0].PNG
			defer wipeQRExportBytes(pngData)

			img, err := png.Decode(bytes.NewReader(pngData))
			if err != nil {
				t.Fatalf("decode PNG: %v", err)
			}
			defer wipeQRImage(img)

			decoded, err := qr.Decode(img)
			if err != nil {
				t.Fatalf("decode QR: %v", err)
			}

			parsed, err := otp.ParseOTPAuthURI(decoded.Text)
			decoded.Text = ""

			if err != nil {
				t.Fatalf("ParseOTPAuthURI: %v", err)
			}
			defer func() {
				parsed.Secret = ""
			}()

			if parsed.Kind != otp.Kind(test.kind) {
				t.Errorf(
					"Kind = %q; expected %q",
					parsed.Kind,
					test.kind,
				)
			}

			if parsed.Issuer != test.issuer {
				t.Errorf(
					"Issuer = %q; expected %q",
					parsed.Issuer,
					test.issuer,
				)
			}

			if parsed.Account != test.account {
				t.Errorf(
					"Account = %q; expected %q",
					parsed.Account,
					test.account,
				)
			}

			if parsed.Secret != secret {
				t.Error("decoded secret differs from the original seed")
			}

			if parsed.Algorithm != otp.Algorithm(test.algorithm) {
				t.Errorf(
					"Algorithm = %q; expected %q",
					parsed.Algorithm,
					test.algorithm,
				)
			}

			if parsed.Digits != test.digits {
				t.Errorf(
					"Digits = %d; expected %d",
					parsed.Digits,
					test.digits,
				)
			}

			if parsed.Period != test.period {
				t.Errorf(
					"Period = %d; expected %d",
					parsed.Period,
					test.period,
				)
			}

			expectedCounter := uint64(0)
			if test.kind == "hotp" {
				expectedCounter = 12345
			}

			if parsed.Counter != expectedCounter {
				t.Errorf(
					"Counter = %d; expected %d",
					parsed.Counter,
					expectedCounter,
				)
			}
		})
	}
}
