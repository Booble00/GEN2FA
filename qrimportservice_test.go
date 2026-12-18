package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/draw"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gen2fa.local/desktop/internal/migration"
	"gen2fa.local/desktop/internal/otp"
	"github.com/piglig/go-qr/v2"
)

const qrImportTestSecret = "JBSWY3DPEHPK3PXP"

func writeQRImportTestImage(t *testing.T, path string, contents []string) {
	t.Helper()
	codes := make([]image.Image, 0, len(contents))
	for _, content := range contents {
		code, err := qr.Encode(content)
		if err != nil {
			t.Fatalf("encode QR: %v", err)
		}
		img, err := code.Image(qr.WithScale(6), qr.WithQuietZone(4))
		if err != nil {
			t.Fatalf("render QR: %v", err)
		}
		codes = append(codes, img)
	}
	if len(codes) == 1 {
		var buf bytes.Buffer
		code, _ := qr.Encode(contents[0])
		png, err := code.PNG(qr.WithScale(6), qr.WithQuietZone(4))
		if err != nil {
			t.Fatalf("encode PNG: %v", err)
		}
		buf.Write(png)
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatalf("write QR image: %v", err)
		}
		return
	}
	width := 0
	height := 0
	for _, img := range codes {
		width += img.Bounds().Dx()
		if img.Bounds().Dy() > height {
			height = img.Bounds().Dy()
		}
	}
	canvas := image.NewRGBA(image.Rect(0, 0, width, height))
	draw.Draw(canvas, canvas.Bounds(), image.White, image.Point{}, draw.Src)
	x := 0
	for _, img := range codes {
		draw.Draw(canvas, img.Bounds().Add(image.Pt(x, 0)), img, image.Point{}, draw.Over)
		x += img.Bounds().Dx()
	}
	// Encode the composed image through the standard PNG encoder.
	file, err := os.Create(path)
	if err != nil {
		t.Fatalf("create QR image: %v", err)
	}
	defer file.Close()
	if err := encodeQRImportTestPNG(file, canvas); err != nil {
		t.Fatalf("encode composed PNG: %v", err)
	}
}

func TestQRImportScanParsesOTPWithoutLeakingSeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auth.png")
	uri := "otpauth://totp/Example:alice%40example.com?secret=" + qrImportTestSecret + "&issuer=Example&algorithm=SHA1&digits=6&period=30"
	writeQRImportTestImage(t, path, []string{uri})

	items, err := scanQRImage(path)
	if err != nil {
		t.Fatalf("scanQRImage: %v", err)
	}
	if len(items) != 1 || items[0].account == nil {
		t.Fatalf("expected one parsed account, got %#v", items)
	}
	if items[0].preview.Status != "invalid" {
		t.Fatalf("scanner should leave validity undecided until checking vault duplicates, got %q", items[0].preview.Status)
	}
	if items[0].account.Secret != qrImportTestSecret {
		t.Fatalf("parsed seed mismatch: %q", items[0].account.Secret)
	}
	if strings.Contains(items[0].preview.Account, qrImportTestSecret) || strings.Contains(items[0].preview.Issuer, qrImportTestSecret) {
		t.Fatal("preview leaked seed")
	}
	encodedPreview, err := json.Marshal(items[0].preview)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encodedPreview, []byte(qrImportTestSecret)) || bytes.Contains(encodedPreview, []byte("secret")) {
		t.Fatalf("serialized preview exposes secret-related data: %s", encodedPreview)
	}
}

func TestQRImportScanReadsMultipleSymbols(t *testing.T) {
	path := filepath.Join(t.TempDir(), "multiple.png")
	first := "otpauth://totp/Example:alice%40example.com?secret=" + qrImportTestSecret + "&issuer=Example"
	second := "otpauth://totp/Example:bob%40example.com?secret=" + qrImportTestSecret + "&issuer=Example"
	writeQRImportTestImage(t, path, []string{first, second})

	items, err := scanQRImage(path)
	if err != nil {
		t.Fatalf("scanQRImage: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected two QR symbols, got %d", len(items))
	}
	accounts := make(map[string]bool)
	for i := range items {
		if items[i].account == nil {
			t.Fatalf("symbol %d was not parsed: %#v", i, items[i].preview)
		}
		accounts[items[i].account.Account] = true
		items[i].account.Secret = ""
	}
	if !accounts["alice@example.com"] || !accounts["bob@example.com"] {
		t.Fatalf("unexpected accounts decoded: %#v", accounts)
	}
}

func TestQRImportScanRejectsMalformedGoogleMigration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "migration.png")
	writeQRImportTestImage(t, path, []string{"otpauth-migration://offline?data=not-decoded-in-this-version"})
	items, err := scanQRImage(path)
	if err != nil {
		t.Fatalf("scanQRImage: %v", err)
	}
	if len(items) != 1 || items[0].preview.Status != "invalid" || items[0].account != nil {
		t.Fatalf("expected malformed migration QR to be invalid: %#v", items)
	}
}

func appendQRTestVarint(dst []byte, value uint64) []byte {
	for value >= 0x80 {
		dst = append(dst, byte(value)|0x80)
		value >>= 7
	}
	return append(dst, byte(value))
}

func appendQRTestBytes(dst []byte, field int, value []byte) []byte {
	dst = appendQRTestVarint(dst, uint64(field<<3|2))
	dst = appendQRTestVarint(dst, uint64(len(value)))
	return append(dst, value...)
}

func appendQRTestInteger(dst []byte, field int, value uint64) []byte {
	dst = appendQRTestVarint(dst, uint64(field<<3))
	return appendQRTestVarint(dst, value)
}

func googleMigrationTestURI(batchSize, batchIndex, batchID uint64, names ...string) string {
	var payload []byte
	for _, name := range names {
		var account []byte
		account = appendQRTestBytes(account, 1, []byte("0123456789abcdef0123"))
		account = appendQRTestBytes(account, 2, []byte(name))
		account = appendQRTestBytes(account, 3, []byte("Example"))
		account = appendQRTestInteger(account, 4, 1) // SHA1
		account = appendQRTestInteger(account, 5, 1) // 6 digits
		account = appendQRTestInteger(account, 6, 2) // TOTP
		payload = appendQRTestBytes(payload, 1, account)
	}
	payload = appendQRTestInteger(payload, 2, 1) // version
	payload = appendQRTestInteger(payload, 3, batchSize)
	payload = appendQRTestInteger(payload, 4, batchIndex)
	payload = appendQRTestInteger(payload, 5, batchID)
	encoded := base64.RawStdEncoding.EncodeToString(payload)
	return "otpauth-migration://offline?data=" + url.QueryEscape(encoded)
}

func TestQRImportScanParsesGoogleMigrationAccounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "google-migration.png")
	uri := googleMigrationTestURI(1, 0, 123, "alice@example.com", "bob@example.com")
	writeQRImportTestImage(t, path, []string{uri})

	items, err := scanQRImage(path)
	if err != nil {
		t.Fatalf("scanQRImage: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("expected two imported candidates, got %d", len(items))
	}
	if items[0].account == nil || items[1].account == nil || items[0].ref.Entry == items[1].ref.Entry {
		t.Fatalf("expected separate migration account entries: %#v", items)
	}
	if items[0].account.Account != "alice@example.com" || items[1].account.Account != "bob@example.com" {
		t.Fatalf("unexpected migration accounts: %#v / %#v", items[0].account, items[1].account)
	}
	encodedPreview, err := json.Marshal([]QRImportPreview{items[0].preview, items[1].preview})
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encodedPreview, []byte(qrImportTestSecret)) || bytes.Contains(encodedPreview, []byte("0123456789abcdef0123")) {
		t.Fatalf("Google migration preview exposed raw seed data: %s", encodedPreview)
	}
	for i := range items {
		items[i].account.Secret = ""
	}
}

func TestValidateGoogleMigrationShardsRequiresEveryPart(t *testing.T) {
	digestA := [32]byte{1}
	digestB := [32]byte{2}
	items := []qrScannedItem{
		{preview: QRImportPreview{Status: "invalid"}, account: &otp.Account{Secret: qrImportTestSecret}, migration: &migration.GoogleBatch{ID: 55, Size: 2, Index: 0, Digest: digestA}},
	}
	validateGoogleMigrationShards(items)
	if items[0].preview.Status != "unsupported" || items[0].account != nil || items[0].preview.Message == "" {
		t.Fatalf("incomplete migration should be blocked and cleared: %#v", items[0])
	}

	complete := []qrScannedItem{
		{preview: QRImportPreview{Status: "invalid"}, account: &otp.Account{Secret: qrImportTestSecret}, migration: &migration.GoogleBatch{ID: 56, Size: 2, Index: 0, Digest: digestA}},
		{preview: QRImportPreview{Status: "invalid"}, account: &otp.Account{Secret: qrImportTestSecret}, migration: &migration.GoogleBatch{ID: 56, Size: 2, Index: 1, Digest: digestB}},
	}
	validateGoogleMigrationShards(complete)
	for i := range complete {
		if complete[i].preview.Status != "invalid" || complete[i].account == nil {
			t.Fatalf("complete migration was incorrectly blocked: %#v", complete[i])
		}
		complete[i].account.Secret = ""
	}
}

func TestQRImportGoogleMigrationCombinesAllSelectedShards(t *testing.T) {
	directory := t.TempDir()
	firstPath := filepath.Join(directory, "google-part-1.png")
	secondPath := filepath.Join(directory, "google-part-2.png")
	writeQRImportTestImage(t, firstPath, []string{googleMigrationTestURI(2, 0, 8080, "alice@example.com")})
	writeQRImportTestImage(t, secondPath, []string{googleMigrationTestURI(2, 1, 8080, "bob@example.com")})

	first, err := scanQRImage(firstPath)
	if err != nil {
		t.Fatalf("scan first shard: %v", err)
	}
	second, err := scanQRImage(secondPath)
	if err != nil {
		t.Fatalf("scan second shard: %v", err)
	}
	complete := append(first, second...)
	validateGoogleMigrationShards(complete)
	if len(complete) != 2 || complete[0].account == nil || complete[1].account == nil {
		t.Fatalf("complete two-part export was blocked: %#v", complete)
	}
	for i := range complete {
		complete[i].account.Secret = ""
	}

	validateGoogleMigrationShards(first)
	if len(first) != 1 || first[0].account != nil || first[0].preview.Status != "unsupported" {
		t.Fatalf("a single selected shard should be rejected as incomplete: %#v", first)
	}
}

func TestValidateGoogleMigrationShardsRejectsConflictingParts(t *testing.T) {
	items := []qrScannedItem{
		{preview: QRImportPreview{Status: "invalid"}, account: &otp.Account{Secret: qrImportTestSecret}, migration: &migration.GoogleBatch{ID: 77, Size: 2, Index: 0, Digest: [32]byte{1}}},
		{preview: QRImportPreview{Status: "invalid"}, account: &otp.Account{Secret: qrImportTestSecret}, migration: &migration.GoogleBatch{ID: 77, Size: 2, Index: 0, Digest: [32]byte{9}}},
	}
	validateGoogleMigrationShards(items)
	for i := range items {
		if items[i].preview.Status != "invalid" || items[i].account != nil {
			t.Fatalf("conflicting shard was not blocked: %#v", items[i])
		}
	}
}

func TestQRImportScanRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "large.png")
	if err := os.WriteFile(path, bytes.Repeat([]byte{0}, maxQRFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := scanQRImage(path); err == nil {
		t.Fatal("expected oversized file to be rejected")
	}
}

func TestQRImportDuplicateHelpers(t *testing.T) {
	candidate := otp.Account{Kind: otp.TOTP, Issuer: "Example", Account: "alice@example.com", Secret: qrImportTestSecret}
	if !duplicateInBatch([]otp.Account{candidate}, candidate) {
		t.Fatal("expected same batch account to be duplicate")
	}
	if duplicateInBatch(nil, candidate) {
		t.Fatal("unexpected duplicate in empty batch")
	}
}
