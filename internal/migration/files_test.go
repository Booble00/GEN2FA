package migration

import (
	"errors"
	"strings"
	"testing"

	"gen2fa.local/desktop/internal/otp"
)

const testSecret = "JBSWY3DPEHPK3PXP"

func TestParseAegisPlainJSON(t *testing.T) {
	data := `{
  "version": 1,
  "header": {"slots": null, "params": null},
  "db": {"version": 1, "entries": [
    {"type":"totp","name":"user@example.com","issuer":"GitHub","info":{"secret":"` + testSecret + `","algo":"SHA1","digits":6,"period":30}},
    {"type":"hotp","name":"backup","issuer":"Example","info":{"secret":"` + testSecret + `","algo":"SHA256","digits":8,"counter":42}},
    {"type":"steam","name":"game","issuer":"Steam","info":{"secret":"` + testSecret + `","algo":"SHA1","digits":5,"period":30}}
  ]}
}`
	rows, err := ParseAuthenticatorFile("aegis.json", []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(rows))
	}
	if rows[0].Status != "ready" || rows[0].Account == nil || rows[0].Account.Kind != otp.TOTP {
		t.Fatalf("unexpected Aegis TOTP row: %#v", rows[0])
	}
	if rows[1].Status != "ready" || rows[1].Account == nil || rows[1].Account.Kind != otp.HOTP || rows[1].Account.Counter != 42 {
		t.Fatalf("unexpected Aegis HOTP row: %#v", rows[1])
	}
	if rows[2].Status != "unsupported" {
		t.Fatalf("Steam entry should be unsupported, got %q", rows[2].Status)
	}
}

func TestParseAegisEncryptedRejected(t *testing.T) {
	data := []byte(`{"version":1,"header":{"slots":[],"params":{}},"db":"AQIDBA=="}`)
	_, err := ParseAuthenticatorFile("aegis.json", data)
	if !errors.Is(err, ErrEncryptedImport) {
		t.Fatalf("got %v, want ErrEncryptedImport", err)
	}
}

func TestParseTwoFASPlainBackup(t *testing.T) {
	data := `{"services":[
	 {"name":"GitHub","secret":"` + testSecret + `","otp":{"label":"personal","account":"user@example.com","issuer":"GitHub","digits":6,"period":30,"algorithm":"SHA1","tokenType":"TOTP","source":"Manual"}},
	 {"name":"Example HOTP","secret":"` + testSecret + `","otp":{"label":"backup","account":"backup","issuer":"Example","digits":8,"algorithm":"SHA256","tokenType":"HOTP","counter":7}}
	]}`
	rows, err := ParseAuthenticatorFile("backup.2fas", []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Status != "ready" || rows[1].Status != "ready" {
		t.Fatalf("unexpected rows: %#v", rows)
	}
	if rows[0].Account.Account != "user@example.com" || rows[1].Account.Counter != 7 {
		t.Fatalf("account metadata not mapped correctly: %#v", rows)
	}
}

func TestParseTwoFASWithOTPAuthLink(t *testing.T) {
	uri := "otpauth://totp/Example:user%40example.com?secret=" + testSecret + "&issuer=Example&algorithm=SHA1&digits=6&period=30"
	data := `{"services":[{"name":"Example","secret":"ignored","otp":{"link":"` + uri + `"}}]}`
	rows, err := ParseAuthenticatorFile("backup.2fas", []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Status != "ready" || rows[0].Account.Issuer != "Example" {
		t.Fatalf("unexpected row: %#v", rows)
	}
}

func TestParseBitwardenJSON(t *testing.T) {
	uri := "otpauth://totp/GitHub:user%40example.com?secret=" + testSecret + "&issuer=GitHub&algorithm=SHA1&digits=6&period=30"
	data := `{"encrypted":false,"items":[{"favorite":false,"name":"GitHub","type":1,"login":{"totp":"` + uri + `","username":"user@example.com"}},{"name":"No OTP","type":1,"login":{"username":"user@example.com"}}]}`
	rows, err := ParseAuthenticatorFile("bitwarden.json", []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Status != "ready" || rows[0].Account.Issuer != "GitHub" {
		t.Fatalf("unexpected rows: %#v", rows)
	}
}

func TestParseBitwardenEncryptedJSONRejected(t *testing.T) {
	_, err := ParseAuthenticatorFile("bitwarden.json", []byte(`{"encrypted":true,"items":[]}`))
	if !errors.Is(err, ErrEncryptedImport) {
		t.Fatalf("got %v, want ErrEncryptedImport", err)
	}
}

func TestParseBitwardenCSV(t *testing.T) {
	uri := "otpauth://totp/Example:user%40example.com?secret=" + testSecret + "&issuer=Example&algorithm=SHA1&digits=6&period=30"
	data := "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n,,login,Example,,,0,,user@example.com,,\"" + uri + "\"\n"
	rows, err := ParseAuthenticatorFile("bitwarden.csv", []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Status != "ready" {
		t.Fatalf("unexpected rows: %#v", rows)
	}
}

func TestParseOTPAuthText(t *testing.T) {
	uri := "otpauth://hotp/Example:backup?secret=" + testSecret + "&issuer=Example&algorithm=SHA256&digits=8&counter=12"
	rows, err := ParseAuthenticatorFile("tokens.txt", []byte("# GEN2FA\n"+uri+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Status != "ready" || rows[0].Account.Kind != otp.HOTP || rows[0].Account.Counter != 12 {
		t.Fatalf("unexpected rows: %#v", rows)
	}
}

func TestParseAuthenticatorFileRejectsMalformedAndUnsupported(t *testing.T) {
	if _, err := ParseAuthenticatorFile("backup.exe", []byte("not supported")); !errors.Is(err, ErrUnsupportedImportFormat) {
		t.Fatalf("unexpected format error: %v", err)
	}
	if _, err := ParseAuthenticatorFile("aegis.json", []byte(`{"version":1,"db":`)); !errors.Is(err, ErrMalformedImport) {
		t.Fatalf("unexpected malformed JSON error: %v", err)
	}
	if _, err := ParseAuthenticatorFile("tokens.txt", []byte(strings.Repeat("x", MaxImportFileBytes+1))); !errors.Is(err, ErrMalformedImport) {
		t.Fatalf("oversized file was not rejected: %v", err)
	}
}

func TestParseLastPassAuthenticatorJSON(t *testing.T) {
	data := `{
  "version": 3,
  "accounts": [
    {"issuerName":"Original GitHub","originalIssuerName":"GitHub","userName":"alice","originalUserName":"alice@example.com","secret":"` + testSecret + `","timeStep":30,"digits":6,"isFavorite":true,"algorithm":"SHA1"},
    {"issuerName":"Example","userName":"backup","secret":"` + testSecret + `","timeStep":60,"digits":8,"algorithm":"SHA256"},
    {"issuerName":"Unsupported","userName":"legacy","secret":"` + testSecret + `","timeStep":30,"digits":9,"algorithm":"SHA1"}
  ],
  "folders": [{"id":1,"name":"Favorites"}]
}`
	rows, err := ParseAuthenticatorFile("LastPassAuthenticator.json", []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("got %d rows, want 3", len(rows))
	}
	if rows[0].Status != "ready" || rows[0].Account == nil || rows[0].Account.Issuer != "GitHub" || rows[0].Account.Account != "alice@example.com" {
		t.Fatalf("unexpected first LastPass account: %#v", rows[0])
	}
	if rows[1].Status != "ready" || rows[1].Account.Period != 60 || rows[1].Account.Digits != 8 || rows[1].Account.Algorithm != otp.SHA256 {
		t.Fatalf("unexpected second LastPass account: %#v", rows[1])
	}
	if rows[2].Status != "invalid" || rows[2].Account != nil {
		t.Fatalf("unsupported 9-digit account should be rejected safely: %#v", rows[2])
	}
}

func TestParseRaivoPlainJSON(t *testing.T) {
	data := `[
  {"kind":"TOTP","account":"alice@example.com","issuer":"GitHub","secret":"` + testSecret + `","timer":"30","digits":"6","counter":"0","algorithm":"SHA1"},
  {"kind":"HOTP","account":"backup","issuer":"Example","secret":"` + testSecret + `","timer":"30","digits":"8","counter":"42","algorithm":"SHA256"}
]`
	rows, err := ParseAuthenticatorFile("raivo-otp-export.json", []byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Status != "ready" || rows[1].Status != "ready" {
		t.Fatalf("unexpected Raivo rows: %#v", rows)
	}
	if rows[0].Account.Kind != otp.TOTP || rows[0].Account.Period != 30 {
		t.Fatalf("unexpected Raivo TOTP mapping: %#v", rows[0].Account)
	}
	if rows[1].Account.Kind != otp.HOTP || rows[1].Account.Counter != 42 || rows[1].Account.Digits != 8 {
		t.Fatalf("unexpected Raivo HOTP mapping: %#v", rows[1].Account)
	}
}

func TestParseRaivoRejectsMalformedEntriesAndOversizedArrays(t *testing.T) {
	rows, err := ParseAuthenticatorFile("raivo.json", []byte(`[{"kind":"STEAM","account":"game","issuer":"Steam","secret":"`+testSecret+`"}]`))
	if err != nil || len(rows) != 1 || rows[0].Status != "unsupported" {
		t.Fatalf("unexpected unsupported Raivo entry: %#v, err=%v", rows, err)
	}
	if _, err := ParseAuthenticatorFile("raivo.json", []byte(`[{`)); !errors.Is(err, ErrMalformedImport) {
		t.Fatalf("malformed Raivo JSON should be rejected: %v", err)
	}
}

func TestParseLastPassAuthenticatorJSONRejectsTooManyAccounts(t *testing.T) {
	var builder strings.Builder
	builder.WriteString(`{"version":3,"accounts":[`)
	for i := 0; i < MaxImportAccounts+1; i++ {
		if i > 0 {
			builder.WriteByte(',')
		}
		builder.WriteString(`{"issuerName":"Example","userName":"user","secret":"` + testSecret + `","timeStep":30,"digits":6,"algorithm":"SHA1"}`)
	}
	builder.WriteString(`]}`)
	if _, err := ParseAuthenticatorFile("lastpass.json", []byte(builder.String())); !errors.Is(err, ErrMalformedImport) {
		t.Fatalf("oversized LastPass export should be rejected: %v", err)
	}
}

func TestParseRaivoPlainJSONRejectsTooManyAccounts(t *testing.T) {
	var builder strings.Builder
	builder.WriteByte('[')
	for i := 0; i < MaxImportAccounts+1; i++ {
		if i > 0 {
			builder.WriteByte(',')
		}
		builder.WriteString(`{"kind":"TOTP","account":"user","issuer":"Example","secret":"` + testSecret + `","timer":"30","digits":"6","algorithm":"SHA1"}`)
	}
	builder.WriteByte(']')
	if _, err := ParseAuthenticatorFile("raivo.json", []byte(builder.String())); !errors.Is(err, ErrMalformedImport) {
		t.Fatalf("oversized Raivo export should be rejected: %v", err)
	}
}

func TestParseAegisCurrentDatabaseVersion3(t *testing.T) {
	data := `{"version":1,"header":{"slots":null,"params":null},"db":{"version":3,"entries":[{"type":"totp","name":"alice@example.com","issuer":"Example","info":{"secret":"` + testSecret + `","algo":"SHA1","digits":6,"period":30}}],"groups":[]}}`

	rows, err := ParseAuthenticatorFile("aegis.json", []byte(data))
	if err != nil {
		t.Fatalf("no se pudo importar Aegis database v3: %v", err)
	}

	if len(rows) != 1 || rows[0].Status != "ready" || rows[0].Account == nil {
		t.Fatalf("resultado inesperado para Aegis database v3: %#v", rows)
	}

	if rows[0].Account.Secret != testSecret {
		t.Fatal("la semilla importada no coincide")
	}
}
