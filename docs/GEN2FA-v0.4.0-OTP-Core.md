# GEN2FA v0.4.0 — OTP engine foundation

This package adds a standalone Go implementation of:

- HOTP (RFC 4226)
- TOTP (RFC 6238)
- HMAC-SHA1, HMAC-SHA256 and HMAC-SHA512
- 6- and 8-digit codes
- Configurable TOTP period (1–300 seconds; 30 seconds by default)
- TOTP validation with a bounded time window
- Random 160-bit Base32 secret generation
- Parsing and building `otpauth://totp` and `otpauth://hotp` URIs

It uses only the Go standard library. No `go.mod` changes or external dependencies are required.

## Install into the existing Wails project

1. Stop `wails3 dev` with `Ctrl+C`.
2. Back up the project or at least the `internal` directory.
3. Extract the ZIP into the project root (`AuthenticatorDesktop`). The archive contains `internal/otp/`.
4. Run:

```powershell
go test ./internal/otp -v
go test ./...
go vet ./...
```

## API overview

```go
secret, err := otp.GenerateSecret()

code, err := otp.GenerateTOTP(secret, time.Now(), otp.Options{})

hotpCode, err := otp.GenerateHOTP(secret, counter, otp.Options{})

valid, err := otp.ValidateTOTP(code, secret, time.Now(), otp.Options{}, 1)

account, err := otp.ParseOTPAuthURI(uri)
uri, err := otp.BuildOTPAuthURI(account)
```

`Options{}` defaults to SHA1, six digits and a 30-second period. HOTP ignores the period but shares the algorithm/digit options.

## Security and integration rules

- Store each account's seed only inside the already encrypted vault payload.
- Keep seed parsing, TOTP/HOTP generation and HOTP counter changes in Go.
- Never bind or return an account's `Secret` field to React.
- Return only display metadata and the current OTP code to React. Treat the displayed code as sensitive and short-lived.
- Do not log full `Account` values, URIs or secrets: `otpauth://` URIs contain the seed in plaintext.
- For HOTP, the counter is persistent account state. The UI integration must define an explicit advance/consumption action and persist the updated counter in the encrypted vault; generating a code alone does not increment it.
- URI parsing is not QR image scanning. QR decoding is a later frontend/import task; decoded text should be passed to `ParseOTPAuthURI` in Go.

## Validation notes

The tests include the published RFC 4226 HOTP vectors and RFC 6238 TOTP vectors for SHA1, SHA256 and SHA512. The tests validate algorithm correctness, not a complete security audit of the full application.
