// Package otp implements HOTP (RFC 4226) and TOTP (RFC 6238).
//
// Secrets passed to this package are Base32-encoded OTP seeds. Callers should
// keep them inside the Go backend and never send them to the frontend.
package otp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"strings"
	"time"
)

// Algorithm identifies the HMAC digest used by HOTP/TOTP.
type Algorithm string

const (
	SHA1   Algorithm = "SHA1"
	SHA256 Algorithm = "SHA256"
	SHA512 Algorithm = "SHA512"
)

// Options controls the output and time step of an OTP.
// Zero values select the interoperable defaults: SHA1, 6 digits, 30 seconds.
type Options struct {
	Algorithm Algorithm
	Digits    int
	Period    uint64
}

const (
	DefaultDigits = 6
	DefaultPeriod = uint64(30)
	MaxPeriod     = uint64(300)
	MinSecretSize = 10  // 80 bits; newly generated seeds use 160 bits.
	MaxSecretSize = 128 // Prevent unreasonable imported inputs.
	MaxWindow     = uint(10)
)

var (
	ErrInvalidSecret  = errors.New("otp: invalid Base32 secret")
	ErrInvalidOptions = errors.New("otp: invalid options")
	ErrInvalidCode    = errors.New("otp: invalid code")
)

var base32NoPadding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NormalizeOptions fills defaults and validates the options.
func NormalizeOptions(options Options) (Options, error) {
	if options.Algorithm == "" {
		options.Algorithm = SHA1
	}
	options.Algorithm = Algorithm(strings.ToUpper(string(options.Algorithm)))
	switch options.Algorithm {
	case SHA1, SHA256, SHA512:
	default:
		return Options{}, fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidOptions, options.Algorithm)
	}

	if options.Digits == 0 {
		options.Digits = DefaultDigits
	}
	if options.Digits != 6 && options.Digits != 8 {
		return Options{}, fmt.Errorf("%w: digits must be 6 or 8", ErrInvalidOptions)
	}

	if options.Period == 0 {
		options.Period = DefaultPeriod
	}
	if options.Period > MaxPeriod {
		return Options{}, fmt.Errorf("%w: period must be between 1 and %d seconds", ErrInvalidOptions, MaxPeriod)
	}
	return options, nil
}

// GenerateSecret creates a cryptographically random 160-bit Base32 seed.
func GenerateSecret() (string, error) {
	secret := make([]byte, 20)
	if _, err := rand.Read(secret); err != nil {
		return "", fmt.Errorf("otp: generate secret: %w", err)
	}
	return base32NoPadding.EncodeToString(secret), nil
}

// GenerateHOTP generates one counter-based OTP (RFC 4226).
func GenerateHOTP(secret string, counter uint64, options Options) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	options, err = NormalizeOptions(options)
	if err != nil {
		return "", err
	}
	return hotp(key, counter, options)
}

// GenerateTOTP generates a time-based OTP (RFC 6238) for the supplied instant.
func GenerateTOTP(secret string, at time.Time, options Options) (string, error) {
	key, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	options, err = NormalizeOptions(options)
	if err != nil {
		return "", err
	}
	unix := at.Unix()
	if unix < 0 {
		return "", fmt.Errorf("%w: time before Unix epoch", ErrInvalidOptions)
	}
	counter := uint64(unix) / options.Period
	return hotp(key, counter, options)
}

// ValidateTOTP checks a TOTP with a symmetric +/- window measured in periods.
// A window of 0 accepts only the current period. The maximum supported window
// is deliberately bounded to avoid unexpectedly broad acceptance.
func ValidateTOTP(code, secret string, at time.Time, options Options, window uint) (bool, error) {
	if window > MaxWindow {
		return false, fmt.Errorf("%w: validation window exceeds %d", ErrInvalidOptions, MaxWindow)
	}
	options, err := NormalizeOptions(options)
	if err != nil {
		return false, err
	}
	if len(code) != options.Digits || !isASCIIDigits(code) {
		return false, ErrInvalidCode
	}
	unix := at.Unix()
	if unix < 0 {
		return false, fmt.Errorf("%w: time before Unix epoch", ErrInvalidOptions)
	}
	current := int64(uint64(unix) / options.Period)
	for offset := -int64(window); offset <= int64(window); offset++ {
		if offset > 0 && current > int64(^uint64(0)>>1)-offset {
			continue
		}
		step := current + offset
		if step < 0 {
			continue
		}
		candidate, genErr := GenerateHOTP(secret, uint64(step), options)
		if genErr != nil {
			return false, genErr
		}
		if subtle.ConstantTimeCompare([]byte(code), []byte(candidate)) == 1 {
			return true, nil
		}
	}
	return false, nil
}

func hotp(key []byte, counter uint64, options Options) (string, error) {
	newHash, err := hashFactory(options.Algorithm)
	if err != nil {
		return "", err
	}
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)

	mac := hmac.New(newHash, key)
	if _, err := mac.Write(message[:]); err != nil {
		return "", fmt.Errorf("otp: calculate HMAC: %w", err)
	}
	digest := mac.Sum(nil)
	offset := int(digest[len(digest)-1] & 0x0f)
	if offset+4 > len(digest) {
		return "", errors.New("otp: invalid dynamic truncation offset")
	}
	binaryCode := (uint32(digest[offset])&0x7f)<<24 |
		(uint32(digest[offset+1])&0xff)<<16 |
		(uint32(digest[offset+2])&0xff)<<8 |
		(uint32(digest[offset+3]) & 0xff)

	modulus := uint32(math.Pow10(options.Digits))
	value := binaryCode % modulus
	return fmt.Sprintf("%0*d", options.Digits, value), nil
}

func hashFactory(algorithm Algorithm) (func() hash.Hash, error) {
	switch algorithm {
	case SHA1:
		return sha1.New, nil
	case SHA256:
		return sha256.New, nil
	case SHA512:
		return sha512.New, nil
	default:
		return nil, fmt.Errorf("%w: unsupported algorithm %q", ErrInvalidOptions, algorithm)
	}
}

func decodeSecret(secret string) ([]byte, error) {
	// Spaces and hyphens are commonly inserted for readability when users
	// transfer a secret manually. All other non-Base32 characters are rejected.
	clean := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '-' {
			return -1
		}
		return r
	}, secret)
	clean = strings.TrimRight(strings.ToUpper(clean), "=")
	if clean == "" {
		return nil, ErrInvalidSecret
	}
	decoded, err := base32NoPadding.DecodeString(clean)
	if err != nil || len(decoded) < MinSecretSize || len(decoded) > MaxSecretSize {
		return nil, ErrInvalidSecret
	}
	return decoded, nil
}

func isASCIIDigits(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}

// NormalizeSecret validates a Base32 OTP seed and returns its canonical
// uppercase, unpadded representation. Callers must store the result only in
// the encrypted vault and must never expose it in logs or UI responses.
func NormalizeSecret(secret string) (string, error) {
	decoded, err := decodeSecret(secret)
	if err != nil {
		return "", err
	}
	defer func() {
		for i := range decoded {
			decoded[i] = 0
		}
	}()
	return base32NoPadding.EncodeToString(decoded), nil
}
