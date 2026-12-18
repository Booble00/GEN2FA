package otp

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Kind identifies the OTP counter model.
type Kind string

const (
	TOTP Kind = "totp"
	HOTP Kind = "hotp"
)

// Account describes one authenticator entry. Secret is a Base32 seed and must
// only be persisted inside the encrypted vault.
type Account struct {
	Kind      Kind
	Issuer    string
	Account   string
	Secret    string
	Algorithm Algorithm
	Digits    int
	Period    uint64
	Counter   uint64
}

// ParseOTPAuthURI parses standard otpauth://totp and otpauth://hotp URIs.
// Unknown query parameters are ignored for compatibility; duplicate known
// parameters are rejected to avoid ambiguous interpretations.
func ParseOTPAuthURI(raw string) (Account, error) {
	var result Account
	u, err := url.Parse(raw)
	if err != nil {
		return result, fmt.Errorf("otp: parse URI: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "otpauth") {
		return result, fmt.Errorf("otp: unsupported URI scheme")
	}
	kind := Kind(strings.ToLower(u.Host))
	if kind != TOTP && kind != HOTP {
		return result, fmt.Errorf("otp: URI type must be totp or hotp")
	}
	if u.User != nil || u.Fragment != "" || u.RawQuery == "" {
		return result, fmt.Errorf("otp: malformed otpauth URI")
	}

	labelEscaped := strings.TrimPrefix(u.EscapedPath(), "/")
	if labelEscaped == "" || strings.Contains(labelEscaped, "/") {
		return result, fmt.Errorf("otp: URI must contain one account label")
	}
	label, err := url.PathUnescape(labelEscaped)
	if err != nil || strings.TrimSpace(label) == "" {
		return result, fmt.Errorf("otp: invalid account label")
	}

	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return result, fmt.Errorf("otp: invalid query: %w", err)
	}
	known := []string{"secret", "issuer", "algorithm", "digits", "period", "counter"}
	for _, key := range known {
		if len(query[key]) > 1 {
			return result, fmt.Errorf("otp: duplicate %q parameter", key)
		}
	}
	get := func(key string) string {
		values := query[key]
		if len(values) == 1 {
			return values[0]
		}
		return ""
	}

	secret := get("secret")
	decoded, err := decodeSecret(secret)
	if err != nil {
		return result, fmt.Errorf("otp: invalid URI secret: %w", err)
	}
	// Store seeds in a normalized Base32 representation.
	secret = base32NoPadding.EncodeToString(decoded)

	pathIssuer, accountName, hasPathIssuer := strings.Cut(label, ":")
	if !hasPathIssuer {
		accountName = label
		pathIssuer = ""
	}
	issuer := get("issuer")
	if issuer != "" && pathIssuer != "" && issuer != pathIssuer {
		return result, fmt.Errorf("otp: issuer in label does not match issuer parameter")
	}
	if issuer == "" {
		issuer = pathIssuer
	}
	if strings.TrimSpace(accountName) == "" {
		return result, fmt.Errorf("otp: empty account name")
	}

	options := Options{Algorithm: Algorithm(get("algorithm"))}
	if value := get("digits"); value != "" {
		options.Digits, err = strconv.Atoi(value)
		if err != nil {
			return result, fmt.Errorf("otp: invalid digits")
		}
	}
	if value := get("period"); value != "" {
		options.Period, err = strconv.ParseUint(value, 10, 64)
		if err != nil || options.Period == 0 {
			return result, fmt.Errorf("otp: invalid period")
		}
	}
	if kind == HOTP {
		value := get("counter")
		if value == "" {
			return result, fmt.Errorf("otp: HOTP URI requires counter")
		}
		result.Counter, err = strconv.ParseUint(value, 10, 64)
		if err != nil {
			return result, fmt.Errorf("otp: invalid HOTP counter")
		}
	}
	options, err = NormalizeOptions(options)
	if err != nil {
		return result, err
	}

	return Account{
		Kind:      kind,
		Issuer:    issuer,
		Account:   accountName,
		Secret:    secret,
		Algorithm: options.Algorithm,
		Digits:    options.Digits,
		Period:    options.Period,
		Counter:   result.Counter,
	}, nil
}

// BuildOTPAuthURI creates a compatible otpauth:// URI for an Account.
func BuildOTPAuthURI(account Account) (string, error) {
	if account.Kind != TOTP && account.Kind != HOTP {
		return "", fmt.Errorf("otp: account type must be totp or hotp")
	}
	if strings.TrimSpace(account.Account) == "" {
		return "", fmt.Errorf("otp: account name is required")
	}
	decoded, err := decodeSecret(account.Secret)
	if err != nil {
		return "", err
	}
	options, err := NormalizeOptions(Options{
		Algorithm: account.Algorithm,
		Digits:    account.Digits,
		Period:    account.Period,
	})
	if err != nil {
		return "", err
	}

	label := account.Account
	if account.Issuer != "" {
		label = account.Issuer + ":" + account.Account
	}
	values := url.Values{}
	values.Set("secret", base32NoPadding.EncodeToString(decoded))
	if account.Issuer != "" {
		values.Set("issuer", account.Issuer)
	}
	values.Set("algorithm", string(options.Algorithm))
	values.Set("digits", strconv.Itoa(options.Digits))
	if account.Kind == TOTP {
		values.Set("period", strconv.FormatUint(options.Period, 10))
	} else {
		values.Set("counter", strconv.FormatUint(account.Counter, 10))
	}

	escapedLabel := url.PathEscape(label)
	u := url.URL{
		Scheme:  "otpauth",
		Host:    string(account.Kind),
		Path:    "/" + label,
		RawPath: "/" + escapedLabel,
	}
	u.RawQuery = values.Encode()
	return u.String(), nil
}
