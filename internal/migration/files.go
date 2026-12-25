// Package migration contains local, offline import adapters for authenticator
// backup formats. Parsed OTP seeds must remain in Go and must never be logged or
// returned to the frontend.
package migration

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"gen2fa.local/desktop/internal/otp"
)

const (
	MaxImportFileBytes = 12 << 20
	MaxImportAccounts  = 64
	maxImportField     = 4096
)

var (
	ErrUnsupportedImportFormat = errors.New("migration: unsupported import format")
	ErrEncryptedImport         = errors.New("migration: password-protected export is not supported in this release")
	ErrMalformedImport         = errors.New("migration: malformed import file")
)

// FileCandidate is one row in the safe preview. Account is held only in Go
// memory and is never serialized to the frontend.
type FileCandidate struct {
	Account *otp.Account
	Issuer  string
	Name    string
	Kind    string
	Algo    string
	Digits  int
	Period  uint64
	Counter uint64
	Status  string
	Message string
	Format  string
}

// ParseAuthenticatorFile detects and parses supported plaintext exports. It
// supports Aegis JSON, 2FAS .2fas, Bitwarden JSON/CSV, LastPass
// Authenticator JSON, decrypted Raivo JSON and newline-separated otpauth:// URIs.
func ParseAuthenticatorFile(filename string, data []byte) ([]FileCandidate, error) {
	if len(data) == 0 || len(data) > MaxImportFileBytes {
		return nil, fmt.Errorf("%w: file size is outside the allowed range", ErrMalformedImport)
	}
	if !utf8.Valid(data) {
		return nil, fmt.Errorf("%w: input is not valid UTF-8", ErrMalformedImport)
	}
	ext := strings.ToLower(filepath.Ext(filename))
	switch ext {
	case ".2fas":
		if IsTwoFASPasswordProtected(data) {
			return nil, ErrEncryptedImport
		}
		return parseTwoFAS(data)
	case ".csv":
		return parseBitwardenCSV(data)
	case ".txt", ".uri", ".otpauth":
		return parseOTPAuthText(data)
	case ".json", "":
		return parseJSONByShape(data)
	default:
		return nil, ErrUnsupportedImportFormat
	}
}

func parseJSONByShape(data []byte) ([]FileCandidate, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, ErrMalformedImport
	}
	if trimmed[0] == '[' {
		return parseRaivoJSON(data)
	}
	var root map[string]json.RawMessage
	if err := decodeSingleJSON(data, &root); err != nil {
		return nil, err
	}
	if _, ok := root["db"]; ok {
		return parseAegis(data)
	}
	if _, ok := root["services"]; ok {
		return parseTwoFAS(data)
	}
	if _, ok := root["items"]; ok {
		return parseBitwardenJSON(data)
	}
	if _, ok := root["accounts"]; ok {
		return parseLastPassJSON(data)
	}
	return nil, ErrUnsupportedImportFormat
}

// parseLastPassJSON handles the LastPass Authenticator "Transfer accounts"
// export. It intentionally ignores push-approval metadata and retains only
// TOTP records. Fields such as issuerName/originalIssuerName and
// userName/originalUserName have both appeared in exported files.
func parseLastPassJSON(data []byte) ([]FileCandidate, error) {
	var file struct {
		Version  int `json:"version"`
		Accounts []struct {
			IssuerName         string          `json:"issuerName"`
			OriginalIssuerName string          `json:"originalIssuerName"`
			UserName           string          `json:"userName"`
			OriginalUserName   string          `json:"originalUserName"`
			Secret             string          `json:"secret"`
			TimeStep           json.RawMessage `json:"timeStep"`
			Digits             json.RawMessage `json:"digits"`
			Algorithm          string          `json:"algorithm"`
		} `json:"accounts"`
	}
	if err := decodeSingleJSON(data, &file); err != nil {
		return nil, err
	}
	if file.Accounts == nil {
		return nil, fmt.Errorf("%w: LastPass accounts array is missing", ErrMalformedImport)
	}
	if len(file.Accounts) > MaxImportAccounts {
		return nil, fmt.Errorf("%w: more than %d accounts", ErrMalformedImport, MaxImportAccounts)
	}
	rows := make([]FileCandidate, 0, len(file.Accounts))
	for _, entry := range file.Accounts {
		digits, digitErr := rawInt(entry.Digits, otp.DefaultDigits)
		period, periodErr := rawUint(entry.TimeStep, otp.DefaultPeriod)
		if digitErr != nil || periodErr != nil {
			rows = append(rows, invalidCandidate("LastPass Authenticator", "Los parámetros OTP de una cuenta LastPass no son válidos."))
			continue
		}
		algorithm := strings.ToUpper(strings.TrimSpace(entry.Algorithm))
		if algorithm == "" {
			algorithm = string(otp.SHA1)
		}
		account := otp.Account{
			Kind:      otp.TOTP,
			Issuer:    firstNonEmpty(entry.OriginalIssuerName, entry.IssuerName),
			Account:   firstNonEmpty(entry.OriginalUserName, entry.UserName),
			Secret:    entry.Secret,
			Algorithm: otp.Algorithm(algorithm),
			Digits:    digits,
			Period:    period,
		}
		rows = append(rows, candidateFromAccount("LastPass Authenticator", account))
	}
	return rows, nil
}

// parseRaivoJSON handles the plaintext raivo-otp-export.json contained in a
// Raivo encrypted ZIP export. The ZIP must first be opened by the user with
// Raivo's own password; GEN2FA never attempts password guessing or decryption.
func parseRaivoJSON(data []byte) ([]FileCandidate, error) {
	var entries []struct {
		Kind      string          `json:"kind"`
		Account   string          `json:"account"`
		Issuer    string          `json:"issuer"`
		Secret    string          `json:"secret"`
		Algorithm string          `json:"algorithm"`
		Digits    json.RawMessage `json:"digits"`
		Timer     json.RawMessage `json:"timer"`
		Period    json.RawMessage `json:"period"`
		Counter   json.RawMessage `json:"counter"`
	}
	if err := decodeSingleJSON(data, &entries); err != nil {
		return nil, err
	}
	if len(entries) > MaxImportAccounts {
		return nil, fmt.Errorf("%w: more than %d entries", ErrMalformedImport, MaxImportAccounts)
	}
	rows := make([]FileCandidate, 0, len(entries))
	for _, entry := range entries {
		kind := otp.Kind(strings.ToLower(strings.TrimSpace(entry.Kind)))
		if kind != otp.TOTP && kind != otp.HOTP {
			row := invalidCandidate("Raivo", "El tipo de autenticador de esta entrada Raivo no es compatible.")
			row.Status = "unsupported"
			row.Issuer, row.Name = safeDisplay(entry.Issuer), safeDisplay(entry.Account)
			rows = append(rows, row)
			continue
		}
		digits, digitErr := rawInt(entry.Digits, otp.DefaultDigits)
		periodRaw := entry.Timer
		if len(periodRaw) == 0 {
			periodRaw = entry.Period
		}
		period, periodErr := rawUint(periodRaw, otp.DefaultPeriod)
		counter, counterErr := rawUint(entry.Counter, 0)
		if digitErr != nil || periodErr != nil || counterErr != nil {
			rows = append(rows, invalidCandidate("Raivo", "Los parámetros OTP de una entrada Raivo no son válidos."))
			continue
		}
		algorithm := strings.ToUpper(strings.TrimSpace(entry.Algorithm))
		if algorithm == "" {
			algorithm = string(otp.SHA1)
		}
		account := otp.Account{
			Kind: kind, Issuer: entry.Issuer, Account: entry.Account,
			Secret: entry.Secret, Algorithm: otp.Algorithm(algorithm),
			Digits: digits, Period: period, Counter: counter,
		}
		rows = append(rows, candidateFromAccount("Raivo", account))
	}
	return rows, nil
}

func parseAegis(data []byte) ([]FileCandidate, error) {
	var file struct {
		Version int             `json:"version"`
		Header  json.RawMessage `json:"header"`
		DB      json.RawMessage `json:"db"`
	}
	if err := decodeSingleJSON(data, &file); err != nil {
		return nil, err
	}
	if file.Version != 1 || len(file.DB) == 0 {
		return nil, fmt.Errorf("%w: unsupported Aegis vault version", ErrMalformedImport)
	}
	trimmedDB := bytes.TrimSpace(file.DB)
	if len(trimmedDB) == 0 || trimmedDB[0] == '"' {
		return nil, ErrEncryptedImport
	}
	var db struct {
		Version int               `json:"version"`
		Entries []json.RawMessage `json:"entries"`
	}
	if err := decodeSingleJSON(trimmedDB, &db); err != nil {
		return nil, err
	}
	if db.Version < 1 || db.Version > 3 || db.Entries == nil {
		return nil, fmt.Errorf("%w: unsupported Aegis database version", ErrMalformedImport)
	}
	if len(db.Entries) > MaxImportAccounts {
		return nil, fmt.Errorf("%w: more than %d entries", ErrMalformedImport, MaxImportAccounts)
	}
	rows := make([]FileCandidate, 0, len(db.Entries))
	for _, raw := range db.Entries {
		var entry struct {
			Type   string `json:"type"`
			Name   string `json:"name"`
			Issuer string `json:"issuer"`
			Info   struct {
				Secret  string          `json:"secret"`
				Algo    string          `json:"algo"`
				Digits  json.RawMessage `json:"digits"`
				Period  json.RawMessage `json:"period"`
				Counter json.RawMessage `json:"counter"`
			} `json:"info"`
		}
		if err := decodeSingleJSON(raw, &entry); err != nil {
			rows = append(rows, invalidCandidate("Aegis", "No se pudo interpretar una entrada del archivo Aegis."))
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(entry.Type))
		if kind == "steam" {
			row := invalidCandidate("Aegis", "El tipo Steam de Aegis utiliza un formato de código distinto y todavía no es compatible.")
			row.Status = "unsupported"
			row.Issuer, row.Name = safeDisplay(entry.Issuer), safeDisplay(entry.Name)
			rows = append(rows, row)
			continue
		}
		if kind != "totp" && kind != "hotp" {
			row := invalidCandidate("Aegis", "El tipo de autenticador de esta entrada Aegis no es compatible.")
			row.Status = "unsupported"
			row.Issuer, row.Name = safeDisplay(entry.Issuer), safeDisplay(entry.Name)
			rows = append(rows, row)
			continue
		}
		digits, digitErr := rawInt(entry.Info.Digits, 0)
		period, periodErr := rawUint(entry.Info.Period, 0)
		counter, counterErr := rawUint(entry.Info.Counter, 0)
		if digitErr != nil || periodErr != nil || counterErr != nil {
			rows = append(rows, invalidCandidate("Aegis", "Los parámetros OTP de una entrada Aegis no son válidos."))
			continue
		}
		account := otp.Account{
			Kind: otp.Kind(kind), Issuer: entry.Issuer, Account: entry.Name,
			Secret: entry.Info.Secret, Algorithm: otp.Algorithm(strings.ToUpper(entry.Info.Algo)),
			Digits: digits, Period: period, Counter: counter,
		}
		rows = append(rows, candidateFromAccount("Aegis", account))
	}
	return rows, nil
}

func parseTwoFAS(data []byte) ([]FileCandidate, error) {
	var file struct {
		Services []json.RawMessage `json:"services"`
	}
	if err := decodeSingleJSON(data, &file); err != nil {
		return nil, err
	}
	if file.Services == nil {
		return nil, fmt.Errorf("%w: 2FAS services array is missing", ErrMalformedImport)
	}
	if len(file.Services) > MaxImportAccounts {
		return nil, fmt.Errorf("%w: more than %d services", ErrMalformedImport, MaxImportAccounts)
	}
	rows := make([]FileCandidate, 0, len(file.Services))
	for _, raw := range file.Services {
		var entry struct {
			Name   string `json:"name"`
			Secret string `json:"secret"`
			OTP    struct {
				Label     string          `json:"label"`
				Account   string          `json:"account"`
				Issuer    string          `json:"issuer"`
				Digits    json.RawMessage `json:"digits"`
				Period    json.RawMessage `json:"period"`
				Counter   json.RawMessage `json:"counter"`
				Algorithm string          `json:"algorithm"`
				TokenType string          `json:"tokenType"`
				Link      string          `json:"link"`
			} `json:"otp"`
		}
		if err := decodeSingleJSON(raw, &entry); err != nil {
			rows = append(rows, invalidCandidate("2FAS", "No se pudo interpretar un servicio del archivo 2FAS."))
			continue
		}
		if strings.TrimSpace(entry.OTP.Link) != "" {
			account, err := otp.ParseOTPAuthURI(strings.TrimSpace(entry.OTP.Link))
			if err == nil {
				rows = append(rows, candidateFromAccount("2FAS", account))
				continue
			}
		}
		kind := otp.Kind(strings.ToLower(strings.TrimSpace(entry.OTP.TokenType)))
		if kind != otp.TOTP && kind != otp.HOTP {
			row := invalidCandidate("2FAS", "El tipo de código de este servicio 2FAS no es compatible.")
			row.Status = "unsupported"
			row.Issuer = safeDisplay(entry.OTP.Issuer)
			row.Name = safeDisplay(firstNonEmpty(entry.OTP.Account, entry.OTP.Label, entry.Name))
			rows = append(rows, row)
			continue
		}
		digits, digitErr := rawInt(entry.OTP.Digits, 0)
		period, periodErr := rawUint(entry.OTP.Period, 0)
		counter, counterErr := rawUint(entry.OTP.Counter, 0)
		if digitErr != nil || periodErr != nil || counterErr != nil {
			rows = append(rows, invalidCandidate("2FAS", "Los parámetros OTP de un servicio 2FAS no son válidos."))
			continue
		}
		accountName := firstNonEmpty(entry.OTP.Account, entry.OTP.Label, entry.Name)
		issuer := firstNonEmpty(entry.OTP.Issuer, entry.Name)
		account := otp.Account{
			Kind: kind, Issuer: issuer, Account: accountName, Secret: entry.Secret,
			Algorithm: otp.Algorithm(strings.ToUpper(entry.OTP.Algorithm)),
			Digits:    digits, Period: period, Counter: counter,
		}
		rows = append(rows, candidateFromAccount("2FAS", account))
	}
	return rows, nil
}

func parseBitwardenJSON(data []byte) ([]FileCandidate, error) {
	var file struct {
		Encrypted *bool `json:"encrypted"`
		Items     []struct {
			Name  string `json:"name"`
			Login struct {
				TOTP     string `json:"totp"`
				Username string `json:"username"`
			} `json:"login"`
		} `json:"items"`
	}
	if err := decodeSingleJSON(data, &file); err != nil {
		return nil, err
	}
	if file.Encrypted != nil && *file.Encrypted {
		return nil, ErrEncryptedImport
	}
	if file.Items == nil {
		return nil, fmt.Errorf("%w: Bitwarden items array is missing", ErrMalformedImport)
	}
	if len(file.Items) > MaxImportAccounts {
		return nil, fmt.Errorf("%w: more than %d items", ErrMalformedImport, MaxImportAccounts)
	}
	rows := make([]FileCandidate, 0, len(file.Items))
	for _, item := range file.Items {
		uri := strings.TrimSpace(item.Login.TOTP)
		if uri == "" {
			continue // Password-manager entries without a TOTP are not OTP accounts.
		}
		account, err := otp.ParseOTPAuthURI(uri)
		if err != nil {
			rows = append(rows, invalidCandidate("Bitwarden", "Un elemento Bitwarden contiene un URI OTP no válido."))
			continue
		}
		if account.Account == "" {
			account.Account = strings.TrimSpace(item.Login.Username)
		}
		if account.Issuer == "" {
			account.Issuer = strings.TrimSpace(item.Name)
		}
		rows = append(rows, candidateFromAccount("Bitwarden", account))
	}
	return rows, nil
}

func parseBitwardenCSV(data []byte) ([]FileCandidate, error) {
	reader := csv.NewReader(bytes.NewReader(data))
	reader.FieldsPerRecord = -1
	reader.LazyQuotes = false
	reader.TrimLeadingSpace = true
	headers, err := reader.Read()
	if err != nil {
		return nil, fmt.Errorf("%w: Bitwarden CSV header is missing", ErrMalformedImport)
	}
	indexes := make(map[string]int, len(headers))
	for index, header := range headers {
		indexes[strings.TrimSpace(header)] = index
	}
	totpIndex, ok := indexes["login_totp"]
	if !ok {
		return nil, fmt.Errorf("%w: Bitwarden CSV has no login_totp column", ErrMalformedImport)
	}
	nameIndex, hasName := indexes["name"]
	userIndex, hasUser := indexes["login_username"]
	rows := make([]FileCandidate, 0, 8)
	for {
		record, readErr := reader.Read()
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			return nil, fmt.Errorf("%w: malformed Bitwarden CSV row", ErrMalformedImport)
		}
		if len(record) <= totpIndex || strings.TrimSpace(record[totpIndex]) == "" {
			continue
		}
		if len(rows) >= MaxImportAccounts {
			return nil, fmt.Errorf("%w: more than %d OTP records", ErrMalformedImport, MaxImportAccounts)
		}
		account, parseErr := otp.ParseOTPAuthURI(strings.TrimSpace(record[totpIndex]))
		if parseErr != nil {
			rows = append(rows, invalidCandidate("Bitwarden CSV", "Una fila CSV contiene un URI OTP no válido."))
			continue
		}
		if account.Account == "" && hasUser && userIndex < len(record) {
			account.Account = strings.TrimSpace(record[userIndex])
		}
		if account.Issuer == "" && hasName && nameIndex < len(record) {
			account.Issuer = strings.TrimSpace(record[nameIndex])
		}
		rows = append(rows, candidateFromAccount("Bitwarden CSV", account))
	}
	return rows, nil
}

func parseOTPAuthText(data []byte) ([]FileCandidate, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	rows := make([]FileCandidate, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > maxImportField || !strings.HasPrefix(strings.ToLower(line), "otpauth://") {
			rows = append(rows, invalidCandidate("otpauth TXT", "Una línea no contiene un URI otpauth válido."))
			continue
		}
		account, err := otp.ParseOTPAuthURI(line)
		if err != nil {
			rows = append(rows, invalidCandidate("otpauth TXT", "No se pudo interpretar un URI otpauth."))
			continue
		}
		rows = append(rows, candidateFromAccount("otpauth TXT", account))
		if len(rows) > MaxImportAccounts {
			return nil, fmt.Errorf("%w: more than %d OTP records", ErrMalformedImport, MaxImportAccounts)
		}
	}
	return rows, nil
}

func candidateFromAccount(format string, account otp.Account) FileCandidate {
	row := FileCandidate{Format: format, Issuer: safeDisplay(account.Issuer), Name: safeDisplay(account.Account), Kind: string(account.Kind), Algo: string(account.Algorithm), Digits: account.Digits, Period: account.Period, Counter: account.Counter}
	if err := validateImportedAccount(&account); err != nil {
		row.Status = "invalid"
		row.Message = "Los datos de autenticación de esta entrada no superan la validación de GEN2FA."
		return row
	}
	row.Account = &account
	row.Status = "ready"
	row.Message = "Cuenta reconocida; se comprobarán duplicados antes de guardarla."
	return row
}

func validateImportedAccount(account *otp.Account) error {
	if account == nil || (account.Kind != otp.TOTP && account.Kind != otp.HOTP) {
		return errors.New("invalid kind")
	}
	if len(strings.TrimSpace(account.Issuer)) > 128 || len(strings.TrimSpace(account.Account)) == 0 || len(strings.TrimSpace(account.Account)) > 128 {
		return errors.New("invalid display metadata")
	}
	secret, err := otp.NormalizeSecret(account.Secret)
	if err != nil {
		return err
	}
	options, err := otp.NormalizeOptions(otp.Options{Algorithm: account.Algorithm, Digits: account.Digits, Period: account.Period})
	if err != nil {
		return err
	}
	account.Secret = secret
	account.Algorithm = options.Algorithm
	account.Digits = options.Digits
	account.Period = options.Period
	return nil
}

func invalidCandidate(format, message string) FileCandidate {
	return FileCandidate{Format: format, Status: "invalid", Message: message}
}

func safeDisplay(value string) string {
	value = strings.TrimSpace(value)
	runes := []rune(value)
	if len(runes) > 128 {
		return string(runes[:128])
	}
	return value
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func decodeSingleJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(target); err != nil {
		return fmt.Errorf("%w: invalid JSON", ErrMalformedImport)
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("%w: trailing JSON data", ErrMalformedImport)
	}
	return nil
}

func rawInt(raw json.RawMessage, fallback int) (int, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return fallback, nil
	}
	var number json.Number
	if err := json.Unmarshal(raw, &number); err == nil {
		value, err := strconv.Atoi(number.String())
		return value, err
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return 0, err
	}
	return strconv.Atoi(text)
}

func rawUint(raw json.RawMessage, fallback uint64) (uint64, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return fallback, nil
	}
	var number json.Number
	if err := json.Unmarshal(raw, &number); err == nil {
		return strconv.ParseUint(number.String(), 10, 64)
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return 0, err
	}
	return strconv.ParseUint(text, 10, 64)
}
