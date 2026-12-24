package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"gen2fa.local/desktop/internal/backupfile"
	"gen2fa.local/desktop/internal/otp"
	"gen2fa.local/desktop/internal/vaultcrypto"
	"gen2fa.local/desktop/internal/vaultstore"
)

var (
	errVaultExists        = errors.New("ya existe una bóveda GEN2FA en este perfil de Windows")
	errNoPendingSetup     = errors.New("no hay una creación de bóveda pendiente")
	errVaultNotFound      = errors.New("todavía no existe una bóveda GEN2FA")
	errVaultAlreadyOpen   = errors.New("la bóveda ya está desbloqueada")
	errVaultLocked        = errors.New("desbloquea la bóveda para gestionar autenticadores")
	errVaultChanged       = errors.New("el archivo de la bóveda cambió desde que se desbloqueó; bloquea y vuelve a desbloquearla")
	errStorageUnavailable = errors.New("no se puede acceder al almacenamiento de GEN2FA")
)

const (
	vaultPayloadVersion       = 2
	legacyVaultPayloadVersion = 1
	maxAccounts               = 2000
	maxAccountField           = 128
)

type vaultPayload struct {
	SchemaVersion int            `json:"schema_version"`
	Accounts      []vaultAccount `json:"accounts"`
	Groups        []vaultGroup   `json:"groups"`
}

type vaultGroup struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Icon      string `json:"icon"`
	SortOrder int    `json:"sort_order"`
}

// vaultAccount is persisted only inside the encrypted payload. Secret is never
// included in AccountView or any response returned to the frontend.
type vaultAccount struct {
	ID         string        `json:"id"`
	Issuer     string        `json:"issuer"`
	Account    string        `json:"account"`
	Kind       otp.Kind      `json:"kind"`
	Secret     string        `json:"secret"`
	Algorithm  otp.Algorithm `json:"algorithm"`
	Digits     int           `json:"digits"`
	Period     uint64        `json:"period"`
	Counter    uint64        `json:"counter"`
	Favorite   bool          `json:"favorite"`
	CreatedAt  int64         `json:"created_at"`
	CustomName string        `json:"custom_name,omitempty"`
	Icon       string        `json:"icon,omitempty"`
	SortOrder  int           `json:"sort_order"`
	GroupID    string        `json:"group_id,omitempty"`
	Tags       []string      `json:"tags,omitempty"`
}

// AccountView contains display-safe account metadata and a freshly calculated
// OTP. It intentionally has no Secret field.
type AccountView struct {
	ID               string   `json:"id"`
	Issuer           string   `json:"issuer"`
	Account          string   `json:"account"`
	Kind             string   `json:"kind"`
	Code             string   `json:"code"`
	Algorithm        string   `json:"algorithm"`
	Digits           int      `json:"digits"`
	Period           uint64   `json:"period"`
	RemainingSeconds int      `json:"remainingSeconds"`
	Counter          string   `json:"counter"`
	Favorite         bool     `json:"favorite"`
	CustomName       string   `json:"customName"`
	Icon             string   `json:"icon"`
	SortOrder        int      `json:"sortOrder"`
	GroupID          string   `json:"groupId"`
	Tags             []string `json:"tags"`
}

// VaultService is the only bridge between the UI and the encrypted vault.
// Plaintext, the DEK, and the serialized envelope remain inside Go memory.
type VaultService struct {
	mu              sync.Mutex
	configDir       string
	pendingEnvelope []byte
	sessionPayload  []byte
	sessionDEK      []byte
	sessionEnvelope []byte
}

func NewVaultService() *VaultService {
	configDir, _ := os.UserConfigDir()
	return newVaultServiceAt(configDir)
}

func newVaultServiceAt(configDir string) *VaultService {
	return &VaultService{configDir: configDir}
}

// GetStatus reports non-sensitive vault state. It never returns file paths,
// secrets, recovery material, or decrypted payloads.
func (s *VaultService) GetStatus() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	path, pathErr := s.vaultPath()
	vaultExists := false
	storageReady := pathErr == nil
	if pathErr == nil {
		var err error
		vaultExists, err = vaultstore.Exists(path)
		if err != nil {
			storageReady = false
		}
	}

	return map[string]bool{
		"vaultExists":  vaultExists,
		"unlocked":     len(s.sessionPayload) > 0 && len(s.sessionDEK) == 32,
		"setupPending": len(s.pendingEnvelope) > 0,
		"storageReady": storageReady,
	}
}

// CreateVault prepares a new encrypted empty vault but does not write it yet.
// The returned recovery code is shown once to the user. Persistence only takes
// place after ConfirmRecoverySaved is called from the confirmation UI.
func (s *VaultService) CreateVault(masterPassword string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.pendingEnvelope) > 0 {
		return "", errors.New("ya hay una configuración de bóveda pendiente")
	}
	if len(s.sessionPayload) > 0 {
		return "", errVaultAlreadyOpen
	}

	path, err := s.vaultPath()
	if err != nil {
		return "", err
	}
	exists, err := vaultstore.Exists(path)
	if err != nil {
		return "", fmt.Errorf("%w: %v", errStorageUnavailable, err)
	}
	if exists {
		return "", errVaultExists
	}

	payload, err := json.Marshal(vaultPayload{
		SchemaVersion: vaultPayloadVersion,
		Accounts:      []vaultAccount{},
		Groups:        []vaultGroup{},
	})
	if err != nil {
		return "", fmt.Errorf("preparar contenido inicial de bóveda: %w", err)
	}

	envelope, recoveryCode, err := vaultcrypto.Create(payload, masterPassword)
	wipeBytes(payload)
	if err != nil {
		return "", err
	}
	s.pendingEnvelope = envelope
	return recoveryCode, nil
}

// ConfirmRecoverySaved commits the pending encrypted envelope to disk.
func (s *VaultService) ConfirmRecoverySaved() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.pendingEnvelope) == 0 {
		return errNoPendingSetup
	}
	path, err := s.vaultPath()
	if err != nil {
		return err
	}
	if err := vaultstore.CreateNewAtomic(path, s.pendingEnvelope); err != nil {
		return fmt.Errorf("guardar bóveda cifrada: %w", err)
	}
	wipeBytes(s.pendingEnvelope)
	s.pendingEnvelope = nil
	return nil
}

func (s *VaultService) CancelPendingSetup() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	wipeBytes(s.pendingEnvelope)
	s.pendingEnvelope = nil
	return nil
}

func (s *VaultService) UnlockWithPassword(masterPassword string) error {
	return s.unlock(func(data []byte) ([]byte, []byte, error) {
		return vaultcrypto.OpenWithPasswordAndKey(data, masterPassword)
	})
}

func (s *VaultService) UnlockWithRecoveryCode(recoveryCode string) error {
	return s.unlock(func(data []byte) ([]byte, []byte, error) {
		return vaultcrypto.OpenWithRecoveryCodeAndKey(data, recoveryCode)
	})
}

func (s *VaultService) unlock(open func([]byte) ([]byte, []byte, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.sessionPayload) > 0 || len(s.sessionDEK) > 0 {
		return errVaultAlreadyOpen
	}
	if len(s.pendingEnvelope) > 0 {
		return errors.New("termina o cancela primero la configuración pendiente")
	}
	path, err := s.vaultPath()
	if err != nil {
		return err
	}
	exists, err := vaultstore.Exists(path)
	if err != nil {
		return fmt.Errorf("%w: %v", errStorageUnavailable, err)
	}
	if !exists {
		return errVaultNotFound
	}
	envelope, err := vaultstore.Read(path)
	if err != nil {
		return fmt.Errorf("leer bóveda cifrada: %w", err)
	}
	defer wipeBytes(envelope)

	payload, dek, err := open(envelope)
	if err != nil {
		wipeBytes(dek)
		return err
	}
	if err := validatePayload(payload); err != nil {
		wipeBytes(payload)
		wipeBytes(dek)
		return err
	}
	decoded, err := decodeVaultPayload(payload)
	if err != nil {
		wipeBytes(payload)
		wipeBytes(dek)
		return err
	}
	s.sessionPayload = payload
	s.sessionDEK = dek
	s.sessionEnvelope = append([]byte(nil), envelope...)

	// v0.7 stored schema v1. Before upgrading it, preserve the original
	// encrypted envelope as a managed recovery backup. A failed backup or
	// migration leaves the original vault untouched and the session locked.
	if decoded.SchemaVersion == legacyVaultPayloadVersion {
		if err := s.createPreMigrationBackupLocked(envelope); err != nil {
			s.clearSessionLocked()
			return fmt.Errorf("no se pudo crear el respaldo previo a la migración: %w", err)
		}
		decoded.SchemaVersion = vaultPayloadVersion
		decoded.Groups = []vaultGroup{}
		for i := range decoded.Accounts {
			decoded.Accounts[i].SortOrder = i
			if decoded.Accounts[i].Tags == nil {
				decoded.Accounts[i].Tags = []string{}
			}
		}
		if err := s.persistPayloadLocked(decoded); err != nil {
			for i := range decoded.Accounts {
				decoded.Accounts[i].Secret = ""
			}
			s.clearSessionLocked()
			return fmt.Errorf("no se pudo actualizar el esquema de la bóveda: %w", err)
		}
	}
	for i := range decoded.Accounts {
		decoded.Accounts[i].Secret = ""
	}
	return nil
}

// ListAccounts returns display-safe metadata and current OTP values. Secret
// seeds remain in the Go backend and are never included in the response.
func (s *VaultService) ListAccounts() ([]AccountView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return nil, err
	}
	sort.SliceStable(payload.Accounts, func(i, j int) bool {
		return payload.Accounts[i].SortOrder < payload.Accounts[j].SortOrder
	})
	views := make([]AccountView, 0, len(payload.Accounts))
	now := time.Now()
	for i := range payload.Accounts {
		account := payload.Accounts[i]
		view, err := makeAccountView(account, now)
		payload.Accounts[i].Secret = ""
		if err != nil {
			return nil, fmt.Errorf("generar código de %s: %w", account.Account, err)
		}
		views = append(views, view)
	}
	return views, nil
}

// AddAccount stores an account supplied through the UI. The secret is accepted
// transiently by this Go method and persisted only inside the encrypted payload.
func (s *VaultService) AddAccount(kind, issuer, accountName, secret, algorithm string, digits int, period uint64, counterText string) (AccountView, error) {
	counter, err := strconv.ParseUint(strings.TrimSpace(counterText), 10, 64)
	if err != nil {
		return AccountView{}, errors.New("contador HOTP no válido")
	}
	candidate := otp.Account{
		Kind:      otp.Kind(strings.ToLower(strings.TrimSpace(kind))),
		Issuer:    strings.TrimSpace(issuer),
		Account:   strings.TrimSpace(accountName),
		Secret:    secret,
		Algorithm: otp.Algorithm(strings.ToUpper(strings.TrimSpace(algorithm))),
		Digits:    digits,
		Period:    period,
		Counter:   counter,
	}
	return s.addAccount(candidate)
}

// ImportOTPAuthURI parses a standard otpauth URI inside Go. The raw URI is
// handled transiently and is never logged or returned to the frontend.
func (s *VaultService) ImportOTPAuthURI(rawURI string) (AccountView, error) {
	if len(rawURI) > 4096 {
		return AccountView{}, errors.New("el URI otpauth supera el tamaño permitido")
	}
	account, err := otp.ParseOTPAuthURI(strings.TrimSpace(rawURI))
	if err != nil {
		return AccountView{}, err
	}
	return s.addAccount(account)
}

func (s *VaultService) addAccount(candidate otp.Account) (AccountView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return AccountView{}, err
	}

	issuer, err := normalizeDisplayField(candidate.Issuer, true)
	if err != nil {
		return AccountView{}, err
	}
	candidate.Issuer = issuer
	accountName, err := normalizeDisplayField(candidate.Account, false)
	if err != nil {
		return AccountView{}, err
	}
	candidate.Account = accountName
	secret, err := otp.NormalizeSecret(candidate.Secret)
	if err != nil {
		return AccountView{}, err
	}
	options, err := otp.NormalizeOptions(otp.Options{Algorithm: candidate.Algorithm, Digits: candidate.Digits, Period: candidate.Period})
	if err != nil {
		return AccountView{}, err
	}
	if candidate.Kind != otp.TOTP && candidate.Kind != otp.HOTP {
		return AccountView{}, errors.New("tipo de autenticador no válido")
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return AccountView{}, fmt.Errorf("generar identificador de cuenta: %w", err)
	}

	record := vaultAccount{
		ID:        hex.EncodeToString(idBytes),
		Issuer:    candidate.Issuer,
		Account:   candidate.Account,
		Kind:      candidate.Kind,
		Secret:    secret,
		Algorithm: options.Algorithm,
		Digits:    options.Digits,
		Period:    options.Period,
		Counter:   candidate.Counter,
		CreatedAt: time.Now().Unix(),
		SortOrder: nextAccountSortOrderFromPayload(s.sessionPayload),
		Tags:      []string{},
	}
	if _, err := makeAccountView(record, time.Now()); err != nil {
		return AccountView{}, err
	}

	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return AccountView{}, err
	}
	if len(payload.Accounts) >= maxAccounts {
		return AccountView{}, errors.New("se alcanzó el máximo de autenticadores de la bóveda")
	}
	payload.Accounts = append(payload.Accounts, record)
	if err := s.persistPayloadLocked(payload); err != nil {
		return AccountView{}, err
	}
	view, viewErr := makeAccountView(record, time.Now())
	for i := range payload.Accounts {
		payload.Accounts[i].Secret = ""
	}
	record.Secret = ""
	return view, viewErr
}

func (s *VaultService) DeleteAccount(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return err
	}
	index := findAccount(payload.Accounts, id)
	if index < 0 {
		return errors.New("no se encontró el autenticador solicitado")
	}
	payload.Accounts[index].Secret = ""
	payload.Accounts = append(payload.Accounts[:index], payload.Accounts[index+1:]...)
	return s.persistPayloadLocked(payload)
}

func (s *VaultService) SetAccountFavorite(id string, favorite bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return err
	}
	index := findAccount(payload.Accounts, id)
	if index < 0 {
		return errors.New("no se encontró el autenticador solicitado")
	}
	payload.Accounts[index].Favorite = favorite
	return s.persistPayloadLocked(payload)
}

// UpdateAccountAppearance changes only user-facing metadata. OTP parameters
// and the secret seed remain untouched inside the encrypted vault.
func (s *VaultService) UpdateAccountAppearance(id, customName, icon string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return err
	}
	index := findAccount(payload.Accounts, id)
	if index < 0 {
		return errors.New("no se encontró el autenticador solicitado")
	}
	name, err := normalizeDisplayField(customName, true)
	if err != nil {
		return err
	}
	if !isAllowedAccountIcon(icon) {
		return errors.New("el icono seleccionado no está permitido")
	}
	payload.Accounts[index].CustomName = name
	payload.Accounts[index].Icon = icon
	return s.persistPayloadLocked(payload)
}

// SetAccountOrder stores a complete, validated account order. Partial orders
// are rejected so filtering in the UI can never accidentally hide accounts.
func (s *VaultService) SetAccountOrder(ids []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return err
	}
	if len(ids) != len(payload.Accounts) {
		return errors.New("el nuevo orden debe incluir todos los autenticadores")
	}
	positions := make(map[string]int, len(ids))
	for index, id := range ids {
		if id == "" {
			return errors.New("el orden contiene un identificador vacío")
		}
		if _, exists := positions[id]; exists {
			return errors.New("el orden contiene autenticadores repetidos")
		}
		positions[id] = index
	}
	for i := range payload.Accounts {
		position, exists := positions[payload.Accounts[i].ID]
		if !exists {
			return errors.New("el nuevo orden no coincide con las cuentas de la bóveda")
		}
		payload.Accounts[i].SortOrder = position
	}
	return s.persistPayloadLocked(payload)
}

func isAllowedAccountIcon(icon string) bool {
	switch icon {
	case "", "globe", "mail", "shield", "cloud", "server", "code", "user", "phone", "wallet", "shopping-bag", "gamepad":
		return true
	default:
		return false
	}
}

func nextAccountSortOrderFromPayload(raw []byte) int {
	payload, err := decodeVaultPayload(raw)
	if err != nil {
		return 0
	}
	return nextAccountSortOrder(payload.Accounts)
}

func nextAccountSortOrder(accounts []vaultAccount) int {
	maxOrder := -1
	for _, account := range accounts {
		if account.SortOrder > maxOrder {
			maxOrder = account.SortOrder
		}
	}
	return maxOrder + 1
}

func (s *VaultService) createPreMigrationBackupLocked(envelope []byte) error {
	archive, _, err := backupfile.Encode(envelope, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("preparar respaldo cifrado: %w", err)
	}
	defer wipeBytes(archive)
	if s.configDir == "" {
		return errors.New("no se pudo determinar el directorio de datos del usuario")
	}
	dir := filepath.Join(s.configDir, "GEN2FA", "backups")
	id, err := newBackupID("pre-migration")
	if err != nil {
		return err
	}
	if err := vaultstore.CreateNewAtomic(filepath.Join(dir, id), archive); err != nil {
		return fmt.Errorf("guardar respaldo previo a la migración: %w", err)
	}
	return nil
}

// AdvanceHOTP advances an HOTP counter explicitly. It is never incremented by
// listing or displaying accounts, preventing accidental counter consumption.
func (s *VaultService) AdvanceHOTP(id string) (AccountView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.requireUnlockedLocked(); err != nil {
		return AccountView{}, err
	}
	payload, err := decodeVaultPayload(s.sessionPayload)
	if err != nil {
		return AccountView{}, err
	}
	index := findAccount(payload.Accounts, id)
	if index < 0 {
		return AccountView{}, errors.New("no se encontró el autenticador solicitado")
	}
	if payload.Accounts[index].Kind != otp.HOTP {
		return AccountView{}, errors.New("el contador solo se puede avanzar en cuentas HOTP")
	}
	if payload.Accounts[index].Counter == ^uint64(0) {
		return AccountView{}, errors.New("el contador HOTP alcanzó su límite")
	}
	payload.Accounts[index].Counter++
	if err := s.persistPayloadLocked(payload); err != nil {
		return AccountView{}, err
	}
	return makeAccountView(payload.Accounts[index], time.Now())
}

func (s *VaultService) persistPayloadLocked(payload vaultPayload) error {
	payload.SchemaVersion = vaultPayloadVersion
	if payload.Accounts == nil {
		payload.Accounts = []vaultAccount{}
	}
	if payload.Groups == nil {
		payload.Groups = []vaultGroup{}
	}
	if err := validateVaultPayload(payload); err != nil {
		return err
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("serializar contenido de bóveda: %w", err)
	}
	defer wipeBytes(plaintext)
	if len(plaintext) > 32<<20 {
		return errors.New("el contenido de la bóveda supera el tamaño permitido")
	}

	path, err := s.vaultPath()
	if err != nil {
		return err
	}
	currentEnvelope, err := vaultstore.Read(path)
	if err != nil {
		return fmt.Errorf("leer bóveda antes de actualizar: %w", err)
	}
	defer wipeBytes(currentEnvelope)
	if !bytes.Equal(currentEnvelope, s.sessionEnvelope) {
		return errVaultChanged
	}

	updatedEnvelope, err := vaultcrypto.EncryptPayloadWithKey(currentEnvelope, s.sessionDEK, plaintext)
	if err != nil {
		return fmt.Errorf("cifrar contenido actualizado: %w", err)
	}
	defer wipeBytes(updatedEnvelope)
	if err := vaultstore.ReplaceAtomic(path, updatedEnvelope); err != nil {
		return fmt.Errorf("guardar cambios de la bóveda: %w", err)
	}

	wipeBytes(s.sessionPayload)
	s.sessionPayload = append([]byte(nil), plaintext...)
	wipeBytes(s.sessionEnvelope)
	s.sessionEnvelope = append([]byte(nil), updatedEnvelope...)
	return nil
}

func (s *VaultService) Lock() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearSessionLocked()
	return nil
}

func (s *VaultService) ServiceShutdown() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clearSessionLocked()
	wipeBytes(s.pendingEnvelope)
	s.pendingEnvelope = nil
	return nil
}

func (s *VaultService) clearSessionLocked() {
	wipeBytes(s.sessionPayload)
	wipeBytes(s.sessionDEK)
	wipeBytes(s.sessionEnvelope)
	s.sessionPayload = nil
	s.sessionDEK = nil
	s.sessionEnvelope = nil
}

func (s *VaultService) requireUnlockedLocked() error {
	if len(s.sessionPayload) == 0 || len(s.sessionDEK) != 32 || len(s.sessionEnvelope) == 0 {
		return errVaultLocked
	}
	return nil
}

func (s *VaultService) vaultPath() (string, error) {
	if s.configDir == "" {
		return "", fmt.Errorf("%w: no se pudo determinar el perfil del usuario", errStorageUnavailable)
	}
	return filepath.Join(s.configDir, "GEN2FA", "vault.g2fa"), nil
}

func validatePayload(payload []byte) error {
	decoded, err := decodeVaultPayload(payload)
	if err != nil {
		return err
	}
	return validateVaultPayload(decoded)
}

func decodeVaultPayload(payload []byte) (vaultPayload, error) {
	var decoded vaultPayload
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&decoded); err != nil {
		return decoded, errors.New("el contenido descifrado de la bóveda no tiene un formato válido")
	}
	if (decoded.SchemaVersion != legacyVaultPayloadVersion && decoded.SchemaVersion != vaultPayloadVersion) || decoded.Accounts == nil {
		return decoded, errors.New("la versión de datos de la bóveda no es compatible")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return decoded, errors.New("el contenido de la bóveda contiene datos adicionales o inválidos")
	}
	if decoded.SchemaVersion == vaultPayloadVersion && decoded.Groups == nil {
		return decoded, errors.New("la bóveda no contiene la colección de grupos requerida")
	}
	return decoded, nil
}

func validateAccountList(accounts []vaultAccount) error {
	if len(accounts) > maxAccounts {
		return errors.New("la bóveda contiene demasiados autenticadores")
	}
	seen := make(map[string]struct{}, len(accounts))
	for _, account := range accounts {
		if len(account.ID) != 32 {
			return errors.New("identificador de autenticador no válido")
		}
		if _, err := hex.DecodeString(account.ID); err != nil {
			return errors.New("identificador de autenticador no válido")
		}
		if _, ok := seen[account.ID]; ok {
			return errors.New("la bóveda contiene identificadores de cuenta duplicados")
		}
		seen[account.ID] = struct{}{}
		if _, err := normalizeDisplayField(account.Issuer, true); err != nil {
			return err
		}
		if _, err := normalizeDisplayField(account.Account, false); err != nil {
			return err
		}
		if account.Kind != otp.TOTP && account.Kind != otp.HOTP {
			return errors.New("tipo de autenticador almacenado no válido")
		}
		secret, err := otp.NormalizeSecret(account.Secret)
		if err != nil || secret != account.Secret {
			return errors.New("semilla OTP almacenada no válida o no normalizada")
		}
		options, err := otp.NormalizeOptions(otp.Options{Algorithm: account.Algorithm, Digits: account.Digits, Period: account.Period})
		if err != nil || options.Algorithm != account.Algorithm || options.Digits != account.Digits || options.Period != account.Period {
			return errors.New("parámetros OTP almacenados no válidos")
		}
		if account.CreatedAt <= 0 {
			return errors.New("fecha de creación de autenticador no válida")
		}
		if _, err := normalizeDisplayField(account.CustomName, true); err != nil {
			return err
		}
		if !isAllowedAccountIcon(account.Icon) {
			return errors.New("icono de autenticador no válido")
		}
		if account.SortOrder < 0 || account.SortOrder > maxAccounts*10 {
			return errors.New("orden de autenticador no válido")
		}
		normalizedTags, err := normalizeAccountTags(account.Tags)
		if err != nil {
			return err
		}
		if len(normalizedTags) != len(account.Tags) {
			return errors.New("las etiquetas almacenadas no están normalizadas")
		}
		for tagIndex := range normalizedTags {
			if normalizedTags[tagIndex] != account.Tags[tagIndex] {
				return errors.New("las etiquetas almacenadas no están normalizadas")
			}
		}
	}
	return nil
}

func validateVaultPayload(payload vaultPayload) error {
	if err := validateAccountList(payload.Accounts); err != nil {
		return err
	}
	if payload.SchemaVersion == legacyVaultPayloadVersion {
		return nil
	}
	if len(payload.Groups) > 500 {
		return errors.New("la bóveda contiene demasiados grupos")
	}
	groupIDs := make(map[string]struct{}, len(payload.Groups))
	groupOrders := make(map[int]struct{}, len(payload.Groups))
	groupNames := make(map[string]struct{}, len(payload.Groups))
	for _, group := range payload.Groups {
		if len(group.ID) != 32 {
			return errors.New("identificador de grupo no válido")
		}
		if _, err := hex.DecodeString(group.ID); err != nil {
			return errors.New("identificador de grupo no válido")
		}
		if _, exists := groupIDs[group.ID]; exists {
			return errors.New("la bóveda contiene grupos duplicados")
		}
		groupIDs[group.ID] = struct{}{}
		if _, exists := groupOrders[group.SortOrder]; exists {
			return errors.New("la bóveda contiene posiciones de grupo duplicadas")
		}
		groupOrders[group.SortOrder] = struct{}{}
		name, err := normalizeDisplayField(group.Name, false)
		if err != nil {
			return err
		}
		if len([]rune(name)) > 48 {
			return errors.New("un nombre de grupo supera los 48 caracteres permitidos")
		}
		nameKey := strings.ToLower(name)
		if _, exists := groupNames[nameKey]; exists {
			return errors.New("la bóveda contiene nombres de grupo duplicados")
		}
		groupNames[nameKey] = struct{}{}
		if !isAllowedAccountIcon(group.Icon) {
			return errors.New("icono de grupo no válido")
		}
		if group.SortOrder < 0 || group.SortOrder > 500 {
			return errors.New("orden de grupo no válido")
		}
	}
	accountOrders := make(map[int]struct{}, len(payload.Accounts))
	for _, account := range payload.Accounts {
		if _, exists := accountOrders[account.SortOrder]; exists {
			return errors.New("la bóveda contiene posiciones de autenticador duplicadas")
		}
		accountOrders[account.SortOrder] = struct{}{}
		if account.GroupID != "" {
			if _, exists := groupIDs[account.GroupID]; !exists {
				return errors.New("un autenticador referencia un grupo inexistente")
			}
		}
	}
	return nil
}

func normalizeAccountTags(tags []string) ([]string, error) {
	if len(tags) > 16 {
		return nil, errors.New("un autenticador no puede tener más de 16 etiquetas")
	}
	result := make([]string, 0, len(tags))
	seen := make(map[string]struct{}, len(tags))
	for _, tag := range tags {
		normalized, err := normalizeDisplayField(tag, false)
		if err != nil {
			return nil, err
		}
		if len(normalized) > 48 {
			return nil, errors.New("una etiqueta supera los 48 caracteres permitidos")
		}
		key := strings.ToLower(normalized)
		if _, exists := seen[key]; exists {
			return nil, errors.New("el autenticador contiene etiquetas repetidas")
		}
		seen[key] = struct{}{}
		result = append(result, normalized)
	}
	return result, nil
}

func normalizeDisplayField(value string, allowEmpty bool) (string, error) {
	value = strings.TrimSpace(value)
	if !utf8.ValidString(value) || len(value) > maxAccountField {
		return "", errors.New("el nombre o emisor supera el tamaño permitido o no es UTF-8 válido")
	}
	if value == "" && !allowEmpty {
		return "", errors.New("el nombre de la cuenta es obligatorio")
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return "", errors.New("el nombre de la cuenta contiene caracteres de control")
		}
	}
	return value, nil
}

func findAccount(accounts []vaultAccount, id string) int {
	for i := range accounts {
		if accounts[i].ID == id {
			return i
		}
	}
	return -1
}

func makeAccountView(account vaultAccount, now time.Time) (AccountView, error) {
	options := otp.Options{Algorithm: account.Algorithm, Digits: account.Digits, Period: account.Period}
	var code string
	var err error
	remaining := 0
	if account.Kind == otp.TOTP {
		code, err = otp.GenerateTOTP(account.Secret, now, options)
		if account.Period > 0 {
			remaining = int(account.Period - uint64(now.Unix())%account.Period)
		}
	} else if account.Kind == otp.HOTP {
		code, err = otp.GenerateHOTP(account.Secret, account.Counter, options)
	} else {
		err = errors.New("tipo OTP no válido")
	}
	if err != nil {
		return AccountView{}, err
	}
	return AccountView{
		ID:               account.ID,
		Issuer:           account.Issuer,
		Account:          account.Account,
		Kind:             string(account.Kind),
		Code:             code,
		Algorithm:        string(account.Algorithm),
		Digits:           account.Digits,
		Period:           account.Period,
		RemainingSeconds: remaining,
		Counter:          strconv.FormatUint(account.Counter, 10),
		Favorite:         account.Favorite,
		CustomName:       account.CustomName,
		Icon:             account.Icon,
		SortOrder:        account.SortOrder,
		GroupID:          account.GroupID,
		Tags:             append([]string{}, account.Tags...),
	}, nil
}

func wipeBytes(data []byte) {
	for i := range data {
		data[i] = 0
	}
	runtime.KeepAlive(data)
}

// wipeVaultAccountSecrets clears decoded seed strings after temporary payload use.
func wipeVaultAccountSecrets(accounts []vaultAccount) {
	for i := range accounts {
		accounts[i].Secret = ""
	}
}
