package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"gen2fa.local/desktop/internal/sessionidle"
	"gen2fa.local/desktop/internal/vaultstore"
	"github.com/wailsapp/wails/v3/pkg/application"
)

const (
	securitySettingsVersion = 1
	focusLossLockDelay      = 60 * time.Second
	maxSecuritySettingsSize = 4096
)

var (
	errSecurityAppUnavailable = errors.New("el servicio de seguridad no está disponible")
	errClipboardUnavailable   = errors.New("no se pudo acceder al portapapeles de Windows")
	errInvalidOTPClipboard    = errors.New("solo se pueden copiar códigos OTP de 6 u 8 dígitos")
	errVaultMustBeUnlocked    = errors.New("desbloquea la bóveda antes de copiar un código")
)

type SecuritySettings struct {
	AutoLockMinutes        int    `json:"autoLockMinutes"`
	ClipboardClearSeconds  int    `json:"clipboardClearSeconds"`
	LockOnFocusLost        bool   `json:"lockOnFocusLost"`
	IdleDetectionAvailable bool   `json:"idleDetectionAvailable"`
	Warning                string `json:"warning,omitempty"`
}

type persistedSecuritySettings struct {
	Version               int  `json:"version"`
	AutoLockMinutes       int  `json:"autoLockMinutes"`
	ClipboardClearSeconds int  `json:"clipboardClearSeconds"`
	LockOnFocusLost       bool `json:"lockOnFocusLost"`
}

// SecurityService owns session policy and OTP clipboard cleanup. It does not
// receive or store OTP seeds. Settings contain preferences only, never secrets.
type SecurityService struct {
	mu sync.Mutex

	app   *application.App
	vault *VaultService

	configDir string
	settings  SecuritySettings
	warning   string

	focused    bool
	focusTimer *time.Timer

	clipboardText       string
	clipboardSequence   uint32
	clipboardGeneration uint64
	clipboardTimer      *time.Timer
}

// NewSecurityService creates the security/session manager for the existing vault.
func NewSecurityService(vault *VaultService) *SecurityService {
	configDir, _ := os.UserConfigDir()
	return newSecurityServiceAt(configDir, vault)
}

func newSecurityServiceAt(configDir string, vault *VaultService) *SecurityService {
	return &SecurityService{
		vault:     vault,
		configDir: configDir,
		settings:  defaultSecuritySettings(),
		focused:   true,
	}
}

func defaultSecuritySettings() SecuritySettings {
	return SecuritySettings{
		AutoLockMinutes:        5,
		ClipboardClearSeconds:  30,
		LockOnFocusLost:        false,
		IdleDetectionAvailable: sessionidle.Supported(),
	}
}

// setApplication injects the Wails application before its services are started.
func (s *SecurityService) setApplication(app *application.App) {
	s.mu.Lock()
	s.app = app
	s.mu.Unlock()
}

// ServiceStartup loads non-sensitive preferences and starts the idle monitor.
func (s *SecurityService) ServiceStartup(ctx context.Context, _ application.ServiceOptions) error {
	s.mu.Lock()
	s.settings = defaultSecuritySettings()
	s.focused = true
	s.mu.Unlock()

	if err := s.loadSettings(); err != nil {
		s.mu.Lock()
		s.warning = "No se pudieron cargar las preferencias de seguridad. Se usarán los valores predeterminados; el archivo existente no se modificó."
		s.mu.Unlock()
	}

	go s.monitor(ctx)
	return nil
}

// ServiceShutdown stops timers and clears an OTP code only if the clipboard
// still contains the exact code GEN2FA placed there.
func (s *SecurityService) ServiceShutdown() error {
	s.mu.Lock()
	if s.focusTimer != nil {
		s.focusTimer.Stop()
		s.focusTimer = nil
	}
	if s.clipboardTimer != nil {
		s.clipboardTimer.Stop()
		s.clipboardTimer = nil
	}
	generation := s.clipboardGeneration
	s.mu.Unlock()

	s.clearClipboardGeneration(generation)
	return nil
}

// GetSettings returns only non-sensitive preferences and platform capabilities.
func (s *SecurityService) GetSettings() SecuritySettings {
	s.mu.Lock()
	defer s.mu.Unlock()

	settings := s.settings
	settings.IdleDetectionAvailable = sessionidle.Supported()
	settings.Warning = s.warning
	return settings
}

// UpdateSettings validates and atomically persists the security preferences.
func (s *SecurityService) UpdateSettings(settings SecuritySettings) error {
	if err := validateSecuritySettings(settings); err != nil {
		return err
	}

	persisted := persistedSecuritySettings{
		Version:               securitySettingsVersion,
		AutoLockMinutes:       settings.AutoLockMinutes,
		ClipboardClearSeconds: settings.ClipboardClearSeconds,
		LockOnFocusLost:       settings.LockOnFocusLost,
	}
	data, err := json.Marshal(persisted)
	if err != nil {
		return fmt.Errorf("serializar preferencias de seguridad: %w", err)
	}
	if len(data) > maxSecuritySettingsSize {
		return errors.New("las preferencias de seguridad superan el tamaño permitido")
	}

	path, err := s.settingsPath()
	if err != nil {
		return err
	}
	exists, err := vaultstore.Exists(path)
	if err != nil {
		return fmt.Errorf("comprobar preferencias de seguridad: %w", err)
	}
	if exists {
		err = vaultstore.ReplaceAtomic(path, data)
	} else {
		err = vaultstore.CreateNewAtomic(path, data)
	}
	if err != nil {
		return fmt.Errorf("guardar preferencias de seguridad: %w", err)
	}

	s.mu.Lock()
	s.settings = SecuritySettings{
		AutoLockMinutes:        settings.AutoLockMinutes,
		ClipboardClearSeconds:  settings.ClipboardClearSeconds,
		LockOnFocusLost:        settings.LockOnFocusLost,
		IdleDetectionAvailable: sessionidle.Supported(),
	}
	s.warning = ""
	s.mu.Unlock()
	return nil
}

// CopyOTPCode copies a numeric OTP code and schedules a guarded cleanup.
// It uses Wails' native clipboard manager, not browser local storage.
func (s *SecurityService) CopyOTPCode(code string) error {
	if !isOTPClipboardCode(code) {
		return errInvalidOTPClipboard
	}
	if s.vault == nil || !s.vault.GetStatus()["unlocked"] {
		return errVaultMustBeUnlocked
	}

	// Stop and clear our previous copied OTP before replacing it with another.
	s.clearOwnedClipboard()

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.app == nil {
		return errSecurityAppUnavailable
	}
	if s.clipboardTimer != nil {
		s.clipboardTimer.Stop()
		s.clipboardTimer = nil
	}
	s.clipboardGeneration++
	generation := s.clipboardGeneration

	if !s.app.Clipboard.SetText(code) {
		return errClipboardUnavailable
	}

	s.clipboardText = code
	s.clipboardSequence = sessionidle.ClipboardSequence()
	delay := s.settings.ClipboardClearSeconds
	if delay <= 0 {
		delay = 30
	}
	s.clipboardTimer = time.AfterFunc(time.Duration(delay)*time.Second, func() {
		s.clearClipboardGeneration(generation)
	})
	return nil
}

// LockVault locks the current vault session and immediately attempts to clear
// an OTP code previously copied by GEN2FA.
func (s *SecurityService) LockVault() error {
	if s.vault == nil {
		return errors.New("el servicio de bóveda no está disponible")
	}
	if err := s.vault.Lock(); err != nil {
		return err
	}
	s.clearOwnedClipboard()
	return nil
}

func (s *SecurityService) monitor(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.enforceIdleLock()
			if s.vault != nil && !s.vault.GetStatus()["unlocked"] {
				s.clearOwnedClipboard()
			}
		}
	}
}

func (s *SecurityService) enforceIdleLock() {
	if s.vault == nil || !s.vault.GetStatus()["unlocked"] {
		return
	}

	s.mu.Lock()
	timeout := s.settings.AutoLockMinutes
	s.mu.Unlock()
	if timeout == 0 {
		return
	}

	idle, err := sessionidle.IdleDuration()
	if err != nil {
		// On unsupported platforms or API failure, do not guess that the user
		// is idle. The UI reports whether native idle detection is available.
		return
	}
	if idle >= time.Duration(timeout)*time.Minute {
		_ = s.LockVault()
	}
}

func (s *SecurityService) onWindowLostFocus() {
	s.mu.Lock()
	s.focused = false
	if s.focusTimer != nil {
		s.focusTimer.Stop()
		s.focusTimer = nil
	}
	if !s.settings.LockOnFocusLost {
		s.mu.Unlock()
		return
	}
	s.focusTimer = time.AfterFunc(focusLossLockDelay, func() {
		s.mu.Lock()
		shouldLock := !s.focused && s.settings.LockOnFocusLost
		s.mu.Unlock()
		if shouldLock {
			_ = s.LockVault()
		}
	})
	s.mu.Unlock()
}

func (s *SecurityService) onWindowFocus() {
	s.mu.Lock()
	s.focused = true
	if s.focusTimer != nil {
		s.focusTimer.Stop()
		s.focusTimer = nil
	}
	s.mu.Unlock()
}

func (s *SecurityService) clearOwnedClipboard() {
	s.mu.Lock()
	generation := s.clipboardGeneration
	hasOwnedText := s.clipboardText != ""
	s.mu.Unlock()
	if hasOwnedText {
		s.clearClipboardGeneration(generation)
	}
}

func (s *SecurityService) clearClipboardGeneration(generation uint64) {
	s.mu.Lock()
	if generation != s.clipboardGeneration || s.clipboardText == "" || s.app == nil {
		s.mu.Unlock()
		return
	}
	app := s.app
	expected := s.clipboardText
	expectedSequence := s.clipboardSequence
	s.mu.Unlock()

	// Clipboard sequence checks prevent clearing text copied by another
	// application after GEN2FA. Exact text comparison is also required.
	if expectedSequence != 0 && sessionidle.ClipboardSequence() != expectedSequence {
		s.forgetClipboardGeneration(generation)
		return
	}
	current, ok := app.Clipboard.Text()
	if ok && current == expected {
		if expectedSequence == 0 || sessionidle.ClipboardSequence() == expectedSequence {
			_ = app.Clipboard.SetText("")
		}
	}
	s.forgetClipboardGeneration(generation)
}

func (s *SecurityService) forgetClipboardGeneration(generation uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if generation != s.clipboardGeneration {
		return
	}
	s.clipboardText = ""
	s.clipboardSequence = 0
	s.clipboardTimer = nil
}

func (s *SecurityService) loadSettings() error {
	path, err := s.settingsPath()
	if err != nil {
		return err
	}
	exists, err := vaultstore.Exists(path)
	if err != nil {
		return err
	}
	if !exists {
		return nil
	}

	data, err := vaultstore.Read(path)
	if err != nil {
		return err
	}
	defer wipeBytes(data)
	if len(data) > maxSecuritySettingsSize {
		return errors.New("archivo de preferencias demasiado grande")
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var persisted persistedSecuritySettings
	if err := decoder.Decode(&persisted); err != nil {
		return fmt.Errorf("archivo de preferencias inválido: %w", err)
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("archivo de preferencias contiene datos adicionales")
	}
	if persisted.Version != securitySettingsVersion {
		return errors.New("versión de preferencias no compatible")
	}
	settings := SecuritySettings{
		AutoLockMinutes:        persisted.AutoLockMinutes,
		ClipboardClearSeconds:  persisted.ClipboardClearSeconds,
		LockOnFocusLost:        persisted.LockOnFocusLost,
		IdleDetectionAvailable: sessionidle.Supported(),
	}
	if err := validateSecuritySettings(settings); err != nil {
		return err
	}

	s.mu.Lock()
	s.settings = settings
	s.warning = ""
	s.mu.Unlock()
	return nil
}

func (s *SecurityService) settingsPath() (string, error) {
	if s.configDir == "" {
		return "", errors.New("no se pudo determinar el directorio de configuración de Windows")
	}
	return filepath.Join(s.configDir, "GEN2FA", "security-settings.json"), nil
}

func validateSecuritySettings(settings SecuritySettings) error {
	switch settings.AutoLockMinutes {
	case 0, 1, 3, 5, 10, 15, 30:
	default:
		return errors.New("el bloqueo automático debe ser 0, 1, 3, 5, 10, 15 o 30 minutos")
	}
	switch settings.ClipboardClearSeconds {
	case 10, 20, 30, 45, 60:
	default:
		return errors.New("la limpieza del portapapeles debe ser 10, 20, 30, 45 o 60 segundos")
	}
	return nil
}

func isOTPClipboardCode(code string) bool {
	if len(code) != 6 && len(code) != 8 {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return false
		}
	}
	return true
}
