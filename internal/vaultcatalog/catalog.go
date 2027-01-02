package vaultcatalog

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gen2fa.local/desktop/internal/vaultstore"
)

const (
	CatalogVersion = 2
	MaxVaults      = 128
	MaxCatalogSize = 64 << 10
	MaxNameRunes   = 48

	LegacyVaultID = "legacy"

	StatusCreating = "creating"
	StatusReady    = "ready"
	StatusDeleting = "deleting"
)

var (
	ErrInvalidID      = errors.New("identificador de bóveda no válido")
	ErrInvalidName    = errors.New("nombre de bóveda no válido")
	ErrDuplicateID    = errors.New("la bóveda ya está registrada")
	ErrDuplicateName  = errors.New("ya existe una bóveda con ese nombre")
	ErrCatalogFull    = errors.New("se alcanzó el límite de bóvedas")
	ErrNotFound       = errors.New("bóveda no encontrada en el catálogo")
	ErrInvalidCatalog = errors.New("catálogo de bóvedas no válido")
)

var (
	ErrInvalidStatus    = errors.New("invalid vault status")
	ErrVaultNotReady    = errors.New("vault is not ready")
	ErrVaultNotPending  = errors.New("vault is not pending")
	ErrVaultNotDeleting = errors.New("vault is not deleting")
	ErrVaultActive      = errors.New("select another vault before deleting the active vault")
)

type Entry struct {
	Status    string    `json:"status"`
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	CreatedAt time.Time `json:"created_at"`
}

type Catalog struct {
	ActiveVaultID string  `json:"active_vault_id,omitempty"`
	Version       int     `json:"version"`
	Vaults        []Entry `json:"vaults"`
}

func New() Catalog {
	return Catalog{
		Version: CatalogVersion,
		Vaults:  []Entry{},
	}
}

// NewID creates a cryptographically random 128-bit identifier.
func NewID() (string, error) {
	var random [16]byte

	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("generar identificador de bóveda: %w", err)
	}

	return hex.EncodeToString(random[:]), nil
}

func ValidID(id string) bool {
	if id == LegacyVaultID {
		return true
	}

	if len(id) != 32 || strings.ToLower(id) != id {
		return false
	}

	var decoded [16]byte
	if _, err := hex.Decode(decoded[:], []byte(id)); err != nil {
		return false
	}

	return true
}

func NormalizeName(name string) (string, error) {
	if !utf8.ValidString(name) {
		return "", ErrInvalidName
	}

	name = strings.TrimSpace(name)

	if name == "" || utf8.RuneCountInString(name) > MaxNameRunes {
		return "", ErrInvalidName
	}

	for _, r := range name {
		if unicode.IsControl(r) || r == '/' || r == '\\' {
			return "", ErrInvalidName
		}
	}

	return name, nil
}

func NewEntry(id, name string, createdAt time.Time) (Entry, error) {
	if !ValidID(id) {
		return Entry{}, ErrInvalidID
	}

	normalized, err := NormalizeName(name)
	if err != nil {
		return Entry{}, err
	}

	if createdAt.IsZero() {
		return Entry{}, errors.New("fecha de creación no válida")
	}

	return Entry{
		Status:    StatusReady,
		ID:        id,
		Name:      normalized,
		CreatedAt: createdAt.UTC(),
	}, nil
}

func NewPendingEntry(id, name string, createdAt time.Time) (Entry, error) {
	if id == LegacyVaultID {
		return Entry{}, ErrInvalidID
	}

	entry, err := NewEntry(id, name, createdAt)
	if err != nil {
		return Entry{}, err
	}

	entry.Status = StatusCreating
	return entry, nil
}
func (c Catalog) Validate() error {
	if c.Version != CatalogVersion {
		return fmt.Errorf("%w: versión no compatible", ErrInvalidCatalog)
	}

	if c.Vaults == nil || len(c.Vaults) > MaxVaults {
		return fmt.Errorf("%w: cantidad de bóvedas no válida", ErrInvalidCatalog)
	}

	for i, entry := range c.Vaults {
		if !ValidID(entry.ID) {
			return fmt.Errorf("%w: identificador en posición %d", ErrInvalidCatalog, i)
		}

		name, err := NormalizeName(entry.Name)
		if err != nil || name != entry.Name {
			return fmt.Errorf("%w: nombre en posición %d", ErrInvalidCatalog, i)
		}

		if entry.CreatedAt.IsZero() {
			return fmt.Errorf("%w: fecha en posición %d", ErrInvalidCatalog, i)
		}

		if entry.Status != StatusCreating && entry.Status != StatusReady && entry.Status != StatusDeleting {
			return fmt.Errorf("%w: estado en posición %d", ErrInvalidCatalog, i)
		}
		if entry.ID == LegacyVaultID && entry.Status == StatusCreating {
			return fmt.Errorf("%w: la bóveda heredada debe estar lista", ErrInvalidCatalog)
		}

		for j := 0; j < i; j++ {
			if c.Vaults[j].ID == entry.ID {
				return fmt.Errorf("%w: %s", ErrInvalidCatalog, entry.ID)
			}
			if strings.EqualFold(c.Vaults[j].Name, entry.Name) {
				return fmt.Errorf("%w: nombres repetidos", ErrInvalidCatalog)
			}
		}
	}

	if c.ActiveVaultID != "" {
		activeFound := false

		for _, entry := range c.Vaults {
			if entry.ID != c.ActiveVaultID {
				continue
			}

			if entry.Status != StatusReady {
				return fmt.Errorf("%w: la bóveda activa no está lista", ErrInvalidCatalog)
			}

			activeFound = true
			break
		}

		if !activeFound {
			return fmt.Errorf("%w: la bóveda activa no está registrada", ErrInvalidCatalog)
		}
	}
	return nil
}

func (c *Catalog) Add(entry Entry) error {
	if c == nil {
		return ErrInvalidCatalog
	}

	if err := c.Validate(); err != nil {
		return err
	}

	if !ValidID(entry.ID) {
		return ErrInvalidID
	}

	name, err := NormalizeName(entry.Name)
	if err != nil {
		return err
	}

	if entry.CreatedAt.IsZero() {
		return errors.New("fecha de creación no válida")
	}

	if entry.Status != StatusCreating && entry.Status != StatusReady {
		return ErrInvalidStatus
	}
	if entry.ID == LegacyVaultID && entry.Status != StatusReady {
		return ErrInvalidStatus
	}

	if len(c.Vaults) >= MaxVaults {
		return ErrCatalogFull
	}

	for _, existing := range c.Vaults {
		if existing.ID == entry.ID {
			return ErrDuplicateID
		}
		if strings.EqualFold(existing.Name, name) {
			return ErrDuplicateName
		}
	}

	entry.Name = name
	entry.CreatedAt = entry.CreatedAt.UTC()
	c.Vaults = append(c.Vaults, entry)

	return nil
}

func (c *Catalog) Rename(id, name string) error {
	if c == nil {
		return ErrInvalidCatalog
	}

	if err := c.Validate(); err != nil {
		return err
	}

	if !ValidID(id) {
		return ErrInvalidID
	}

	normalized, err := NormalizeName(name)
	if err != nil {
		return err
	}

	index := -1

	for i, entry := range c.Vaults {
		if entry.ID == id {
			index = i
			continue
		}

		if strings.EqualFold(entry.Name, normalized) {
			return ErrDuplicateName
		}
	}

	if index < 0 {
		return ErrNotFound
	}

	c.Vaults[index].Name = normalized
	return nil
}

func (c Catalog) Find(id string) (Entry, bool) {
	for _, entry := range c.Vaults {
		if entry.ID == id {
			return entry, true
		}
	}

	return Entry{}, false
}

func (c *Catalog) MarkReady(id string) error {
	if c == nil {
		return ErrInvalidCatalog
	}

	if err := c.Validate(); err != nil {
		return err
	}

	if !ValidID(id) {
		return ErrInvalidID
	}

	for i := range c.Vaults {
		if c.Vaults[i].ID != id {
			continue
		}

		if c.Vaults[i].Status != StatusCreating {
			return ErrVaultNotPending
		}
		c.Vaults[i].Status = StatusReady
		return nil
	}

	return ErrNotFound
}

func (c *Catalog) SetActive(id string) error {
	if c == nil {
		return ErrInvalidCatalog
	}

	if err := c.Validate(); err != nil {
		return err
	}

	if !ValidID(id) {
		return ErrInvalidID
	}

	for _, entry := range c.Vaults {
		if entry.ID != id {
			continue
		}

		if entry.Status != StatusReady {
			return ErrVaultNotReady
		}

		c.ActiveVaultID = id
		return nil
	}

	return ErrNotFound
}

func (c *Catalog) ClearActive() error {
	if c == nil {
		return ErrInvalidCatalog
	}

	if err := c.Validate(); err != nil {
		return err
	}

	c.ActiveVaultID = ""
	return nil
}

// RemovePending removes a pending catalog entry without touching vault files.
func (c *Catalog) RemovePending(id string) error {
	if c == nil {
		return ErrInvalidCatalog
	}

	if err := c.Validate(); err != nil {
		return err
	}

	if !ValidID(id) {
		return ErrInvalidID
	}

	for i, entry := range c.Vaults {
		if entry.ID != id {
			continue
		}

		if entry.Status != StatusCreating || c.ActiveVaultID == id {
			return ErrVaultNotPending
		}

		copy(c.Vaults[i:], c.Vaults[i+1:])
		c.Vaults[len(c.Vaults)-1] = Entry{}
		c.Vaults = c.Vaults[:len(c.Vaults)-1]
		return nil
	}

	return ErrNotFound
}

// RemoveDeleting removes a deletion journal entry after its encrypted file
// has been removed. It never removes a ready or active vault.
func (c *Catalog) RemoveDeleting(id string) error {
	if c == nil {
		return ErrInvalidCatalog
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if !ValidID(id) {
		return ErrInvalidID
	}

	for i, entry := range c.Vaults {
		if entry.ID != id {
			continue
		}
		if entry.Status != StatusDeleting || c.ActiveVaultID == id {
			return ErrVaultNotDeleting
		}

		copy(c.Vaults[i:], c.Vaults[i+1:])
		c.Vaults[len(c.Vaults)-1] = Entry{}
		c.Vaults = c.Vaults[:len(c.Vaults)-1]
		return nil
	}
	return ErrNotFound
}

// MarkDeleting journals deletion of a ready, non-active vault.
func (c *Catalog) MarkDeleting(id string) error {
	if c == nil {
		return ErrInvalidCatalog
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if !ValidID(id) {
		return ErrInvalidID
	}

	for i := range c.Vaults {
		if c.Vaults[i].ID != id {
			continue
		}
		if c.Vaults[i].Status != StatusReady {
			return ErrVaultNotReady
		}
		if c.ActiveVaultID == id {
			return ErrVaultActive
		}
		c.Vaults[i].Status = StatusDeleting
		return nil
	}
	return ErrNotFound
}

// Load reads and strictly validates the persistent catalog.
// A missing catalog is reported separately so callers can migrate legacy data.
func Load(path string) (Catalog, bool, error) {
	if path == "" {
		return Catalog{}, false, errors.New("ruta del catálogo vacía")
	}

	exists, err := vaultstore.Exists(path)
	if err != nil {
		return Catalog{}, false, fmt.Errorf("comprobar catálogo: %w", err)
	}

	if !exists {
		return New(), false, nil
	}

	info, err := os.Lstat(path)
	if err != nil {
		return Catalog{}, false, fmt.Errorf("inspeccionar catálogo: %w", err)
	}

	if !info.Mode().IsRegular() {
		return Catalog{}, false, fmt.Errorf("%w: no es un archivo regular", ErrInvalidCatalog)
	}

	if info.Size() < 1 || info.Size() > MaxCatalogSize {
		return Catalog{}, false, fmt.Errorf("%w: tamaño fuera de límites", ErrInvalidCatalog)
	}

	data, err := vaultstore.Read(path)
	if err != nil {
		return Catalog{}, false, fmt.Errorf("leer catálogo: %w", err)
	}
	defer wipe(data)

	if len(data) > MaxCatalogSize {
		return Catalog{}, false, fmt.Errorf("%w: tamaño fuera de límites", ErrInvalidCatalog)
	}

	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	var catalog Catalog
	if err := decoder.Decode(&catalog); err != nil {
		return Catalog{}, false, fmt.Errorf("%w: %v", ErrInvalidCatalog, err)
	}

	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return Catalog{}, false, fmt.Errorf("%w: contenido adicional", ErrInvalidCatalog)
	}

	if err := catalog.Validate(); err != nil {
		return Catalog{}, false, err
	}

	return catalog, true, nil
}

// Save persists the catalog atomically with restricted storage permissions.
func Save(path string, catalog Catalog) error {
	if path == "" {
		return errors.New("ruta del catálogo vacía")
	}

	if err := catalog.Validate(); err != nil {
		return err
	}

	data, err := json.MarshalIndent(catalog, "", "  ")
	if err != nil {
		return fmt.Errorf("serializar catálogo: %w", err)
	}
	defer wipe(data)

	if len(data) == 0 || len(data) > MaxCatalogSize {
		return fmt.Errorf("%w: tamaño fuera de límites", ErrInvalidCatalog)
	}

	exists, err := vaultstore.Exists(path)
	if err != nil {
		return fmt.Errorf("comprobar destino del catálogo: %w", err)
	}

	if exists {
		err = vaultstore.ReplaceAtomic(path, data)
	} else {
		err = vaultstore.CreateNewAtomic(path, data)
	}

	if err != nil {
		return fmt.Errorf("guardar catálogo atómicamente: %w", err)
	}

	return nil
}

func wipe(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
