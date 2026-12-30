package vaultcatalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testEntry(t *testing.T, id, name string) Entry {
	t.Helper()

	entry, err := NewEntry(id, name, time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("NewEntry: %v", err)
	}

	return entry
}

func TestNewIDProducesUniqueValidIdentifiers(t *testing.T) {
	seen := make(map[string]bool)

	for i := 0; i < 100; i++ {
		id, err := NewID()
		if err != nil {
			t.Fatalf("NewID: %v", err)
		}

		if !ValidID(id) {
			t.Fatalf("identificador generado no válido: %q", id)
		}

		if seen[id] {
			t.Fatalf("identificador repetido: %q", id)
		}

		seen[id] = true
	}
}

func TestCatalogAddRenameAndFind(t *testing.T) {
	catalog := New()

	legacy := testEntry(t, LegacyVaultID, "Personal")
	if err := catalog.Add(legacy); err != nil {
		t.Fatalf("Add legacy: %v", err)
	}

	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}

	second := testEntry(t, id, "Trabajo")
	if err := catalog.Add(second); err != nil {
		t.Fatalf("Add second: %v", err)
	}

	if len(catalog.Vaults) != 2 {
		t.Fatalf("número de entradas = %d, esperado 2", len(catalog.Vaults))
	}

	found, ok := catalog.Find(id)
	if !ok || found.Name != "Trabajo" {
		t.Fatalf("Find devolvió %#v, %v", found, ok)
	}

	if err := catalog.Rename(id, "Oficina"); err != nil {
		t.Fatalf("Rename: %v", err)
	}

	found, ok = catalog.Find(id)
	if !ok || found.Name != "Oficina" {
		t.Fatalf("nombre después del cambio: %#v", found)
	}

	if err := catalog.Rename(id, "Personal"); !errors.Is(err, ErrDuplicateName) {
		t.Fatalf("se esperaba ErrDuplicateName, recibido %v", err)
	}
}

func TestCatalogRejectsDuplicateIDsAndNames(t *testing.T) {
	catalog := New()

	first := testEntry(t, LegacyVaultID, "Personal")
	if err := catalog.Add(first); err != nil {
		t.Fatal(err)
	}

	if err := catalog.Add(first); !errors.Is(err, ErrDuplicateID) {
		t.Fatalf("se esperaba ErrDuplicateID, recibido %v", err)
	}

	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}

	second := testEntry(t, id, "personal")
	if err := catalog.Add(second); !errors.Is(err, ErrDuplicateName) {
		t.Fatalf("se esperaba ErrDuplicateName, recibido %v", err)
	}
}

func TestCatalogRejectsInvalidIDsAndNames(t *testing.T) {
	invalidIDs := []string{
		"",
		"..",
		"../outside",
		"0123456789ABCDEF0123456789ABCDEF",
		"0123456789abcdef",
	}

	for _, id := range invalidIDs {
		if ValidID(id) {
			t.Errorf("identificador inválido aceptado: %q", id)
		}
	}

	invalidNames := []string{
		"",
		"   ",
		"../outside",
		"folder\\vault",
		"vault/name",
		"bad\nname",
		strings.Repeat("a", MaxNameRunes+1),
	}

	for _, name := range invalidNames {
		if _, err := NormalizeName(name); err == nil {
			t.Errorf("nombre inválido aceptado: %q", name)
		}
	}
}

func TestCatalogTrimsNames(t *testing.T) {
	name, err := NormalizeName("  Personal  ")
	if err != nil {
		t.Fatal(err)
	}

	if name != "Personal" {
		t.Fatalf("nombre normalizado = %q", name)
	}
}

func TestCatalogEnforcesMaximumEntries(t *testing.T) {
	catalog := New()

	for i := 0; i < MaxVaults; i++ {
		id := fmt.Sprintf("%032x", i+1)
		entry := testEntry(t, id, fmt.Sprintf("Vault %03d", i))

		if err := catalog.Add(entry); err != nil {
			t.Fatalf("Add %d: %v", i, err)
		}
	}

	entry := testEntry(t, LegacyVaultID, "Extra")

	if err := catalog.Add(entry); !errors.Is(err, ErrCatalogFull) {
		t.Fatalf("se esperaba ErrCatalogFull, recibido %v", err)
	}
}

func TestCatalogSaveAndLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "GEN2FA", "vault-catalog.json")

	catalog := New()

	legacy := testEntry(t, LegacyVaultID, "Bóveda principal")
	if err := catalog.Add(legacy); err != nil {
		t.Fatal(err)
	}

	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}

	if err := catalog.Add(testEntry(t, id, "Trabajo")); err != nil {
		t.Fatal(err)
	}

	if err := Save(path, catalog); err != nil {
		t.Fatalf("Save: %v", err)
	}

	loaded, exists, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	if !exists {
		t.Fatal("Load indicó que el catálogo no existe")
	}

	if len(loaded.Vaults) != 2 {
		t.Fatalf("se cargaron %d entradas", len(loaded.Vaults))
	}

	if err := loaded.Validate(); err != nil {
		t.Fatalf("catálogo cargado inválido: %v", err)
	}

	if loaded.Vaults[0].Name != "Bóveda principal" {
		t.Fatalf("nombre no conservado: %q", loaded.Vaults[0].Name)
	}
}

func TestCatalogLoadMissingReturnsEmptyCatalog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.json")

	catalog, exists, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	if exists {
		t.Fatal("se informó que existía un catálogo inexistente")
	}

	if err := catalog.Validate(); err != nil {
		t.Fatalf("catálogo vacío inválido: %v", err)
	}

	if len(catalog.Vaults) != 0 {
		t.Fatalf("el catálogo inicial contiene %d entradas", len(catalog.Vaults))
	}
}

func TestCatalogLoadRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.json")

	data := []byte(`{"version":2,"vaults":[],"unexpected":"value"}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := Load(path)
	if !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("se esperaba ErrInvalidCatalog, recibido %v", err)
	}
}

func TestCatalogLoadRejectsTrailingJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.json")

	data := []byte(`{"version":2,"vaults":[]} {"second":true}`)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := Load(path)
	if !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("se esperaba ErrInvalidCatalog, recibido %v", err)
	}
}

func TestCatalogLoadRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.json")

	data := make([]byte, MaxCatalogSize+1)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	_, _, err := Load(path)
	if !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("se esperaba ErrInvalidCatalog, recibido %v", err)
	}
}

func TestCatalogRejectsDuplicateEntriesDuringValidation(t *testing.T) {
	entry := testEntry(t, LegacyVaultID, "Personal")

	catalog := Catalog{
		Version: CatalogVersion,
		Vaults:  []Entry{entry, entry},
	}

	if err := catalog.Validate(); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("se esperaba ErrInvalidCatalog, recibido %v", err)
	}
}

func TestCatalogSaveRejectsInvalidDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "catalog.json")

	catalog := Catalog{
		Version: 99,
		Vaults:  []Entry{},
	}

	if err := Save(path, catalog); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("se esperaba ErrInvalidCatalog, recibido %v", err)
	}

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("se creó un catálogo inválido: %v", err)
	}

	_ = json.Valid
}

func TestCatalogPendingVaultLifecycle(t *testing.T) {
	catalog := New()

	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}

	createdAt := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	pending, err := NewPendingEntry(id, "Nueva", createdAt)
	if err != nil {
		t.Fatalf("NewPendingEntry: %v", err)
	}

	if pending.Status != StatusCreating {
		t.Fatalf("estado inicial = %q, esperado %q", pending.Status, StatusCreating)
	}

	if err := catalog.Add(pending); err != nil {
		t.Fatalf("Add pending: %v", err)
	}

	if err := catalog.SetActive(id); !errors.Is(err, ErrVaultNotReady) {
		t.Fatalf("SetActive de bóveda pendiente: se esperaba ErrVaultNotReady, recibido %v", err)
	}

	if catalog.ActiveVaultID != "" {
		t.Fatalf("una bóveda pendiente quedó activa: %q", catalog.ActiveVaultID)
	}

	if err := catalog.MarkReady(id); err != nil {
		t.Fatalf("MarkReady: %v", err)
	}

	entry, ok := catalog.Find(id)
	if !ok || entry.Status != StatusReady {
		t.Fatalf("entrada después de MarkReady: %#v, encontrada=%v", entry, ok)
	}

	if err := catalog.SetActive(id); err != nil {
		t.Fatalf("SetActive: %v", err)
	}

	if catalog.ActiveVaultID != id {
		t.Fatalf("ActiveVaultID = %q, esperado %q", catalog.ActiveVaultID, id)
	}

	if err := catalog.ClearActive(); err != nil {
		t.Fatalf("ClearActive: %v", err)
	}

	if catalog.ActiveVaultID != "" {
		t.Fatalf("ActiveVaultID después de ClearActive = %q", catalog.ActiveVaultID)
	}
}

func TestCatalogRejectsInvalidVaultStatus(t *testing.T) {
	entry := testEntry(t, LegacyVaultID, "Personal")
	entry.Status = "unknown"

	catalog := Catalog{
		Version: CatalogVersion,
		Vaults:  []Entry{entry},
	}

	if err := catalog.Validate(); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("Validate: se esperaba ErrInvalidCatalog, recibido %v", err)
	}

	catalog = New()
	if err := catalog.Add(entry); !errors.Is(err, ErrInvalidStatus) {
		t.Fatalf("Add: se esperaba ErrInvalidStatus, recibido %v", err)
	}
}

func TestCatalogActiveVaultMustExistAndBeReady(t *testing.T) {
	catalog := New()

	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}

	catalog.ActiveVaultID = id
	if err := catalog.Validate(); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("se aceptó una bóveda activa inexistente: %v", err)
	}

	catalog.ActiveVaultID = ""

	pending, err := NewPendingEntry(
		id,
		"Pendiente",
		time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC),
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := catalog.Add(pending); err != nil {
		t.Fatal(err)
	}

	catalog.ActiveVaultID = id
	if err := catalog.Validate(); !errors.Is(err, ErrInvalidCatalog) {
		t.Fatalf("se aceptó una bóveda pendiente como activa: %v", err)
	}

	catalog.ActiveVaultID = ""
	if err := catalog.MarkReady(id); err != nil {
		t.Fatal(err)
	}
	if err := catalog.SetActive(id); err != nil {
		t.Fatal(err)
	}
	if err := catalog.Validate(); err != nil {
		t.Fatalf("catálogo activo válido rechazado: %v", err)
	}
}

func TestNewPendingEntryRejectsLegacyID(t *testing.T) {
	_, err := NewPendingEntry(
		LegacyVaultID,
		"Personal",
		time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC),
	)

	if !errors.Is(err, ErrInvalidID) {
		t.Fatalf("se esperaba ErrInvalidID, recibido %v", err)
	}
}

func TestCatalogPersistsPendingAndActiveLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "GEN2FA", "vault-catalog.json")
	catalog := New()

	id, err := NewID()
	if err != nil {
		t.Fatal(err)
	}

	pending, err := NewPendingEntry(
		id,
		"Recuperable",
		time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC),
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := catalog.Add(pending); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, catalog); err != nil {
		t.Fatalf("guardar creación pendiente: %v", err)
	}

	loaded, exists, err := Load(path)
	if err != nil {
		t.Fatalf("cargar creación pendiente: %v", err)
	}
	if !exists {
		t.Fatal("no se encontró el catálogo persistido")
	}

	entry, ok := loaded.Find(id)
	if !ok || entry.Status != StatusCreating {
		t.Fatalf("estado pendiente no conservado: %#v, encontrada=%v", entry, ok)
	}

	if err := loaded.MarkReady(id); err != nil {
		t.Fatal(err)
	}
	if err := loaded.SetActive(id); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, loaded); err != nil {
		t.Fatalf("guardar bóveda activa: %v", err)
	}

	reloaded, exists, err := Load(path)
	if err != nil {
		t.Fatalf("recargar catálogo activo: %v", err)
	}
	if !exists {
		t.Fatal("no se encontró el catálogo actualizado")
	}

	entry, ok = reloaded.Find(id)
	if !ok || entry.Status != StatusReady {
		t.Fatalf("estado ready no conservado: %#v, encontrada=%v", entry, ok)
	}
	if reloaded.ActiveVaultID != id {
		t.Fatalf("bóveda activa no conservada: %q, esperado %q", reloaded.ActiveVaultID, id)
	}
}

func TestCatalogRemovePendingEntry(t *testing.T) {
	catalog := New()

	pendingID, err := NewID()
	if err != nil {
		t.Fatal(err)
	}

	pending, err := NewPendingEntry(
		pendingID,
		"Pendiente",
		time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC),
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := catalog.Add(pending); err != nil {
		t.Fatal(err)
	}

	readyID, err := NewID()
	if err != nil {
		t.Fatal(err)
	}

	if err := catalog.Add(testEntry(t, readyID, "Conservada")); err != nil {
		t.Fatal(err)
	}

	if err := catalog.RemovePending(pendingID); err != nil {
		t.Fatalf("RemovePending: %v", err)
	}

	if _, ok := catalog.Find(pendingID); ok {
		t.Fatal("la entrada pendiente sigue en el catálogo")
	}

	if entry, ok := catalog.Find(readyID); !ok || entry.Status != StatusReady {
		t.Fatalf("la entrada lista no se conservó: %#v, encontrada=%v", entry, ok)
	}

	if err := catalog.RemovePending(readyID); !errors.Is(err, ErrVaultNotPending) {
		t.Fatalf("se esperaba ErrVaultNotPending para una bóveda lista, recibido %v", err)
	}

	if err := catalog.SetActive(readyID); err != nil {
		t.Fatal(err)
	}

	if err := catalog.RemovePending(readyID); !errors.Is(err, ErrVaultNotPending) {
		t.Fatalf("se esperaba ErrVaultNotPending para la bóveda activa, recibido %v", err)
	}

	missingID, err := NewID()
	if err != nil {
		t.Fatal(err)
	}

	if err := catalog.RemovePending(missingID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("se esperaba ErrNotFound, recibido %v", err)
	}

	if err := catalog.Validate(); err != nil {
		t.Fatalf("el catálogo quedó inválido: %v", err)
	}
}

func TestCatalogMarkAndRemoveDeleting(t *testing.T) {
	catalog := New()
	legacy := testEntry(t, LegacyVaultID, "Principal")
	independent := testEntry(t, "0123456789abcdef0123456789abcdef", "Temporal")

	if err := catalog.Add(legacy); err != nil {
		t.Fatal(err)
	}
	if err := catalog.Add(independent); err != nil {
		t.Fatal(err)
	}
	if err := catalog.SetActive(legacy.ID); err != nil {
		t.Fatal(err)
	}
	if err := catalog.MarkDeleting(legacy.ID); !errors.Is(err, ErrVaultActive) {
		t.Fatalf("bóveda activa: se esperaba ErrVaultActive, recibido %v", err)
	}
	if err := catalog.MarkDeleting(independent.ID); err != nil {
		t.Fatalf("MarkDeleting: %v", err)
	}
	if err := catalog.Validate(); err != nil {
		t.Fatalf("catálogo con eliminación pendiente inválido: %v", err)
	}
	if err := catalog.RemoveDeleting(independent.ID); err != nil {
		t.Fatalf("RemoveDeleting: %v", err)
	}
	if _, found := catalog.Find(independent.ID); found {
		t.Fatal("la entrada eliminada sigue en el catálogo")
	}
	if _, found := catalog.Find(legacy.ID); !found {
		t.Fatal("se eliminó una bóveda no seleccionada")
	}
}

func TestCatalogMarkReadyOnlyTransitionsCreating(t *testing.T) {
	t.Run("ready vault", func(t *testing.T) {
		catalog := New()
		id, err := NewID()
		if err != nil {
			t.Fatal(err)
		}

		if err := catalog.Add(testEntry(t, id, "Lista")); err != nil {
			t.Fatal(err)
		}

		if err := catalog.MarkReady(id); !errors.Is(err, ErrVaultNotPending) {
			t.Fatalf("MarkReady de bóveda lista: se esperaba ErrVaultNotPending, recibido %v", err)
		}

		entry, ok := catalog.Find(id)
		if !ok || entry.Status != StatusReady {
			t.Fatalf("la bóveda lista cambió inesperadamente: %#v, encontrada=%v", entry, ok)
		}
	})

	t.Run("deleting vault", func(t *testing.T) {
		catalog := New()
		id, err := NewID()
		if err != nil {
			t.Fatal(err)
		}

		if err := catalog.Add(testEntry(t, id, "En eliminación")); err != nil {
			t.Fatal(err)
		}

		if err := catalog.MarkDeleting(id); err != nil {
			t.Fatalf("MarkDeleting: %v", err)
		}

		if err := catalog.MarkReady(id); !errors.Is(err, ErrVaultNotPending) {
			t.Fatalf("MarkReady de bóveda en eliminación: se esperaba ErrVaultNotPending, recibido %v", err)
		}

		entry, ok := catalog.Find(id)
		if !ok || entry.Status != StatusDeleting {
			t.Fatalf("la bóveda en eliminación cambió inesperadamente: %#v, encontrada=%v", entry, ok)
		}

		if err := catalog.Validate(); err != nil {
			t.Fatalf("el catálogo quedó inválido: %v", err)
		}
	})
}
