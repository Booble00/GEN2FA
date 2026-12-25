package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gen2fa.local/desktop/internal/otp"
)

func TestQRImportRejectsFileSelectionOverConfiguredLimit(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	importer := NewQRImportService(vault)
	defer importer.ServiceShutdown()

	selectorCalled := false

	importer.setImageSelector(func() ([]string, error) {
		selectorCalled = true
		return make([]string, maxQRFiles+1), nil
	})

	previews, err := importer.SelectAndPreviewQRImages()

	if err == nil {
		t.Fatal("se esperaba rechazar una selección con demasiadas imágenes")
	}

	if !strings.Contains(err.Error(), fmt.Sprint(maxQRFiles)) {
		t.Fatalf("mensaje de límite inesperado: %v", err)
	}

	if previews != nil {
		t.Fatalf("no deberían devolverse vistas previas: %#v", previews)
	}

	if !selectorCalled {
		t.Fatal("no se ejecutó el selector de imágenes")
	}
}

func TestQRImportConfirmRejectsMoreThanConfiguredItems(t *testing.T) {
	importer := NewQRImportService(nil)

	ids := make([]string, maxQRItemsPerBatch+1)

	_, err := importer.ConfirmQRImport(ids)

	if err == nil {
		t.Fatal("se esperaba rechazar más identificadores que el límite permitido")
	}

	if !strings.Contains(err.Error(), fmt.Sprint(maxQRItemsPerBatch)) {
		t.Fatalf("mensaje de límite inesperado: %v", err)
	}
}

func TestQRImportCapacityLimitIsAtomicAndAllowsExactCapacity(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	fillQRImportVaultForLimitTest(t, vault, maxAccounts-1)

	twoURI := []string{
		newQRImportLimitTestURI(t, "incoming-a@example.com"),
		newQRImportLimitTestURI(t, "incoming-b@example.com"),
	}

	directory := t.TempDir()

	twoPath := filepath.Join(directory, "two-accounts.png")
	writeQRImportTestImage(t, twoPath, twoURI)

	singlePath := filepath.Join(directory, "single-account.png")
	singleURI := newQRImportLimitTestURI(t, "incoming-c@example.com")

	writeQRImportTestImage(t, singlePath, []string{singleURI})

	importer := NewQRImportService(vault)
	defer importer.ServiceShutdown()

	currentPath := twoPath

	importer.setImageSelector(func() ([]string, error) {
		return []string{currentPath}, nil
	})

	previews, err := importer.SelectAndPreviewQRImages()
	if err != nil {
		t.Fatalf("vista previa de dos cuentas: %v", err)
	}

	if len(previews) != 2 {
		t.Fatalf("se esperaban dos vistas previas, recibidas: %d", len(previews))
	}

	ids := make([]string, 0, len(previews))

	for _, preview := range previews {
		if preview.Status != "ready" {
			t.Fatalf("estado inesperado para %s: %s", preview.Account, preview.Status)
		}
		ids = append(ids, preview.ID)
	}

	_, err = importer.ConfirmQRImport(ids)

	if err == nil {
		t.Fatal("se esperaba rechazar la importación que supera la capacidad de la bóveda")
	}

	if !strings.Contains(strings.ToLower(err.Error()), "máximo") {
		t.Fatalf("error inesperado al superar la capacidad: %v", err)
	}

	afterRejectedImport := countQRImportVaultAccounts(t, vault)

	if afterRejectedImport != maxAccounts-1 {
		t.Fatalf(
			"la importación fallida modificó la bóveda: hay %d cuentas, se esperaban %d",
			afterRejectedImport,
			maxAccounts-1,
		)
	}

	// Una nueva selección invalida la vista previa anterior.
	currentPath = singlePath

	singlePreviews, err := importer.SelectAndPreviewQRImages()
	if err != nil {
		t.Fatalf("vista previa de la cuenta que completa la capacidad: %v", err)
	}

	if len(singlePreviews) != 1 {
		t.Fatalf("se esperaba una cuenta, recibidas: %d", len(singlePreviews))
	}

	if singlePreviews[0].Status != "ready" {
		t.Fatalf("estado inesperado: %s", singlePreviews[0].Status)
	}

	imported, err := importer.ConfirmQRImport([]string{singlePreviews[0].ID})
	if err != nil {
		t.Fatalf("no se pudo importar la cuenta que completa la capacidad: %v", err)
	}

	if len(imported) != 1 {
		t.Fatalf("se esperaba importar una cuenta, se importaron %d", len(imported))
	}

	finalCount := countQRImportVaultAccounts(t, vault)

	if finalCount != maxAccounts {
		t.Fatalf("capacidad final = %d, esperada = %d", finalCount, maxAccounts)
	}
}

func fillQRImportVaultForLimitTest(
	t *testing.T,
	vault *VaultService,
	targetCount int,
) {
	t.Helper()

	if targetCount < 0 || targetCount > maxAccounts {
		t.Fatalf("cantidad de prueba no válida: %d", targetCount)
	}

	vault.mu.Lock()
	defer vault.mu.Unlock()

	payload, err := decodeVaultPayload(vault.sessionPayload)
	if err != nil {
		t.Fatalf("decodificar bóveda de prueba: %v", err)
	}

	defer func() {
		wipeVaultAccountSecrets(payload.Accounts)
	}()

	for i := len(payload.Accounts); i < targetCount; i++ {
		record := vaultAccount{
			ID:        fmt.Sprintf("%032x", i+1),
			Issuer:    "Existing fixture",
			Account:   fmt.Sprintf("existing-%04d", i),
			Kind:      otp.TOTP,
			Secret:    qrImportTestSecret,
			Algorithm: otp.SHA1,
			Digits:    6,
			Period:    30,
			CreatedAt: time.Now().Unix(),
			SortOrder: i,
			Tags:      []string{},
		}

		payload.Accounts = append(payload.Accounts, record)
	}

	if err := vault.persistPayloadLocked(payload); err != nil {
		t.Fatalf("preparar bóveda de capacidad: %v", err)
	}
}

func countQRImportVaultAccounts(t *testing.T, vault *VaultService) int {
	t.Helper()

	vault.mu.Lock()
	defer vault.mu.Unlock()

	payload, err := decodeVaultPayload(vault.sessionPayload)
	if err != nil {
		t.Fatalf("consultar cantidad de cuentas: %v", err)
	}

	defer wipeVaultAccountSecrets(payload.Accounts)

	return len(payload.Accounts)
}

func newQRImportLimitTestURI(t *testing.T, accountName string) string {
	t.Helper()

	secret, err := otp.GenerateSecret()
	if err != nil {
		t.Fatalf("generar semilla de prueba: %v", err)
	}

	uri, err := otp.BuildOTPAuthURI(otp.Account{
		Kind:      otp.TOTP,
		Issuer:    "QR capacity test",
		Account:   accountName,
		Secret:    secret,
		Algorithm: otp.SHA1,
		Digits:    6,
		Period:    30,
	})

	if err != nil {
		t.Fatalf("generar URI de prueba: %v", err)
	}

	return uri
}
