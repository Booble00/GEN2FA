package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gen2fa.local/desktop/internal/otp"
)

func TestQRExportGoogleMigrationImportsCompleteBatchIntoAnotherVault(t *testing.T) {
	const accountCount = 65

	// Bóveda de origen.
	sourceVault, _, _ := createTestVault(t)
	defer sourceVault.ServiceShutdown()

	if err := sourceVault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("unlock source vault: %v", err)
	}

	// Bóveda de destino independiente.
	targetVault, _, _ := createTestVault(t)
	defer targetVault.ServiceShutdown()

	if err := targetVault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("unlock target vault: %v", err)
	}

	originalAccounts := make([]AccountView, 0, accountCount)
	accountIDs := make([]string, 0, accountCount)

	algorithms := []string{"SHA1", "SHA256", "SHA512"}

	for i := 0; i < accountCount; i++ {
		kind := "totp"
		digits := 6
		counter := "0"

		if i%5 == 0 {
			kind = "hotp"
			counter = fmt.Sprintf("%d", 1000+i)
		}

		if i%2 == 0 {
			digits = 8
		}

		accountName := fmt.Sprintf(
			"user-%03d-%s",
			i,
			strings.Repeat("x", 100),
		)

		secret, err := otp.GenerateSecret()
		if err != nil {
			t.Fatalf("generate secret %d: %v", i, err)
		}

		view, err := sourceVault.AddAccount(
			kind,
			"Example",
			accountName,
			secret,
			algorithms[i%len(algorithms)],
			digits,
			30,
			counter,
		)

		secret = ""

		if err != nil {
			t.Fatalf("add source account %d: %v", i, err)
		}

		originalAccounts = append(originalAccounts, view)
		accountIDs = append(accountIDs, view.ID)
	}

	// Exportar las cuentas desde la primera bóveda.
	exportService := NewQRExportService(sourceVault)

	exportResult, err := exportService.GenerateGoogleMigrationQRs(
		accountIDs,
		true,
	)
	if err != nil {
		t.Fatalf("export Google migration: %v", err)
	}

	defer clearQRExportResult(&exportResult)

	if exportResult.AccountCount != accountCount {
		t.Fatalf(
			"exported account count = %d; expected %d",
			exportResult.AccountCount,
			accountCount,
		)
	}

	if exportResult.QRCount != len(exportResult.QRs) ||
		len(exportResult.QRs) < 2 {
		t.Fatalf(
			"invalid export QR count: metadata=%d, actual=%d",
			exportResult.QRCount,
			len(exportResult.QRs),
		)
	}

	// Guardar temporalmente los PNG para utilizar el selector real
	// del servicio de importación.
	tempDir := t.TempDir()
	paths := make([]string, 0, len(exportResult.QRs))

	for i, qrImage := range exportResult.QRs {
		if qrImage.Index != i+1 {
			t.Fatalf(
				"export QR index = %d; expected %d",
				qrImage.Index,
				i+1,
			)
		}

		assertQRExportPNG(t, qrImage.PNG)

		path := filepath.Join(
			tempDir,
			fmt.Sprintf("google-migration-%03d.png", i+1),
		)

		if err := os.WriteFile(path, qrImage.PNG, 0o600); err != nil {
			t.Fatalf("write temporary QR image %d: %v", i, err)
		}

		paths = append(paths, path)
	}

	// Conectar los PNG temporales al selector nativo del importador.
	importService := NewQRImportService(targetVault)
	defer importService.ServiceShutdown()

	importService.setImageSelector(func() ([]string, error) {
		return append([]string(nil), paths...), nil
	})

	previews, err := importService.SelectAndPreviewQRImages()
	if err != nil {
		t.Fatalf("preview exported migration images: %v", err)
	}

	if len(previews) != accountCount {
		t.Fatalf(
			"preview returned %d accounts; expected %d",
			len(previews),
			accountCount,
		)
	}

	selectedIDs := make([]string, 0, len(previews))

	for i, preview := range previews {
		if preview.Status != "ready" {
			t.Fatalf(
				"preview %d has status %q instead of ready: %s",
				i,
				preview.Status,
				preview.Message,
			)
		}

		if preview.ID == "" {
			t.Fatalf("preview %d has an empty ID", i)
		}

		selectedIDs = append(selectedIDs, preview.ID)
	}

	// Confirmar una única importación atómica de todas las cuentas.
	imported, err := importService.ConfirmQRImport(selectedIDs)
	if err != nil {
		t.Fatalf("confirm complete Google migration import: %v", err)
	}

	if len(imported) != accountCount {
		t.Fatalf(
			"import returned %d accounts; expected %d",
			len(imported),
			accountCount,
		)
	}

	// Comprobar el contenido finalmente guardado en la bóveda de destino.
	storedAccounts, err := targetVault.ListAccounts()
	if err != nil {
		t.Fatalf("list target vault accounts: %v", err)
	}

	if len(storedAccounts) != accountCount {
		t.Fatalf(
			"target vault contains %d accounts; expected %d",
			len(storedAccounts),
			accountCount,
		)
	}

	for i := range originalAccounts {
		got := storedAccounts[i]
		want := originalAccounts[i]

		if got.Issuer != want.Issuer {
			t.Errorf(
				"account %d issuer = %q; expected %q",
				i,
				got.Issuer,
				want.Issuer,
			)
		}

		if got.Account != want.Account {
			t.Errorf(
				"account %d name = %q; expected %q",
				i,
				got.Account,
				want.Account,
			)
		}

		if got.Kind != want.Kind {
			t.Errorf(
				"account %d kind = %q; expected %q",
				i,
				got.Kind,
				want.Kind,
			)
		}

		if got.Algorithm != want.Algorithm {
			t.Errorf(
				"account %d algorithm = %q; expected %q",
				i,
				got.Algorithm,
				want.Algorithm,
			)
		}

		if got.Digits != want.Digits {
			t.Errorf(
				"account %d digits = %d; expected %d",
				i,
				got.Digits,
				want.Digits,
			)
		}

		if got.Period != want.Period {
			t.Errorf(
				"account %d period = %d; expected %d",
				i,
				got.Period,
				want.Period,
			)
		}

		if got.Counter != want.Counter {
			t.Errorf(
				"account %d counter = %q; expected %q",
				i,
				got.Counter,
				want.Counter,
			)
		}
	}
}
