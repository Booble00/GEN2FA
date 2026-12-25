package main

import (
	"bytes"
	"encoding/json"
	"image/png"
	"testing"

	"gen2fa.local/desktop/internal/otp"
)

func addQRExportTestAccount(
	t *testing.T,
	vault *VaultService,
	kind string,
	issuer string,
	accountName string,
	period uint64,
	counter string,
) (AccountView, string) {
	t.Helper()

	secret, err := otp.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}

	view, err := vault.AddAccount(
		kind,
		issuer,
		accountName,
		secret,
		"SHA1",
		6,
		period,
		counter,
	)
	if err != nil {
		t.Fatalf("AddAccount: %v", err)
	}

	return view, secret
}

func assertQRExportPNG(t *testing.T, data []byte) {
	t.Helper()

	if len(data) == 0 {
		t.Fatal("la imagen PNG está vacía")
	}

	img, err := png.Decode(bytes.NewReader(data))
	if err != nil {
		t.Fatalf("la imagen generada no es un PNG válido: %v", err)
	}

	bounds := img.Bounds()

	if bounds.Dx() <= 0 || bounds.Dy() <= 0 {
		t.Fatalf(
			"dimensiones de imagen inválidas: %v",
			bounds,
		)
	}
}

func assertQRExportDoesNotExposeSecret(
	t *testing.T,
	result QRExportResult,
	secret string,
) {
	t.Helper()

	serialized, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}

	if bytes.Contains(serialized, []byte(secret)) {
		t.Fatal(
			"la respuesta JSON contiene la semilla en texto plano",
		)
	}
}

func TestQRExportOTPAuthGeneratesValidPNG(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("UnlockWithPassword: %v", err)
	}

	view, secret := addQRExportTestAccount(
		t,
		vault,
		"totp",
		"Example",
		"alice@example.com",
		30,
		"0",
	)

	if err := vault.UpdateAccountAppearance(
		view.ID,
		"Correo principal",
		"mail",
	); err != nil {
		t.Fatalf("UpdateAccountAppearance: %v", err)
	}

	service := NewQRExportService(vault)

	result, err := service.GenerateOTPAuthQR(view.ID, true)
	if err != nil {
		t.Fatalf("GenerateOTPAuthQR: %v", err)
	}

	if result.Format != "otpauth" {
		t.Fatalf("Format = %q; esperado otpauth", result.Format)
	}

	if result.AccountCount != 1 {
		t.Fatalf(
			"AccountCount = %d; esperado 1",
			result.AccountCount,
		)
	}

	if result.QRCount != 1 || len(result.QRs) != 1 {
		t.Fatalf(
			"cantidad de QR inesperada: QRCount=%d, len=%d",
			result.QRCount,
			len(result.QRs),
		)
	}

	qrImage := result.QRs[0]

	if qrImage.Index != 1 || qrImage.Total != 1 {
		t.Fatalf(
			"metadatos de QR inesperados: %#v",
			qrImage,
		)
	}

	if qrImage.AccountCount != 1 {
		t.Fatalf(
			"AccountCount del QR = %d; esperado 1",
			qrImage.AccountCount,
		)
	}

	if len(qrImage.Labels) != 1 ||
		qrImage.Labels[0] != "Correo principal" {
		t.Fatalf(
			"etiquetas inesperadas: %#v",
			qrImage.Labels,
		)
	}

	assertQRExportPNG(t, qrImage.PNG)
	assertQRExportDoesNotExposeSecret(t, result, secret)
}

func TestQRExportGoogleMigrationGeneratesValidPNG(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("UnlockWithPassword: %v", err)
	}

	totpView, totpSecret := addQRExportTestAccount(
		t,
		vault,
		"totp",
		"GitHub",
		"alice",
		30,
		"0",
	)

	hotpView, hotpSecret := addQRExportTestAccount(
		t,
		vault,
		"hotp",
		"Hardware",
		"token",
		30,
		"7",
	)

	service := NewQRExportService(vault)

	result, err := service.GenerateGoogleMigrationQRs(
		[]string{
			totpView.ID,
			hotpView.ID,
		},
		true,
	)
	if err != nil {
		t.Fatalf("GenerateGoogleMigrationQRs: %v", err)
	}

	if result.Format != "google-migration" {
		t.Fatalf(
			"Format = %q; esperado google-migration",
			result.Format,
		)
	}

	if result.AccountCount != 2 {
		t.Fatalf(
			"AccountCount = %d; esperado 2",
			result.AccountCount,
		)
	}

	if result.QRCount != 1 || len(result.QRs) != 1 {
		t.Fatalf(
			"cantidad de QR inesperada: QRCount=%d, len=%d",
			result.QRCount,
			len(result.QRs),
		)
	}

	qrImage := result.QRs[0]

	if qrImage.AccountCount != 2 {
		t.Fatalf(
			"AccountCount del QR = %d; esperado 2",
			qrImage.AccountCount,
		)
	}

	if len(qrImage.Labels) != 2 {
		t.Fatalf(
			"cantidad de etiquetas = %d; esperado 2",
			len(qrImage.Labels),
		)
	}

	if qrImage.Labels[0] != "GitHub — alice" {
		t.Fatalf(
			"primera etiqueta inesperada: %q",
			qrImage.Labels[0],
		)
	}

	if qrImage.Labels[1] != "Hardware — token" {
		t.Fatalf(
			"segunda etiqueta inesperada: %q",
			qrImage.Labels[1],
		)
	}

	assertQRExportPNG(t, qrImage.PNG)
	assertQRExportDoesNotExposeSecret(t, result, totpSecret)
	assertQRExportDoesNotExposeSecret(t, result, hotpSecret)
}

func TestQRExportRequiresExplicitConfirmation(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	view, _ := addQRExportTestAccount(
		t,
		vault,
		"totp",
		"Example",
		"alice",
		30,
		"0",
	)

	service := NewQRExportService(vault)

	if _, err := service.GenerateOTPAuthQR(view.ID, false); err == nil {
		t.Fatal("GenerateOTPAuthQR aceptó una exportación sin confirmación")
	}

	if _, err := service.GenerateGoogleMigrationQRs(
		[]string{view.ID},
		false,
	); err == nil {
		t.Fatal("GenerateGoogleMigrationQRs aceptó una exportación sin confirmación")
	}
}

func TestQRExportRejectsLockedVault(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	view, _ := addQRExportTestAccount(
		t,
		vault,
		"totp",
		"Example",
		"alice",
		30,
		"0",
	)

	if err := vault.Lock(); err != nil {
		t.Fatalf("Lock: %v", err)
	}

	service := NewQRExportService(vault)

	if _, err := service.GenerateOTPAuthQR(view.ID, true); err == nil {
		t.Fatal("la exportación estándar funcionó con el vault bloqueado")
	}

	if _, err := service.GenerateGoogleMigrationQRs(
		[]string{view.ID},
		true,
	); err == nil {
		t.Fatal("la exportación Google funcionó con el vault bloqueado")
	}
}

func TestQRExportRejectsInvalidAccountSelection(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	view, _ := addQRExportTestAccount(
		t,
		vault,
		"totp",
		"Example",
		"alice",
		30,
		"0",
	)

	service := NewQRExportService(vault)

	tests := []struct {
		name string
		ids  []string
	}{
		{
			name: "selección vacía",
			ids:  []string{},
		},
		{
			name: "identificador desconocido",
			ids:  []string{"00000000000000000000000000000000"},
		},
		{
			name: "identificador duplicado",
			ids:  []string{view.ID, view.ID},
		},
		{
			name: "identificador vacío",
			ids:  []string{""},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := service.GenerateGoogleMigrationQRs(
				test.ids,
				true,
			); err == nil {
				t.Fatal("se aceptó una selección inválida")
			}
		})
	}
}

func TestQRExportGoogleMigrationRejectsUnsupportedTOTPPeriod(t *testing.T) {
	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	view, _ := addQRExportTestAccount(
		t,
		vault,
		"totp",
		"Example",
		"alice",
		60,
		"0",
	)

	service := NewQRExportService(vault)

	result, err := service.GenerateGoogleMigrationQRs(
		[]string{view.ID},
		true,
	)

	if err == nil {
		t.Fatal(
			"se exportó una cuenta TOTP de 60 segundos como migración Google",
		)
	}

	if len(result.QRs) != 0 {
		t.Fatal(
			"se devolvieron imágenes parciales después del error",
		)
	}
}

func TestQRExportRejectsNilVault(t *testing.T) {
	service := NewQRExportService(nil)

	if _, err := service.GenerateOTPAuthQR("account-id", true); err == nil {
		t.Fatal("el servicio aceptó una bóveda nil")
	}

	if _, err := service.GenerateGoogleMigrationQRs(
		[]string{"account-id"},
		true,
	); err == nil {
		t.Fatal("el servicio Google aceptó una bóveda nil")
	}
}
