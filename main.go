package main

import (
	"embed"
	"log"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	vaultService := NewVaultService()
	securityService := NewSecurityService(vaultService)
	qrImportService := NewQRImportService(vaultService)
	qrExportService := NewQRExportService(vaultService)
	fileImportService := NewFileImportService(vaultService)
	backupService := NewBackupService(vaultService)

	app := application.New(application.Options{
		Name:        "GEN2FA",
		Description: "Autenticador de escritorio local con bóveda cifrada",

		Services: []application.Service{
			application.NewService(vaultService),
			application.NewService(securityService),
			application.NewService(qrImportService),
			application.NewService(qrExportService),
			application.NewService(fileImportService),
			application.NewService(backupService),
		},

		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},

		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
	})

	qrImportService.setImageSelector(func() ([]string, error) {
		return app.Dialog.OpenFile().
			SetTitle("Seleccionar imágenes con códigos QR de autenticación").
			AddFilter("Imágenes compatibles", "*.png;*.jpg;*.jpeg;*.gif").
			PromptForMultipleSelection()
	})

	fileImportService.setFileSelector(func() ([]string, error) {
		return app.Dialog.OpenFile().
			SetTitle("Seleccionar exportaciones de autenticadores").
			AddFilter("Exportaciones compatibles", "*.json;*.2fas;*.csv;*.txt;*.uri;*.otpauth").
			PromptForMultipleSelection()
	})

	securityService.setApplication(app)
	backupService.setApplication(app)

	window := app.Window.NewWithOptions(
		application.WebviewWindowOptions{
			Title:            "GEN2FA — Authenticator Desktop",
			Width:            1120,
			Height:           740,
			MinWidth:         900,
			MinHeight:        620,
			BackgroundColour: application.NewRGB(11, 16, 32),
			URL:              "/",
		},
	)

	window.OnWindowEvent(
		events.Common.WindowLostFocus,
		func(_ *application.WindowEvent) {
			securityService.onWindowLostFocus()
		},
	)

	window.OnWindowEvent(
		events.Common.WindowFocus,
		func(_ *application.WindowEvent) {
			securityService.onWindowFocus()
		},
	)

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
