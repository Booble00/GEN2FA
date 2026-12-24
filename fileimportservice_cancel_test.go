package main

import "testing"

func TestFileImportServiceEncryptedCancelInvalidatesPreview(t *testing.T) {
	t.Run("Aegis", func(t *testing.T) {
		vault, _, _ := createTestVault(t)
		defer vault.ServiceShutdown()

		if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
			t.Fatal(err)
		}

		service := NewFileImportService(vault)
		defer service.CancelImport()

		locked := selectEncryptedAegis(t, service, writeOfficialEncryptedAegisFixture(t))
		items, err := service.UnlockEncryptedFile(locked.ID, "test")
		if err != nil {
			t.Fatal(err)
		}

		var selected []string
		for _, item := range items {
			if item.Status == "ready" || item.Status == "review" {
				selected = append(selected, item.ID)
			}
		}
		if len(selected) == 0 {
			t.Fatal("no hay cuentas seleccionables")
		}

		if err := service.CancelImport(); err != nil {
			t.Fatal(err)
		}

		if _, err := service.UnlockEncryptedFile(locked.ID, "test"); err == nil {
			t.Fatal("se permitió desbloquear una vista previa cancelada")
		}

		passwords := map[string]string{locked.ID: "test"}
		if _, err := service.ConfirmImportWithPasswords(selected, passwords); err == nil {
			t.Fatal("se permitió confirmar una importación cancelada")
		}
		if len(passwords) != 0 {
			t.Fatal("no se limpiaron las contraseñas temporales")
		}

		accounts, err := vault.ListAccounts()
		if err != nil || len(accounts) != 0 {
			t.Fatalf("la bóveda cambió: cuentas=%d, err=%v", len(accounts), err)
		}
	})

	t.Run("2FAS", func(t *testing.T) {
		vault, _, _ := createTestVault(t)
		defer vault.ServiceShutdown()

		if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
			t.Fatal(err)
		}

		service := NewFileImportService(vault)
		defer service.CancelImport()

		locked := selectEncryptedTwoFAS(t, service, writeOfficialEncryptedTwoFASFixture(t))
		items, err := service.UnlockEncryptedFile(locked.ID, "example.com")
		if err != nil {
			t.Fatal(err)
		}

		var selected []string
		for _, item := range items {
			if item.Status == "ready" || item.Status == "review" {
				selected = append(selected, item.ID)
			}
		}
		if len(selected) == 0 {
			t.Fatal("no hay cuentas seleccionables")
		}

		if err := service.CancelImport(); err != nil {
			t.Fatal(err)
		}

		if _, err := service.UnlockEncryptedFile(locked.ID, "example.com"); err == nil {
			t.Fatal("se permitió desbloquear una vista previa cancelada")
		}

		passwords := map[string]string{locked.ID: "example.com"}
		if _, err := service.ConfirmImportWithPasswords(selected, passwords); err == nil {
			t.Fatal("se permitió confirmar una importación cancelada")
		}
		if len(passwords) != 0 {
			t.Fatal("no se limpiaron las contraseñas temporales")
		}

		accounts, err := vault.ListAccounts()
		if err != nil || len(accounts) != 0 {
			t.Fatalf("la bóveda cambió: cuentas=%d, err=%v", len(accounts), err)
		}
	})
}
