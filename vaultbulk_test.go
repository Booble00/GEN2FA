package main

import (
	"testing"

	"gen2fa.local/desktop/internal/otp"
)

func addBulkTestAccount(t *testing.T, service *VaultService, issuer, name string) AccountView {
	t.Helper()
	secret, err := otp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	account, err := service.AddAccount("totp", issuer, name, secret, "SHA1", 6, 30, "0")
	if err != nil {
		t.Fatal(err)
	}
	return account
}

func TestBulkAccountOperationsAreAtomicAndPersisted(t *testing.T) {
	service, _, _ := createTestVault(t)
	defer service.ServiceShutdown()
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	first := addBulkTestAccount(t, service, "GitHub", "alice")
	second := addBulkTestAccount(t, service, "Google", "alice")
	group, err := service.CreateGroup("Trabajo", "server")
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{first.ID, second.ID}
	if err := service.UpdateAccountsOrganization(ids, group.ID, []string{"infra", "critico"}); err != nil {
		t.Fatalf("UpdateAccountsOrganization: %v", err)
	}
	if err := service.SetAccountsFavorite(ids, true); err != nil {
		t.Fatalf("SetAccountsFavorite: %v", err)
	}
	accounts, err := service.ListAccounts()
	if err != nil || len(accounts) != 2 {
		t.Fatalf("ListAccounts = %d, err=%v", len(accounts), err)
	}
	for _, account := range accounts {
		if account.GroupID != group.ID || len(account.Tags) != 2 || !account.Favorite {
			t.Fatalf("bulk metadata was not applied: %#v", account)
		}
	}

	if err := service.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	accounts, err = service.ListAccounts()
	if err != nil || len(accounts) != 2 || accounts[0].GroupID != group.ID {
		t.Fatalf("bulk metadata did not survive reopen: %#v, err=%v", accounts, err)
	}

	if err := service.DeleteAccounts([]string{first.ID}); err != nil {
		t.Fatalf("DeleteAccounts: %v", err)
	}
	accounts, err = service.ListAccounts()
	if err != nil || len(accounts) != 1 || accounts[0].ID != second.ID || accounts[0].SortOrder != 0 {
		t.Fatalf("bulk deletion/order compaction failed: %#v, err=%v", accounts, err)
	}
}

func TestBulkAccountOperationsRejectInvalidSelectionWithoutChanges(t *testing.T) {
	service, _, _ := createTestVault(t)
	defer service.ServiceShutdown()
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	account := addBulkTestAccount(t, service, "Example", "alice")
	if err := service.SetAccountsFavorite([]string{account.ID, account.ID}, true); err == nil {
		t.Fatal("repeated account IDs were accepted")
	}
	if err := service.UpdateAccountsOrganization([]string{account.ID, "00000000000000000000000000000000"}, "", nil); err == nil {
		t.Fatal("missing account ID was accepted")
	}
	accounts, err := service.ListAccounts()
	if err != nil || len(accounts) != 1 || accounts[0].Favorite || accounts[0].GroupID != "" {
		t.Fatalf("invalid bulk operation changed the vault: %#v, err=%v", accounts, err)
	}
}
