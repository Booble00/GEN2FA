package main

import (
	"testing"

	"gen2fa.local/desktop/internal/otp"
)

func TestVaultGroupsAndAccountTagsPersistAtomically(t *testing.T) {
	service, _, _ := createTestVault(t)
	defer service.ServiceShutdown()
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}

	secret, err := otp.GenerateSecret()
	if err != nil {
		t.Fatal(err)
	}
	account, err := service.AddAccount("totp", "Example", "alice@example.com", secret, "SHA1", 6, 30, "0")
	if err != nil {
		t.Fatal(err)
	}
	group, err := service.CreateGroup("Trabajo", "server")
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	if group.ID == "" || group.AccountCount != 0 {
		t.Fatalf("unexpected new group: %#v", group)
	}
	if err := service.UpdateAccountOrganization(account.ID, group.ID, []string{"Infraestructura", "Urgente"}); err != nil {
		t.Fatalf("UpdateAccountOrganization: %v", err)
	}

	groups, err := service.ListGroups()
	if err != nil || len(groups) != 1 || groups[0].AccountCount != 1 {
		t.Fatalf("ListGroups = %#v, err=%v", groups, err)
	}
	accounts, err := service.ListAccounts()
	if err != nil || len(accounts) != 1 {
		t.Fatalf("ListAccounts = %#v, err=%v", accounts, err)
	}
	if accounts[0].GroupID != group.ID || len(accounts[0].Tags) != 2 || accounts[0].Tags[0] != "Infraestructura" {
		t.Fatalf("account organization was not stored: %#v", accounts[0])
	}

	if err := service.Lock(); err != nil {
		t.Fatal(err)
	}
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	accounts, err = service.ListAccounts()
	if err != nil || len(accounts) != 1 || accounts[0].GroupID != group.ID || len(accounts[0].Tags) != 2 {
		t.Fatalf("organization metadata did not survive reopen: %#v, err=%v", accounts, err)
	}

	if err := service.DeleteGroup(group.ID); err != nil {
		t.Fatalf("DeleteGroup: %v", err)
	}
	accounts, err = service.ListAccounts()
	if err != nil || len(accounts) != 1 || accounts[0].GroupID != "" {
		t.Fatalf("deleting a group should leave its account unassigned: %#v, err=%v", accounts, err)
	}
}

func TestVaultGroupsRejectDuplicateNamesAndInvalidAssignments(t *testing.T) {
	service, _, _ := createTestVault(t)
	defer service.ServiceShutdown()
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateGroup("Personal", "user"); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateGroup("personal", "user"); err == nil {
		t.Fatal("case-insensitive duplicate group name accepted")
	}
	secret, _ := otp.GenerateSecret()
	account, err := service.AddAccount("totp", "Example", "alice", secret, "SHA1", 6, 30, "0")
	if err != nil {
		t.Fatal(err)
	}
	if err := service.UpdateAccountOrganization(account.ID, "missing-group", nil); err == nil {
		t.Fatal("account assignment to nonexistent group accepted")
	}
	if err := service.UpdateAccountOrganization(account.ID, "", []string{"Urgente", " urgente "}); err == nil {
		t.Fatal("duplicate account tags accepted")
	}
}

func TestVaultGroupsReorderRequiresCompleteUniqueIDs(t *testing.T) {
	service, _, _ := createTestVault(t)
	defer service.ServiceShutdown()
	if err := service.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatal(err)
	}
	first, err := service.CreateGroup("Primero", "user")
	if err != nil {
		t.Fatal(err)
	}
	second, err := service.CreateGroup("Segundo", "cloud")
	if err != nil {
		t.Fatal(err)
	}
	if err := service.SetGroupOrder([]string{second.ID, first.ID}); err != nil {
		t.Fatalf("SetGroupOrder: %v", err)
	}
	groups, err := service.ListGroups()
	if err != nil || len(groups) != 2 || groups[0].ID != second.ID || groups[1].ID != first.ID {
		t.Fatalf("group order not persisted: %#v, err=%v", groups, err)
	}
	if err := service.SetGroupOrder([]string{first.ID, first.ID}); err == nil {
		t.Fatal("repeated group IDs accepted")
	}
}
