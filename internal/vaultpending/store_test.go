package vaultpending

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"gen2fa.local/desktop/internal/vaultcrypto"
	"gen2fa.local/desktop/internal/vaultstore"
)

func pendingFixture(t *testing.T) (string, string, []byte, []byte) {
	t.Helper()

	configDir := t.TempDir()

	password := "correct horse battery staple"
	serialized, recoveryCode, err := vaultcrypto.Create(
		[]byte(`{"schema_version":1,"accounts":[]}`),
		password,
	)
	if err != nil {
		t.Fatal(err)
	}

	id, err := vaultcrypto.EnvelopeVaultID(serialized)
	if err != nil {
		t.Fatal(err)
	}

	recoveryData, err := vaultcrypto.SealPendingRecovery(
		serialized,
		recoveryCode,
		password,
	)
	if err != nil {
		t.Fatal(err)
	}

	return configDir, id, serialized, recoveryData
}

func TestPendingStoreSaveLoadCommitAndRemove(t *testing.T) {
	configDir, id, serialized, recovery := pendingFixture(t)

	if err := Save(configDir, id, serialized, recovery); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := Save(configDir, id, serialized, recovery); err != nil {
		t.Fatalf("idempotent Save: %v", err)
	}

	loadedVault, loadedRecovery, err := Load(configDir, id)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !bytes.Equal(loadedVault, serialized) ||
		!bytes.Equal(loadedRecovery, recovery) {
		t.Fatal("loaded data differs from saved data")
	}
	wipe(loadedVault)
	wipe(loadedRecovery)

	if err := Commit(configDir, id); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	if err := Commit(configDir, id); err != nil {
		t.Fatalf("idempotent Commit: %v", err)
	}

	finalPath := filepath.Join(configDir, "GEN2FA", "vaults", id, "vault.g2fa")
	finalData, err := vaultstore.Read(finalPath)
	if err != nil {
		t.Fatalf("read final vault: %v", err)
	}
	if !bytes.Equal(finalData, serialized) {
		t.Fatal("committed vault differs from pending envelope")
	}
	wipe(finalData)

	if err := Remove(configDir, id); err != nil {
		t.Fatalf("Remove: %v", err)
	}

	if _, _, err := Load(configDir, id); err == nil {
		t.Fatal("pending file still exists after Remove")
	}

	finalData, err = vaultstore.Read(finalPath)
	if err != nil {
		t.Fatalf("Remove affected the final vault: %v", err)
	}
	wipe(finalData)
}

func TestPendingStoreRejectsInvalidStorageIDs(t *testing.T) {
	configDir, _, serialized, recovery := pendingFixture(t)

	for _, invalidID := range []string{
		"",
		"..",
		"../outside",
		"0123456789ABCDEF0123456789ABCDEF",
		"0123456789abcdef",
	} {
		if err := Save(configDir, invalidID, serialized, recovery); !errors.Is(err, ErrInvalidVaultID) {
			t.Errorf("ID inválido %q: se esperaba ErrInvalidVaultID; recibido %v", invalidID, err)
		}
	}
}

func TestPendingStoreRejectsConflictingPendingData(t *testing.T) {
	configDir, id, serialized, recovery := pendingFixture(t)

	if err := Save(configDir, id, serialized, recovery); err != nil {
		t.Fatal(err)
	}

	different := append([]byte(nil), recovery...)
	different[len(different)-1] ^= 1
	defer wipe(different)

	if err := Save(configDir, id, serialized, different); !errors.Is(err, ErrPendingExists) {
		t.Fatalf("expected ErrPendingExists, received %v", err)
	}
}

func TestPendingStoreRejectsConflictingFinalVault(t *testing.T) {
	configDir, id, serialized, recovery := pendingFixture(t)

	if err := Save(configDir, id, serialized, recovery); err != nil {
		t.Fatal(err)
	}

	path, err := pendingPath(configDir, id)
	if err != nil {
		t.Fatal(err)
	}
	finalPath := filepath.Join(filepath.Dir(path), "vault.g2fa")

	if err := vaultstore.CreateNewAtomic(finalPath, []byte("different vault")); err != nil {
		t.Fatal(err)
	}

	if err := Commit(configDir, id); !errors.Is(err, ErrVaultConflict) {
		t.Fatalf("expected ErrVaultConflict, received %v", err)
	}
}

func TestPendingStoreRejectsCorruptRecord(t *testing.T) {
	configDir, id, serialized, recovery := pendingFixture(t)

	if err := Save(configDir, id, serialized, recovery); err != nil {
		t.Fatal(err)
	}

	path, err := pendingPath(configDir, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := vaultstore.ReplaceAtomic(path, []byte(`{"format":"wrong"}`)); err != nil {
		t.Fatal(err)
	}

	if _, _, err := Load(configDir, id); !errors.Is(err, ErrInvalidPending) {
		t.Fatalf("expected ErrInvalidPending, received %v", err)
	}
}

func TestPendingStoreRemoveIsSafeWhenMissing(t *testing.T) {
	configDir, id, _, _ := pendingFixture(t)

	if err := Remove(configDir, id); err != nil {
		t.Fatalf("Remove missing record: %v", err)
	}

	if _, err := os.Stat(filepath.Join(configDir, "GEN2FA", "vaults", id)); !errors.Is(err, os.ErrNotExist) {
		if err == nil {
			t.Fatal("expected no pending directory to be created by Remove")
		}
		t.Fatalf("unexpected stat error: %v", err)
	}
}

func TestPendingStoreSupportsLegacyStorageID(t *testing.T) {
	configDir, _, serialized, recovery := pendingFixture(t)

	if err := Save(configDir, "legacy", serialized, recovery); err != nil {
		t.Fatalf("Save legacy: %v", err)
	}

	loadedVault, loadedRecovery, err := Load(configDir, "legacy")
	if err != nil {
		t.Fatalf("Load legacy: %v", err)
	}
	if !bytes.Equal(loadedVault, serialized) ||
		!bytes.Equal(loadedRecovery, recovery) {
		t.Fatal("legacy pending data differs from saved data")
	}
	wipe(loadedVault)
	wipe(loadedRecovery)

	if err := Commit(configDir, "legacy"); err != nil {
		t.Fatalf("Commit legacy: %v", err)
	}

	finalPath := filepath.Join(configDir, "GEN2FA", "vault.g2fa")
	finalData, err := vaultstore.Read(finalPath)
	if err != nil {
		t.Fatalf("read legacy vault: %v", err)
	}
	if !bytes.Equal(finalData, serialized) {
		t.Fatal("committed legacy vault differs from pending envelope")
	}
	wipe(finalData)

	if err := Remove(configDir, "legacy"); err != nil {
		t.Fatalf("Remove legacy pending data: %v", err)
	}

	if _, err := vaultstore.Read(finalPath); err != nil {
		t.Fatalf("removing pending data affected legacy vault: %v", err)
	}
}

func TestPendingStoreListsLegacyAndIndependentCreations(t *testing.T) {
	configDir, id, serialized, recovery := pendingFixture(t)

	ids, err := List(configDir)
	if err != nil {
		t.Fatalf("List empty storage: %v", err)
	}
	if len(ids) != 0 {
		t.Fatalf("expected no pending entries, received %v", ids)
	}

	if err := Save(configDir, "legacy", serialized, recovery); err != nil {
		t.Fatalf("Save legacy: %v", err)
	}
	if err := Save(configDir, id, serialized, recovery); err != nil {
		t.Fatalf("Save independent vault: %v", err)
	}

	ids, err = List(configDir)
	if err != nil {
		t.Fatalf("List pending storage: %v", err)
	}
	if len(ids) != 2 || ids[0] != id && ids[1] != id {
		t.Fatalf("expected legacy and %s, received %v", id, ids)
	}
	if ids[0] != "legacy" && ids[1] != "legacy" {
		t.Fatalf("legacy pending creation missing from %v", ids)
	}
}

func TestPendingStoreSupportsIndependentStorageAndEnvelopeIDs(t *testing.T) {
	configDir, envelopeID, serialized, recovery := pendingFixture(t)

	storageID := "0123456789abcdef0123456789abcdef"
	if storageID == envelopeID {
		storageID = "fedcba9876543210fedcba9876543210"
	}
	if storageID == envelopeID {
		t.Fatal("la prueba requiere identificadores distintos")
	}

	if err := Save(configDir, storageID, serialized, recovery); err != nil {
		t.Fatalf("Save with independent storage ID: %v", err)
	}

	loadedVault, loadedRecovery, err := Load(configDir, storageID)
	if err != nil {
		t.Fatalf("Load with independent storage ID: %v", err)
	}
	if !bytes.Equal(loadedVault, serialized) ||
		!bytes.Equal(loadedRecovery, recovery) {
		t.Fatal("loaded data differs from saved data")
	}
	wipe(loadedVault)
	wipe(loadedRecovery)

	ids, err := List(configDir)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(ids) != 1 || ids[0] != storageID {
		t.Fatalf("expected storage ID %q, received %v", storageID, ids)
	}

	if err := Commit(configDir, storageID); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	finalPath := filepath.Join(configDir, "GEN2FA", "vaults", storageID, "vault.g2fa")
	finalData, err := vaultstore.Read(finalPath)
	if err != nil {
		t.Fatalf("read committed vault: %v", err)
	}
	if !bytes.Equal(finalData, serialized) {
		t.Fatal("committed vault differs from the original envelope")
	}
	wipe(finalData)
}

func TestPendingStoreReconcileRemovesOnlyIdenticalCommittedVault(t *testing.T) {
	configDir, id, serialized, recovery := pendingFixture(t)

	if err := Save(configDir, id, serialized, recovery); err != nil {
		t.Fatal(err)
	}

	reconciled, err := Reconcile(configDir, id)
	if err != nil {
		t.Fatalf("Reconcile before commit: %v", err)
	}
	if reconciled {
		t.Fatal("Reconcile removed a pending record without a final vault")
	}

	if err := Commit(configDir, id); err != nil {
		t.Fatalf("Commit: %v", err)
	}

	reconciled, err = Reconcile(configDir, id)
	if err != nil {
		t.Fatalf("Reconcile after commit: %v", err)
	}
	if !reconciled {
		t.Fatal("identical committed vault was not reconciled")
	}

	if _, _, err := Load(configDir, id); err == nil {
		t.Fatal("pending record remains after reconciliation")
	}

	finalPath := filepath.Join(configDir, "GEN2FA", "vaults", id, "vault.g2fa")
	current, err := vaultstore.Read(finalPath)
	if err != nil {
		t.Fatalf("final vault was removed: %v", err)
	}
	if !bytes.Equal(current, serialized) {
		t.Fatal("final vault was modified by reconciliation")
	}
	wipe(current)
}

func TestPendingStoreReconcilePreservesConflictingVaultAndPending(t *testing.T) {
	configDir, id, serialized, recovery := pendingFixture(t)

	if err := Save(configDir, id, serialized, recovery); err != nil {
		t.Fatal(err)
	}

	pending, err := pendingPath(configDir, id)
	if err != nil {
		t.Fatal(err)
	}
	finalPath := filepath.Join(filepath.Dir(pending), "vault.g2fa")

	different, _, err := vaultcrypto.Create(
		[]byte(`{"schema_version":1,"accounts":[{"id":"different"}]}`),
		"another correct test password",
	)
	if err != nil {
		t.Fatal(err)
	}

	if err := vaultstore.CreateNewAtomic(finalPath, different); err != nil {
		t.Fatal(err)
	}

	reconciled, err := Reconcile(configDir, id)
	if !errors.Is(err, ErrVaultConflict) || reconciled {
		t.Fatalf("expected ErrVaultConflict without reconciliation; result=%v err=%v", reconciled, err)
	}

	stored, err := vaultstore.Read(finalPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(stored, different) {
		t.Fatal("conflicting final vault was modified")
	}
	wipe(stored)

	loadedVault, loadedRecovery, err := Load(configDir, id)
	if err != nil {
		t.Fatalf("pending record was removed despite conflict: %v", err)
	}
	if !bytes.Equal(loadedVault, serialized) || !bytes.Equal(loadedRecovery, recovery) {
		t.Fatal("pending record was modified despite conflict")
	}
	wipe(loadedVault)
	wipe(loadedRecovery)
}
