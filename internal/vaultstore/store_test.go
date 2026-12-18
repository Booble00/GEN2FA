package vaultstore

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestCreateReadAndRefuseOverwrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "GEN2FA", "vault.g2fa")
	want := []byte(`{"format":"test-encrypted-envelope"}`)
	if err := CreateNewAtomic(path, want); err != nil {
		t.Fatalf("CreateNewAtomic: %v", err)
	}
	got, err := Read(path)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("Read returned %q, want %q", got, want)
	}
	if err := CreateNewAtomic(path, []byte("second")); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("expected ErrAlreadyExists, got %v", err)
	}
	got, err = Read(path)
	if err != nil || string(got) != string(want) {
		t.Fatalf("existing file changed after overwrite attempt: got=%q err=%v", got, err)
	}
}

func TestExistsAndRejectNonRegularFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "vault.g2fa")
	exists, err := Exists(path)
	if err != nil || exists {
		t.Fatalf("missing file: exists=%v err=%v", exists, err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("expected ErrNotRegular, got %v", err)
	}
}

func TestRejectOversizedEnvelope(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.g2fa")
	if err := CreateNewAtomic(path, make([]byte, MaxEnvelopeBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge, got %v", err)
	}
}

func TestReplaceAtomicReplacesExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "GEN2FA", "vault.g2fa")
	first := []byte("first-encrypted-envelope")
	second := []byte("second-encrypted-envelope")
	if err := CreateNewAtomic(path, first); err != nil {
		t.Fatalf("CreateNewAtomic: %v", err)
	}
	if err := ReplaceAtomic(path, second); err != nil {
		t.Fatalf("ReplaceAtomic: %v", err)
	}
	got, err := Read(path)
	if err != nil {
		t.Fatalf("Read after ReplaceAtomic: %v", err)
	}
	if string(got) != string(second) {
		t.Fatalf("Read returned %q, want %q", got, second)
	}
}

func TestReplaceAtomicRefusesMissingOrNonRegularTarget(t *testing.T) {
	root := t.TempDir()
	missing := filepath.Join(root, "missing.g2fa")
	if err := ReplaceAtomic(missing, []byte("replacement")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected missing target error, got %v", err)
	}
	if err := ReplaceAtomic(root, []byte("replacement")); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("expected non-regular target error, got %v", err)
	}
}
