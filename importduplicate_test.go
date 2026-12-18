package main

import (
	"strings"
	"testing"

	"gen2fa.local/desktop/internal/otp"
)

func TestImportDuplicateClassification(t *testing.T) {
	base := otp.Account{Kind: otp.TOTP, Issuer: "Example", Account: "alice@example.com", Secret: "JBSWY3DPEHPK3PXP", Algorithm: otp.SHA1, Digits: 6, Period: 30}
	existing := vaultAccount{Issuer: base.Issuer, Account: base.Account, Kind: base.Kind, Secret: base.Secret, Algorithm: base.Algorithm, Digits: base.Digits, Period: base.Period}

	assessment := classifyVaultDuplicate([]vaultAccount{existing}, base)
	if assessment.Status != "duplicate" || assessment.Type != "exact" {
		t.Fatalf("expected exact duplicate, got %#v", assessment)
	}

	renamed := base
	renamed.Issuer = "Other"
	renamed.Account = "other@example.com"
	assessment = classifyVaultDuplicate([]vaultAccount{existing}, renamed)
	if assessment.Status != "review" || assessment.Type != "same_seed" {
		t.Fatalf("expected same-seed review, got %#v", assessment)
	}

	rotated := base
	rotated.Secret = "KRUGS4ZANFZSAYJA"
	assessment = classifyVaultDuplicate([]vaultAccount{existing}, rotated)
	if assessment.Status != "review" || assessment.Type != "same_account" {
		t.Fatalf("expected same-account review, got %#v", assessment)
	}

	possible := base
	possible.Issuer = "Different Service"
	possible.Secret = "KRUGS4ZANFZSAYJA"
	assessment = classifyVaultDuplicate([]vaultAccount{existing}, possible)
	if assessment.Status != "review" || assessment.Type != "possible" {
		t.Fatalf("expected possible duplicate review, got %#v", assessment)
	}

	unrelated := base
	unrelated.Account = "bob@example.com"
	unrelated.Secret = "KRUGS4ZANFZSAYJA"
	assessment = classifyVaultDuplicate([]vaultAccount{existing}, unrelated)
	if assessment.Status != "ready" {
		t.Fatalf("expected unrelated account to be ready, got %#v", assessment)
	}
}

func TestImportDuplicateResponseNeverContainsSecret(t *testing.T) {
	secret := "JBSWY3DPEHPK3PXP"
	candidate := otp.Account{Kind: otp.TOTP, Issuer: "Example", Account: "alice", Secret: secret, Algorithm: otp.SHA1, Digits: 6, Period: 30}
	existing := vaultAccount{Issuer: "Example", Account: "alice", Kind: otp.TOTP, Secret: secret, Algorithm: otp.SHA1, Digits: 6, Period: 30}
	assessment := classifyVaultDuplicate([]vaultAccount{existing}, candidate)
	if assessment.Message == "" || containsSecret(assessment.Message, secret) || containsSecret(assessment.Type, secret) {
		t.Fatal("duplicate assessment leaked seed material")
	}
}

func containsSecret(text, secret string) bool {
	return len(secret) > 0 && strings.Contains(text, secret)
}
