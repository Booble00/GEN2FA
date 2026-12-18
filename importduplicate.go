package main

import (
	"crypto/subtle"
	"strings"

	"gen2fa.local/desktop/internal/otp"
)

// ImportDuplicateAssessment is safe to return to the UI: it contains only a
// classification and explanation, never a seed, digest or seed fingerprint.
type ImportDuplicateAssessment struct {
	Status  string
	Type    string
	Message string
}

func classifyVaultDuplicate(existing []vaultAccount, candidate otp.Account) ImportDuplicateAssessment {
	best := ImportDuplicateAssessment{Status: "ready", Message: "Cuenta válida; no se detectaron coincidencias."}
	for _, account := range existing {
		assessment := classifyDuplicateFields(account.Issuer, account.Account, account.Kind, account.Secret, account.Algorithm, account.Digits, account.Period, account.Counter, candidate)
		if duplicatePriority(assessment.Type) > duplicatePriority(best.Type) {
			best = assessment
		}
		if best.Status == "duplicate" {
			return best
		}
	}
	return best
}

func classifyBatchDuplicate(existing []otp.Account, candidate otp.Account) ImportDuplicateAssessment {
	best := ImportDuplicateAssessment{Status: "ready", Message: "Cuenta válida; no se detectaron coincidencias."}
	for _, account := range existing {
		assessment := classifyDuplicateFields(account.Issuer, account.Account, account.Kind, account.Secret, account.Algorithm, account.Digits, account.Period, account.Counter, candidate)
		if duplicatePriority(assessment.Type) > duplicatePriority(best.Type) {
			best = assessment
		}
		if best.Status == "duplicate" {
			return best
		}
	}
	return best
}

func classifyRecordBatchDuplicate(existing []vaultAccount, candidate otp.Account) ImportDuplicateAssessment {
	return classifyVaultDuplicate(existing, candidate)
}

func classifyDuplicateFields(issuer, account string, kind otp.Kind, secret string, algorithm otp.Algorithm, digits int, period, counter uint64, candidate otp.Account) ImportDuplicateAssessment {
	issuerSame := strings.EqualFold(strings.TrimSpace(issuer), strings.TrimSpace(candidate.Issuer))
	accountSame := strings.EqualFold(strings.TrimSpace(account), strings.TrimSpace(candidate.Account))
	kindSame := kind == candidate.Kind
	seedSame := constantTimeStringEqual(secret, candidate.Secret)
	otpSame := kindSame && algorithm == candidate.Algorithm && digits == candidate.Digits && period == candidate.Period && (kind != otp.HOTP || counter == candidate.Counter)

	if issuerSame && accountSame && kindSame && seedSame && otpSame {
		return ImportDuplicateAssessment{Status: "duplicate", Type: "exact", Message: "Duplicado exacto: el servicio, la cuenta, la semilla y los parámetros OTP ya existen. No se puede importar otra vez."}
	}
	if seedSame {
		return ImportDuplicateAssessment{Status: "review", Type: "same_seed", Message: "La misma semilla ya existe en otra cuenta o con otros parámetros. Revisa antes de importar."}
	}
	if issuerSame && accountSame {
		return ImportDuplicateAssessment{Status: "review", Type: "same_account", Message: "El servicio y la cuenta coinciden, pero la semilla o los parámetros son diferentes. Podría ser una renovación."}
	}
	if accountSame {
		return ImportDuplicateAssessment{Status: "review", Type: "possible", Message: "El nombre de cuenta coincide con otro servicio. Comprueba que no sea la misma cuenta antes de importarla."}
	}
	return ImportDuplicateAssessment{Status: "ready", Message: "Cuenta válida; no se detectaron coincidencias."}
}

func duplicatePriority(kind string) int {
	switch kind {
	case "exact":
		return 4
	case "same_seed":
		return 3
	case "same_account":
		return 2
	case "possible":
		return 1
	default:
		return 0
	}
}

func constantTimeStringEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	left, right := []byte(a), []byte(b)
	defer wipeBytes(left)
	defer wipeBytes(right)
	return subtle.ConstantTimeCompare(left, right) == 1
}

// assessImportDuplicates compares only inside the Go process. It never creates
// or returns a seed hash/fingerprint to React or to logs.
func assessImportDuplicates(vault []vaultAccount, batch []otp.Account, candidate otp.Account) ImportDuplicateAssessment {
	assessment := classifyVaultDuplicate(vault, candidate)
	batchAssessment := classifyBatchDuplicate(batch, candidate)
	if duplicatePriority(batchAssessment.Type) > duplicatePriority(assessment.Type) {
		assessment = batchAssessment
	}
	return assessment
}

// Compatibility helpers used by confirmation-time validation. Only an exact
// duplicate is a hard block; softer warnings require explicit user selection.
func duplicateInVault(accounts []vaultAccount, candidate otp.Account) bool {
	return classifyVaultDuplicate(accounts, candidate).Status == "duplicate"
}

func duplicateInBatch(accounts []otp.Account, candidate otp.Account) bool {
	return classifyBatchDuplicate(accounts, candidate).Status == "duplicate"
}

func duplicateInBatchRecords(records []vaultAccount, candidate otp.Account) bool {
	return classifyRecordBatchDuplicate(records, candidate).Status == "duplicate"
}
