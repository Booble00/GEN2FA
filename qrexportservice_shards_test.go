package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestQRExportGoogleMigrationUsesActualShardAccountCounts(t *testing.T) {
	const accountCount = 65

	vault, _, _ := createTestVault(t)
	defer vault.ServiceShutdown()

	if err := vault.UnlockWithPassword(testMasterPassword); err != nil {
		t.Fatalf("UnlockWithPassword: %v", err)
	}

	expectedLabels := make([]string, 0, accountCount)
	accountIDs := make([]string, 0, accountCount)

	for i := 0; i < accountCount; i++ {
		accountName := fmt.Sprintf(
			"user-%03d-%s",
			i,
			strings.Repeat("x", 100),
		)

		view, _ := addQRExportTestAccount(
			t,
			vault,
			"totp",
			"Example",
			accountName,
			30,
			"0",
		)

		accountIDs = append(accountIDs, view.ID)
		expectedLabels = append(
			expectedLabels,
			"Example — "+accountName,
		)
	}

	service := NewQRExportService(vault)

	result, err := service.GenerateGoogleMigrationQRs(
		accountIDs,
		true,
	)
	if err != nil {
		t.Fatalf("GenerateGoogleMigrationQRs: %v", err)
	}

	if result.Format != "google-migration" {
		t.Fatalf(
			"Format = %q; expected google-migration",
			result.Format,
		)
	}

	if result.AccountCount != accountCount {
		t.Fatalf(
			"AccountCount = %d; expected %d",
			result.AccountCount,
			accountCount,
		)
	}

	if result.QRCount != len(result.QRs) {
		t.Fatalf(
			"QRCount = %d; actual QR count = %d",
			result.QRCount,
			len(result.QRs),
		)
	}

	if len(result.QRs) < 2 {
		t.Fatalf(
			"expected multiple physical QR images, got %d",
			len(result.QRs),
		)
	}

	offset := 0

	for i, qrImage := range result.QRs {
		if qrImage.Index != i+1 {
			t.Errorf(
				"QR %d has index %d",
				i,
				qrImage.Index,
			)
		}

		if qrImage.Total != len(result.QRs) {
			t.Errorf(
				"QR %d total = %d; expected %d",
				i,
				qrImage.Total,
				len(result.QRs),
			)
		}

		if qrImage.AccountCount < 1 ||
			qrImage.AccountCount > 64 {
			t.Fatalf(
				"QR %d has invalid account count %d",
				i,
				qrImage.AccountCount,
			)
		}

		if len(qrImage.Labels) != qrImage.AccountCount {
			t.Fatalf(
				"QR %d reports %d accounts but has %d labels",
				i,
				qrImage.AccountCount,
				len(qrImage.Labels),
			)
		}

		if offset+qrImage.AccountCount > len(expectedLabels) {
			t.Fatalf(
				"QR %d exceeds the expected account list",
				i,
			)
		}

		for labelIndex, label := range qrImage.Labels {
			expected := expectedLabels[offset+labelIndex]
			if label != expected {
				t.Errorf(
					"QR %d label %d = %q; expected %q",
					i,
					labelIndex,
					label,
					expected,
				)
			}
		}

		assertQRExportPNG(t, qrImage.PNG)

		offset += qrImage.AccountCount
	}

	if offset != accountCount {
		t.Fatalf(
			"total accounts in QR images = %d; expected %d",
			offset,
			accountCount,
		)
	}
}
