package main

import (
	"errors"
	"image"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func makeQRImportBudgetFixture(t *testing.T) (string, int64, int64) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "resource-test.png")

	uri := "otpauth://totp/ResourceTest:alice@example.com" +
		"?secret=" + qrImportTestSecret +
		"&issuer=ResourceTest&algorithm=SHA1&digits=6&period=30"

	writeQRImportTestImage(t, path, []string{uri})

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}

	config, _, decodeErr := image.DecodeConfig(file)
	closeErr := file.Close()

	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}

	return path, info.Size(), int64(config.Width) * int64(config.Height)
}

func clearQRImportBudgetItems(items []qrScannedItem) {
	for i := range items {
		if items[i].account != nil {
			items[i].account.Secret = ""
		}
	}
}

func TestQRImportScanBudgetTracksActualResources(t *testing.T) {
	path, expectedBytes, expectedPixels := makeQRImportBudgetFixture(t)

	budget := newQRImageScanBudget()

	items, err := scanQRImage(path, budget)
	if err != nil {
		t.Fatalf("escaneo con presupuesto: %v", err)
	}
	defer clearQRImportBudgetItems(items)

	if budget.totalBytes != expectedBytes {
		t.Fatalf("bytes acumulados = %d; esperados = %d", budget.totalBytes, expectedBytes)
	}

	if budget.totalPixels != expectedPixels {
		t.Fatalf("píxeles acumulados = %d; esperados = %d", budget.totalPixels, expectedPixels)
	}
}

func TestQRImportScanBudgetAccumulatesAcrossImages(t *testing.T) {
	path, fileBytes, pixels := makeQRImportBudgetFixture(t)

	budget := newQRImageScanBudget()

	first, err := scanQRImage(path, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer clearQRImportBudgetItems(first)

	second, err := scanQRImage(path, budget)
	if err != nil {
		t.Fatal(err)
	}
	defer clearQRImportBudgetItems(second)

	if budget.totalBytes != fileBytes*2 {
		t.Fatalf("bytes acumulados = %d; esperados = %d", budget.totalBytes, fileBytes*2)
	}

	if budget.totalPixels != pixels*2 {
		t.Fatalf("píxeles acumulados = %d; esperados = %d", budget.totalPixels, pixels*2)
	}
}

func TestQRImportScanBudgetRejectsCumulativeBytes(t *testing.T) {
	path, fileBytes, _ := makeQRImportBudgetFixture(t)

	budget := newQRImageScanBudget()
	budget.totalBytes = maxQRSelectionBytes - fileBytes + 1

	_, err := scanQRImage(path, budget)

	if !errors.Is(err, errQRSelectionByteBudgetExceeded) {
		t.Fatalf("se esperaba rechazo por bytes acumulados; resultado: %v", err)
	}
}

func TestQRImportScanBudgetRejectsCumulativePixels(t *testing.T) {
	path, _, pixels := makeQRImportBudgetFixture(t)

	budget := newQRImageScanBudget()
	budget.totalPixels = maxQRSelectionPixels - pixels + 1

	_, err := scanQRImage(path, budget)

	if !errors.Is(err, errQRSelectionPixelBudgetExceeded) {
		t.Fatalf("se esperaba rechazo por píxeles acumulados; resultado: %v", err)
	}
}

func TestQRImportScanBudgetRejectsExpiredSelection(t *testing.T) {
	path, _, _ := makeQRImportBudgetFixture(t)

	budget := newQRImageScanBudget()
	budget.startedAt = time.Now().Add(-maxQRSelectionScanDuration - time.Second)

	_, err := scanQRImage(path, budget)

	if !errors.Is(err, errQRSelectionTimeBudgetExceeded) {
		t.Fatalf("se esperaba rechazo por tiempo acumulado; resultado: %v", err)
	}
}

func TestQRImportScanBudgetEnforcesExactLimits(t *testing.T) {
	budget := newQRImageScanBudget()

	if err := budget.reserveBytes(maxQRSelectionBytes); err != nil {
		t.Fatalf("se rechazó el límite exacto de bytes: %v", err)
	}

	if err := budget.reserveBytes(1); !errors.Is(err, errQRSelectionByteBudgetExceeded) {
		t.Fatalf("se esperaba rechazar el byte adicional: %v", err)
	}

	pixelBudget := newQRImageScanBudget()

	if err := pixelBudget.reservePixels(maxQRSelectionPixels); err != nil {
		t.Fatalf("se rechazó el límite exacto de píxeles: %v", err)
	}

	if err := pixelBudget.reservePixels(1); !errors.Is(err, errQRSelectionPixelBudgetExceeded) {
		t.Fatalf("se esperaba rechazar el píxel adicional: %v", err)
	}
}

func TestQRImportScanBudgetRejectsMultipleBudgetArguments(t *testing.T) {
	path, _, _ := makeQRImportBudgetFixture(t)

	budget := newQRImageScanBudget()

	_, err := scanQRImage(path, budget, budget)
	if err == nil {
		t.Fatal("se esperaba rechazar más de un presupuesto")
	}
}

func TestQRImportScanBudgetDecodeContextUsesIndividualTimeout(t *testing.T) {
	budget := newQRImageScanBudget()

	ctx, cancel, err := budget.newDecodeContext()
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()

	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("el contexto no tiene un plazo límite")
	}

	remaining := time.Until(deadline)

	if remaining <= 7*time.Second || remaining > qrDecodeTimeout {
		t.Fatalf("plazo individual inesperado: %v", remaining)
	}
}

func TestQRImportScanBudgetDecodeContextUsesGlobalDeadline(t *testing.T) {
	budget := newQRImageScanBudget()
	budget.startedAt = time.Now().Add(
		-maxQRSelectionScanDuration + time.Second,
	)

	expectedDeadline := budget.startedAt.Add(maxQRSelectionScanDuration)

	ctx, cancel, err := budget.newDecodeContext()
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()

	deadline, ok := ctx.Deadline()
	if !ok {
		t.Fatal("el contexto no tiene un plazo límite")
	}

	if !deadline.Equal(expectedDeadline) {
		t.Fatalf(
			"plazo del contexto = %v; se esperaba el plazo global %v",
			deadline,
			expectedDeadline,
		)
	}
}

func TestQRImportScanBudgetDecodeContextRejectsExpiredBudget(t *testing.T) {
	budget := newQRImageScanBudget()
	budget.startedAt = time.Now().Add(
		-maxQRSelectionScanDuration - time.Second,
	)

	ctx, cancel, err := budget.newDecodeContext()

	if cancel != nil {
		cancel()
	}

	if ctx != nil {
		t.Fatal("no debería crearse un contexto con el presupuesto vencido")
	}

	if !errors.Is(err, errQRSelectionTimeBudgetExceeded) {
		t.Fatalf("error esperado por tiempo agotado; recibido: %v", err)
	}
}

func TestQRImportScanBudgetDecodeContextActuallyCancels(t *testing.T) {
	budget := newQRImageScanBudget()

	// Leave approximately 100 ms before the global two-minute deadline.
	budget.startedAt = time.Now().Add(
		-maxQRSelectionScanDuration + 100*time.Millisecond,
	)

	ctx, cancel, err := budget.newDecodeContext()
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()

	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		if ctx.Err() == nil {
			t.Fatal("el contexto terminó sin registrar una causa")
		}

		if budget.checkTime() == nil {
			t.Fatal("el presupuesto global debería estar vencido")
		}

	case <-timer.C:
		t.Fatal("el contexto no se canceló dentro del plazo esperado")
	}
}
