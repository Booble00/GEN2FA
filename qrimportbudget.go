package main

import (
	"context"
	"errors"
	"time"
)

const (
	maxQRSelectionBytes        int64 = 128 << 20
	maxQRSelectionPixels       int64 = 256_000_000
	maxQRSelectionScanDuration       = 2 * time.Minute
)

var (
	errQRSelectionByteBudgetExceeded = errors.New(
		"La selección supera el límite acumulado de 128 MiB.",
	)
	errQRSelectionPixelBudgetExceeded = errors.New(
		"La selección supera el límite acumulado de 256 megapíxeles.",
	)
	errQRSelectionTimeBudgetExceeded = errors.New(
		"La lectura de la selección superó el límite de dos minutos.",
	)
)

type qrImageScanBudget struct {
	startedAt   time.Time
	totalBytes  int64
	totalPixels int64
}

func newQRImageScanBudget() *qrImageScanBudget {
	return &qrImageScanBudget{
		startedAt: time.Now(),
	}
}

func (b *qrImageScanBudget) checkTime() error {
	if b == nil {
		return nil
	}

	if b.startedAt.IsZero() {
		b.startedAt = time.Now()
	}

	if time.Since(b.startedAt) >= maxQRSelectionScanDuration {
		return errQRSelectionTimeBudgetExceeded
	}

	return nil
}

func (b *qrImageScanBudget) reserveBytes(size int64) error {
	if b == nil {
		return nil
	}

	if err := b.checkTime(); err != nil {
		return err
	}

	if size < 1 || b.totalBytes > maxQRSelectionBytes-size {
		return errQRSelectionByteBudgetExceeded
	}

	b.totalBytes += size
	return nil
}

func (b *qrImageScanBudget) reservePixels(pixels int64) error {
	if b == nil {
		return nil
	}

	if err := b.checkTime(); err != nil {
		return err
	}

	if pixels < 1 || b.totalPixels > maxQRSelectionPixels-pixels {
		return errQRSelectionPixelBudgetExceeded
	}

	b.totalPixels += pixels
	return nil
}

// newDecodeContext caps each QR decoding operation at both the individual
// QR timeout and the remaining time of the complete import operation.
func (b *qrImageScanBudget) newDecodeContext() (
	context.Context,
	context.CancelFunc,
	error,
) {
	if err := b.checkTime(); err != nil {
		return nil, nil, err
	}

	if b != nil {
		globalDeadline := b.startedAt.Add(maxQRSelectionScanDuration)
		remaining := time.Until(globalDeadline)

		if remaining <= 0 {
			return nil, nil, errQRSelectionTimeBudgetExceeded
		}

		if remaining <= qrDecodeTimeout {
			ctx, cancel := context.WithDeadline(
				context.Background(),
				globalDeadline,
			)
			return ctx, cancel, nil
		}
	}

	ctx, cancel := context.WithTimeout(
		context.Background(),
		qrDecodeTimeout,
	)

	return ctx, cancel, nil
}
func isQRScanBudgetError(err error) bool {
	return errors.Is(err, errQRSelectionByteBudgetExceeded) ||
		errors.Is(err, errQRSelectionPixelBudgetExceeded) ||
		errors.Is(err, errQRSelectionTimeBudgetExceeded)
}
