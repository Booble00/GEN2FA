package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestQRDecodeFailureRejectsPartialResults(t *testing.T) {
	tests := []struct {
		name        string
		resultCount int
		decodeErr   error
		wantText    string
	}{
		{
			name:        "partial results with decoder error",
			resultCount: 1,
			decodeErr:   errors.New("decoder stopped after finding a symbol"),
			wantText:    "no se importará ningún código",
		},
		{
			name:        "multiple partial results with decoder error",
			resultCount: 4,
			decodeErr:   errors.New("decoder returned an incomplete scan"),
			wantText:    "no se importará ningún código",
		},
		{
			name:        "no results and decoder error",
			resultCount: 0,
			decodeErr:   errors.New("decoder failed"),
			wantText:    "no se importará ningún código",
		},
		{
			name:        "timeout after partial results",
			resultCount: 2,
			decodeErr:   context.DeadlineExceeded,
			wantText:    "límite de tiempo de lectura",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := qrDecodeFailure(tt.resultCount, tt.decodeErr)
			if err == nil {
				t.Fatal("se esperaba rechazar la lectura incompleta")
			}
			if !strings.Contains(err.Error(), tt.wantText) {
				t.Fatalf("mensaje inesperado: %q; se esperaba que contuviera %q", err.Error(), tt.wantText)
			}
		})
	}
}

func TestQRDecodeFailureAllowsOnlyCompleteDecode(t *testing.T) {
	if err := qrDecodeFailure(3, nil); err != nil {
		t.Fatalf("una lectura completada no debe producir error: %v", err)
	}
	if err := qrDecodeFailure(0, nil); err != nil {
		t.Fatalf("una lectura completada sin símbolos debe dejar que el llamador muestre el aviso vacío: %v", err)
	}
}
