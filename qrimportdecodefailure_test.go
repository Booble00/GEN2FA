package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestQRDecodeFailureNeverAcceptsPartialResults(t *testing.T) {
	tests := []struct {
		name        string
		resultCount int
		decodeErr   error
		wantMessage string
	}{
		{
			name:        "deadline with partial results",
			resultCount: 3,
			decodeErr:   context.DeadlineExceeded,
			wantMessage: "límite de tiempo",
		},
		{
			name:        "decoder error with partial results",
			resultCount: 3,
			decodeErr:   errors.New("symbol decoding failed"),
			wantMessage: "lectura de la imagen quedó incompleta",
		},
		{
			name:        "canceled decoder with partial results",
			resultCount: 2,
			decodeErr:   context.Canceled,
			wantMessage: "lectura de la imagen quedó incompleta",
		},
		{
			name:        "decoder error without results",
			resultCount: 0,
			decodeErr:   errors.New("decoder failed"),
			wantMessage: "no se pudo completar la lectura",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := qrDecodeFailure(tt.resultCount, tt.decodeErr)

			if err == nil {
				t.Fatal("el error del decodificador no debe aceptarse")
			}

			if !strings.Contains(
				strings.ToLower(err.Error()),
				strings.ToLower(tt.wantMessage),
			) {
				t.Fatalf(
					"mensaje inesperado: %v; se esperaba contener %q",
					err,
					tt.wantMessage,
				)
			}
		})
	}
}

func TestQRDecodeFailureReturnsNilWithoutDecoderError(t *testing.T) {
	err := qrDecodeFailure(2, nil)

	if err != nil {
		t.Fatalf("no se esperaba error: %v", err)
	}
}
