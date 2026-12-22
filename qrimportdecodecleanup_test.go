package main

import (
	"testing"

	qr "github.com/piglig/go-qr/v2"
)

func TestClearQRDecodeResultsReleasesSensitiveReferences(t *testing.T) {
	segmentData := []byte("otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP")

	result := &qr.DecodeResult{
		Text: "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP",
		Segments: []qr.DecodedSegment{
			{
				Data: segmentData,
			},
		},
		StructuredAppend: &qr.StructuredAppend{
			Index:  0,
			Total:  2,
			Parity: 42,
		},
	}

	results := []*qr.DecodeResult{
		result,
		nil,
	}

	clearQRDecodeResults(results)

	if results[0] != nil {
		t.Fatal("la referencia al resultado QR no fue liberada")
	}

	if results[1] != nil {
		t.Fatal("la entrada nil cambió inesperadamente")
	}

	if result.Text != "" {
		t.Fatal("el campo Text conserva su referencia al contenido")
	}

	if result.Segments != nil {
		t.Fatal("los segmentos QR no fueron liberados")
	}

	if result.StructuredAppend != nil {
		t.Fatal("los metadatos StructuredAppend no fueron liberados")
	}

	for i, value := range segmentData {
		if value != 0 {
			t.Fatalf("el byte del segmento %d no fue sobrescrito", i)
		}
	}
}

func TestClearQRDecodeResultsHandlesEmptyAndNilSlices(t *testing.T) {
	clearQRDecodeResults(nil)
	clearQRDecodeResults([]*qr.DecodeResult{})
	clearQRDecodeResults([]*qr.DecodeResult{nil})
}
