package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestRandomPreviewIDFromReader(t *testing.T) {
	id, err := randomPreviewIDFrom(bytes.NewReader(make([]byte, 16)))
	if err != nil {
		t.Fatalf("no se esperaba error: %v", err)
	}

	if len(id) != 32 {
		t.Fatalf("longitud incorrecta: %d", len(id))
	}

	if id != strings.Repeat("00", 16) {
		t.Fatalf("identificador inesperado: %q", id)
	}
}

func TestRandomPreviewIDFromReaderFailsClosed(t *testing.T) {
	expectedErr := errors.New("rng unavailable")

	id, err := randomPreviewIDFrom(previewIDErrorReader{err: expectedErr})

	if err == nil {
		t.Fatal("se esperaba un error del generador aleatorio")
	}

	if !errors.Is(err, expectedErr) {
		t.Fatalf("error inesperado: %v", err)
	}

	if id != "" {
		t.Fatalf("no debe generarse un ID alternativo: %q", id)
	}
}

type previewIDErrorReader struct {
	err error
}

func (r previewIDErrorReader) Read([]byte) (int, error) {
	return 0, r.err
}
