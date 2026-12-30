package vaultcrypto

import (
	"errors"
	"testing"
)

func TestEnvelopeVaultID(t *testing.T) {
	serialized, _, err := Create(
		[]byte(`{"schema_version":1,"accounts":[]}`),
		"correct horse battery staple",
	)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	firstID, err := EnvelopeVaultID(serialized)
	if err != nil {
		t.Fatalf("EnvelopeVaultID: %v", err)
	}
	if len(firstID) != 32 {
		t.Fatalf("longitud del ID = %d; esperados 32 caracteres", len(firstID))
	}

	secondID, err := EnvelopeVaultID(serialized)
	if err != nil {
		t.Fatalf("segunda lectura del ID: %v", err)
	}
	if firstID != secondID {
		t.Fatalf("el ID no es estable: %q != %q", firstID, secondID)
	}
}

func TestEnvelopeVaultIDRejectsInvalidEnvelope(t *testing.T) {
	_, err := EnvelopeVaultID([]byte(`{}`))
	if !errors.Is(err, ErrInvalidVault) {
		t.Fatalf("se esperaba ErrInvalidVault; recibido %v", err)
	}
}
