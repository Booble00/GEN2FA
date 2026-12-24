package migration

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const aegisOfficialFixtureSHA256 = "bf10ba479062b280753eb47f35c898cc286f8c921118f6d4e68c6af67d055d99"

func loadAegisOfficialEncryptedFixture(t *testing.T) []byte {
	t.Helper()

	path := filepath.Join("testdata", "aegis_encrypted.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("no se pudo leer el fixture oficial Aegis: %v", err)
	}

	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != aegisOfficialFixtureSHA256 {
		t.Fatalf("el fixture Aegis no coincide con el archivo oficial: SHA-256 %s", got)
	}

	return data
}

func clearAegisCandidates(rows []FileCandidate) {
	for i := range rows {
		if rows[i].Account != nil {
			rows[i].Account.Secret = ""
			rows[i].Account = nil
		}
	}
}

func TestParseAegisOfficialEncryptedFixture(t *testing.T) {
	data := loadAegisOfficialEncryptedFixture(t)

	rows, err := ParseAegisWithPassword(data, []byte("test"))
	if err != nil {
		t.Fatalf("no se pudo descifrar el fixture oficial Aegis: %v", err)
	}
	defer clearAegisCandidates(rows)

	if len(rows) == 0 {
		t.Fatal("el fixture Aegis no produjo cuentas")
	}

	ready := 0
	for _, row := range rows {
		if row.Status == "ready" && row.Account != nil {
			ready++
		}
	}
	if ready == 0 {
		t.Fatalf("no se obtuvo ninguna cuenta importable: %#v", rows)
	}
}

func TestParseAegisEncryptedRejectsWrongPassword(t *testing.T) {
	data := loadAegisOfficialEncryptedFixture(t)

	_, err := ParseAegisWithPassword(data, []byte("incorrecta"))
	if !errors.Is(err, ErrInvalidImportPassword) {
		t.Fatalf("se esperaba ErrInvalidImportPassword, resultado: %v", err)
	}
}

func TestParseAegisEncryptedRejectsTamperedDatabase(t *testing.T) {
	data := loadAegisOfficialEncryptedFixture(t)

	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(data, &envelope); err != nil {
		t.Fatal(err)
	}

	var encodedDB string
	if err := json.Unmarshal(envelope["db"], &encodedDB); err != nil {
		t.Fatal(err)
	}
	if len(encodedDB) < 4 {
		t.Fatal("el ciphertext del fixture es demasiado corto")
	}

	mutated := []byte(encodedDB)
	if mutated[0] == 'A' {
		mutated[0] = 'B'
	} else {
		mutated[0] = 'A'
	}

	envelope["db"], _ = json.Marshal(string(mutated))
	tampered, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}

	_, err = ParseAegisWithPassword(tampered, []byte("test"))
	if !errors.Is(err, ErrEncryptedImportIntegrity) {
		t.Fatalf("se esperaba ErrEncryptedImportIntegrity, resultado: %v", err)
	}
}

func TestValidateAegisScryptParams(t *testing.T) {
	if err := validateAegisScryptParams(32768, 8, 1); err != nil {
		t.Fatalf("se rechazaron los parámetros oficiales de Aegis: %v", err)
	}

	tests := []struct {
		name string
		n    uint64
		r    uint64
		p    uint64
	}{
		{name: "N no es potencia de dos", n: 30000, r: 8, p: 1},
		{name: "N demasiado grande", n: 1 << 20, r: 32, p: 1},
		{name: "trabajo excesivo", n: 32768, r: 16, p: 9},
		{name: "r cero", n: 32768, r: 0, p: 1},
		{name: "p cero", n: 32768, r: 8, p: 0},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := validateAegisScryptParams(test.n, test.r, test.p); !errors.Is(err, ErrMalformedImport) {
				t.Fatalf("se esperaba ErrMalformedImport, resultado: %v", err)
			}
		})
	}
}
