package vaultcrypto

// ValidateSerializedVault verifies that data is a structurally valid GEN2FA
// encrypted envelope. It does not decrypt the payload or validate credentials.
func ValidateSerializedVault(data []byte) error {
	_, err := parseEnvelope(data)
	return err
}
