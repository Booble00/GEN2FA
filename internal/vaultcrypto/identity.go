package vaultcrypto

// EnvelopeVaultID returns the validated identifier embedded in an encrypted
// vault envelope. It does not expose or decrypt vault contents.
func EnvelopeVaultID(serializedVault []byte) (string, error) {
	e, err := parseEnvelope(serializedVault)
	if err != nil {
		return "", err
	}
	return e.VaultID, nil
}
