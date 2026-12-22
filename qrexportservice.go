package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"

	"gen2fa.local/desktop/internal/migration"
	"gen2fa.local/desktop/internal/otp"

	"github.com/piglig/go-qr/v2"
)

const (
	maxQRExportSelectedAccounts = maxAccounts

	maxQRExportURIBytes      = 1 << 20
	maxQRExportPNGBytes      = 8 << 20
	maxQRExportTotalPNGBytes = 32 << 20

	qrExportImageScale = 8
)

// QRExportService generates temporary QR images from accounts stored
// inside the encrypted vault.
//
// Seeds and raw authentication URIs remain inside Go. The frontend receives
// only QR PNG images and safe presentation metadata.
type QRExportService struct {
	vault *VaultService
}

// QRExportImage represents one generated QR image.
type QRExportImage struct {
	Index        int      `json:"index"`
	Total        int      `json:"total"`
	AccountCount int      `json:"accountCount"`
	Labels       []string `json:"labels"`
	PNG          []byte   `json:"png"`
}

// QRExportResult contains a complete QR export operation.
type QRExportResult struct {
	Format       string          `json:"format"`
	AccountCount int             `json:"accountCount"`
	QRCount      int             `json:"qrCount"`
	QRs          []QRExportImage `json:"qrs"`
}

// NewQRExportService creates the export service associated with a vault.
func NewQRExportService(vault *VaultService) *QRExportService {
	return &QRExportService{
		vault: vault,
	}
}

// GenerateOTPAuthQR generates a standard otpauth:// QR for one account.
//
// confirmed must be true after the frontend has displayed the warning
// and the user has explicitly approved the export.
func (s *QRExportService) GenerateOTPAuthQR(
	accountID string,
	confirmed bool,
) (QRExportResult, error) {
	if !confirmed {
		return QRExportResult{}, errors.New(
			"debes confirmar expresamente la exportación del código QR",
		)
	}

	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		return QRExportResult{}, errors.New(
			"no se ha seleccionado un autenticador",
		)
	}

	return s.withSelectedAccounts(
		[]string{accountID},
		func(accounts []otp.Account, labels []string) (QRExportResult, error) {
			if len(accounts) != 1 {
				return QRExportResult{}, errors.New(
					"la exportación estándar requiere exactamente una cuenta",
				)
			}

			uri, err := otp.BuildOTPAuthURI(accounts[0])
			if err != nil {
				return QRExportResult{}, fmt.Errorf(
					"preparar URI otpauth: %w",
					err,
				)
			}

			// The URI contains a secret. Clearing the reference is best effort;
			// Go does not guarantee physical erasure of immutable strings.
			defer func() {
				uri = ""
			}()

			pngData, err := renderQRExportPNG(uri)
			if err != nil {
				return QRExportResult{}, fmt.Errorf(
					"generar imagen QR estándar: %w",
					err,
				)
			}

			return QRExportResult{
				Format:       "otpauth",
				AccountCount: 1,
				QRCount:      1,
				QRs: []QRExportImage{
					{
						Index:        1,
						Total:        1,
						AccountCount: 1,
						Labels:       []string{labels[0]},
						PNG:          pngData,
					},
				},
			}, nil
		},
	)
}

// GenerateGoogleMigrationQRs generates QR images in the Google Authenticator
// migration format.
//
// The migration encoder chooses shard sizes according to the actual encoded
// URI length, while preserving consistent batch metadata across all QR parts.
//
// Every resulting image contains authentication secrets and must be displayed
// only after explicit user confirmation.
func (s *QRExportService) GenerateGoogleMigrationQRs(
	accountIDs []string,
	confirmed bool,
) (QRExportResult, error) {
	if !confirmed {
		return QRExportResult{}, errors.New(
			"debes confirmar expresamente la exportación de migración",
		)
	}

	return s.withSelectedAccounts(
		accountIDs,
		func(accounts []otp.Account, labels []string) (QRExportResult, error) {
			shards, err := migration.EncodeGoogleMigrationQRShards(accounts)
			if err != nil {
				return QRExportResult{}, fmt.Errorf(
					"codificar datos de migración de Google: %w",
					err,
				)
			}

			// Protobuf payloads contain plaintext seed bytes.
			defer func() {
				for i := range shards {
					wipeQRExportBytes(shards[i].Payload)
					shards[i].Payload = nil
					shards[i].AccountCount = 0
				}
			}()

			if len(shards) == 0 {
				return QRExportResult{}, errors.New(
					"el codificador no generó bloques de migración",
				)
			}

			result := QRExportResult{
				Format:       "google-migration",
				AccountCount: len(accounts),
				QRCount:      len(shards),
				QRs:          make([]QRExportImage, 0, len(shards)),
			}

			totalPNGBytes := 0
			accountOffset := 0

			for i, shard := range shards {
				if shard.AccountCount < 1 ||
					shard.AccountCount > len(labels)-accountOffset {
					clearQRExportResult(&result)

					return QRExportResult{}, errors.New(
						"el codificador devolvió una distribución de cuentas no válida",
					)
				}

				encoded := base64.StdEncoding.EncodeToString(shard.Payload)

				uri := "otpauth-migration://offline?data=" +
					url.QueryEscape(encoded)

				pngData, renderErr := renderQRExportPNG(uri)

				// These are temporary strings containing encoded secrets.
				// Setting the references to empty is best effort only.
				encoded = ""
				uri = ""

				if renderErr != nil {
					clearQRExportResult(&result)

					return QRExportResult{}, fmt.Errorf(
						"generar imagen QR de migración %d: %w",
						i+1,
						renderErr,
					)
				}

				if len(pngData) > maxQRExportPNGBytes {
					wipeQRExportBytes(pngData)
					clearQRExportResult(&result)

					return QRExportResult{}, errors.New(
						"una imagen QR supera el tamaño máximo permitido",
					)
				}

				totalPNGBytes += len(pngData)

				if totalPNGBytes > maxQRExportTotalPNGBytes {
					wipeQRExportBytes(pngData)
					clearQRExportResult(&result)

					return QRExportResult{}, errors.New(
						"las imágenes de exportación superan el tamaño total permitido",
					)
				}

				start := accountOffset
				end := start + shard.AccountCount

				chunkLabels := append(
					[]string(nil),
					labels[start:end]...,
				)

				result.QRs = append(result.QRs, QRExportImage{
					Index:        i + 1,
					Total:        len(shards),
					AccountCount: shard.AccountCount,
					Labels:       chunkLabels,
					PNG:          pngData,
				})

				accountOffset = end
			}

			if accountOffset != len(labels) {
				clearQRExportResult(&result)

				return QRExportResult{}, errors.New(
					"la exportación no incluyó todas las cuentas seleccionadas",
				)
			}

			return result, nil
		},
	)
}

// withSelectedAccounts retrieves selected accounts directly from the vault.
//
// It keeps vault.mu locked for the full operation. Lock(), account mutations
// and other vault operations cannot run while the export is using the seeds.
//
// The original accountIDs order is preserved.
func (s *QRExportService) withSelectedAccounts(
	accountIDs []string,
	generate func([]otp.Account, []string) (QRExportResult, error),
) (QRExportResult, error) {
	if s == nil || s.vault == nil {
		return QRExportResult{}, errors.New(
			"el servicio de exportación no tiene una bóveda disponible",
		)
	}

	if generate == nil {
		return QRExportResult{}, errors.New(
			"no se ha definido el generador de códigos QR",
		)
	}

	if len(accountIDs) == 0 {
		return QRExportResult{}, errors.New(
			"debes seleccionar al menos un autenticador",
		)
	}

	if len(accountIDs) > maxQRExportSelectedAccounts {
		return QRExportResult{}, errors.New(
			"se han seleccionado demasiados autenticadores",
		)
	}

	normalizedIDs := make([]string, len(accountIDs))
	seenIDs := make(map[string]struct{}, len(accountIDs))

	for i, id := range accountIDs {
		id = strings.TrimSpace(id)

		if id == "" {
			return QRExportResult{}, errors.New(
				"la selección contiene un identificador vacío",
			)
		}

		if _, exists := seenIDs[id]; exists {
			return QRExportResult{}, errors.New(
				"la selección contiene autenticadores duplicados",
			)
		}

		seenIDs[id] = struct{}{}
		normalizedIDs[i] = id
	}

	s.vault.mu.Lock()
	defer s.vault.mu.Unlock()

	if err := s.vault.requireUnlockedLocked(); err != nil {
		return QRExportResult{}, err
	}

	payload, err := decodeVaultPayload(s.vault.sessionPayload)
	if err != nil {
		wipeQRExportVaultSecrets(payload.Accounts)
		return QRExportResult{}, err
	}

	// Clear the decrypted account copies when generation finishes.
	defer wipeQRExportVaultSecrets(payload.Accounts)

	selectedAccounts := make([]otp.Account, 0, len(normalizedIDs))
	selectedLabels := make([]string, 0, len(normalizedIDs))

	defer wipeQRExportOTPSecrets(selectedAccounts)

	for _, id := range normalizedIDs {
		index := findAccount(payload.Accounts, id)
		if index < 0 {
			return QRExportResult{}, errors.New(
				"no se encontró uno de los autenticadores seleccionados",
			)
		}

		account := payload.Accounts[index]

		selectedAccounts = append(selectedAccounts, otp.Account{
			Kind:      account.Kind,
			Issuer:    account.Issuer,
			Account:   account.Account,
			Secret:    account.Secret,
			Algorithm: account.Algorithm,
			Digits:    account.Digits,
			Period:    account.Period,
			Counter:   account.Counter,
		})

		selectedLabels = append(
			selectedLabels,
			qrExportAccountLabel(account),
		)
	}

	return generate(selectedAccounts, selectedLabels)
}

// qrExportAccountLabel creates a presentation label without changing
// the original identity exported inside the QR.
func qrExportAccountLabel(account vaultAccount) string {
	if name := strings.TrimSpace(account.CustomName); name != "" {
		return name
	}

	issuer := strings.TrimSpace(account.Issuer)
	accountName := strings.TrimSpace(account.Account)

	switch {
	case issuer != "" && accountName != "":
		return issuer + " — " + accountName
	case issuer != "":
		return issuer
	case accountName != "":
		return accountName
	default:
		return "Autenticador"
	}
}

// renderQRExportPNG renders a QR image and verifies that the rasterized
// result is readable before returning it.
func renderQRExportPNG(content string) ([]byte, error) {
	if content == "" {
		return nil, errors.New(
			"el contenido del código QR está vacío",
		)
	}

	if len(content) > maxQRExportURIBytes {
		return nil, errors.New(
			"el contenido supera el tamaño máximo permitido para un código QR",
		)
	}

	code, err := qr.Encode(content)
	if err != nil {
		return nil, fmt.Errorf(
			"codificar contenido QR: %w",
			err,
		)
	}

	if err := code.Verify(qr.WithScale(qrExportImageScale)); err != nil {
		return nil, fmt.Errorf(
			"verificar legibilidad del código QR: %w",
			err,
		)
	}

	pngData, err := code.PNG(qr.WithScale(qrExportImageScale))
	if err != nil {
		return nil, fmt.Errorf(
			"renderizar imagen PNG: %w",
			err,
		)
	}

	if len(pngData) == 0 {
		return nil, errors.New(
			"el generador produjo una imagen PNG vacía",
		)
	}

	if len(pngData) > maxQRExportPNGBytes {
		wipeQRExportBytes(pngData)

		return nil, errors.New(
			"la imagen PNG supera el tamaño máximo permitido",
		)
	}

	return pngData, nil
}

// clearQRExportResult clears images and labels from a failed partial result.
func clearQRExportResult(result *QRExportResult) {
	if result == nil {
		return
	}

	for i := range result.QRs {
		wipeQRExportBytes(result.QRs[i].PNG)
		result.QRs[i].PNG = nil
		result.QRs[i].Labels = nil
	}

	result.QRs = nil
	result.AccountCount = 0
	result.QRCount = 0
	result.Format = ""
}

func wipeQRExportVaultSecrets(accounts []vaultAccount) {
	for i := range accounts {
		accounts[i].Secret = ""
	}
}

func wipeQRExportOTPSecrets(accounts []otp.Account) {
	for i := range accounts {
		accounts[i].Secret = ""
	}
}

func wipeQRExportBytes(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
