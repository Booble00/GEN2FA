package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"gen2fa.local/desktop/internal/migration"
	"gen2fa.local/desktop/internal/otp"

	"github.com/piglig/go-qr/v2"
)

const (
	maxQRFiles          = 128
	maxQRFileBytes      = 12 << 20 // 12 MiB per image
	maxQRImagePixels    = 24_000_000
	maxQRImageSide      = 8_000
	maxQRSymbolsPerFile = 12
	maxQRItemsPerBatch  = maxAccounts
	qrDecodeTimeout     = 8 * time.Second
	maxQRPayloadText    = 512 << 10 // Google Authenticator exports can be larger than ordinary otpauth URIs.
)

// QRImportPreview contains safe display metadata only. It never contains an
// otpauth URI, Base32 secret, raw QR payload, or full local file path.
type QRImportPreview struct {
	ID            string `json:"id"`
	FileName      string `json:"fileName"`
	Issuer        string `json:"issuer"`
	Account       string `json:"account"`
	Kind          string `json:"kind"`
	Algorithm     string `json:"algorithm"`
	Digits        int    `json:"digits"`
	Period        uint64 `json:"period"`
	Counter       string `json:"counter"`
	Status        string `json:"status"` // ready, review, duplicate, invalid, unsupported
	DuplicateType string `json:"duplicateType"`
	Message       string `json:"message"`
}

type qrPendingRef struct {
	Path       string
	Symbol     int
	Entry      int // Account index inside a Google migration protobuf QR; zero for ordinary OTPAuth QR.
	FileDigest [32]byte
}

type qrScannedItem struct {
	preview   QRImportPreview
	account   *otp.Account
	ref       qrPendingRef
	migration *migration.GoogleBatch
}

// QRImportService uses the native Wails file picker. It keeps only paths,
// symbol indices and image hashes between preview and confirmation. QR
// payloads and seeds are decoded again when the user confirms the import.
type QRImportService struct {
	mu           sync.Mutex
	vault        *VaultService
	selectImages func() ([]string, error)
	batchID      string
	pendingRefs  map[string]qrPendingRef
}

func NewQRImportService(vault *VaultService) *QRImportService {
	return &QRImportService{vault: vault}
}

func (s *QRImportService) setImageSelector(selector func() ([]string, error)) {
	s.mu.Lock()
	s.selectImages = selector
	s.mu.Unlock()
}

// SelectAndPreviewQRImages opens the native multi-file picker and scans up to
// 128 PNG, JPEG or GIF images. A Google migration QR can yield several account
// previews; multi-part exports are accepted only when every shard is selected.
func (s *QRImportService) SelectAndPreviewQRImages() ([]QRImportPreview, error) {
	s.vault.mu.Lock()
	unlockErr := s.vault.requireUnlockedLocked()
	s.vault.mu.Unlock()
	if unlockErr != nil {
		return nil, unlockErr
	}

	s.mu.Lock()
	// Starting a new selection invalidates any older preview batch immediately.
	s.batchID = ""
	s.pendingRefs = nil
	selector := s.selectImages
	s.mu.Unlock()
	if selector == nil {
		return nil, errors.New("el selector de archivos todavía no está disponible")
	}

	paths, err := selector()
	if err != nil {
		return nil, fmt.Errorf("no se pudieron seleccionar las imágenes: %w", err)
	}
	if len(paths) == 0 {
		return []QRImportPreview{}, nil
	}
	if len(paths) > maxQRFiles {
		return nil, fmt.Errorf("selecciona como máximo %d imágenes por importación", maxQRFiles)
	}

	var scanned []qrScannedItem
	defer func() {
		for i := range scanned {
			if scanned[i].account != nil {
				scanned[i].account.Secret = ""
			}
		}
	}()
	budget := newQRImageScanBudget()
	for _, path := range paths {
		items, scanErr := scanQRImage(path, budget)
		if scanErr != nil {
			if isQRScanBudgetError(scanErr) {
				return nil, scanErr
			}
			previewID, idErr := randomPreviewID()
			if idErr != nil {
				return nil, idErr
			}
			scanned = append(scanned, qrScannedItem{preview: QRImportPreview{
				ID: previewID, FileName: filepath.Base(path), Status: "invalid",
				Message: safeQRFileError(scanErr),
			}})
			continue
		}
		scanned = append(scanned, items...)
		if len(scanned) > maxQRItemsPerBatch {
			return nil, fmt.Errorf("la selección contiene más de %d resultados; divide la importación en varios grupos", maxQRItemsPerBatch)
		}
	}
	if len(scanned) == 0 {
		return []QRImportPreview{}, nil
	}
	validateGoogleMigrationShards(scanned)

	// Lock order is always vault -> import service when both are needed.
	s.vault.mu.Lock()
	defer s.vault.mu.Unlock()
	if err := s.vault.requireUnlockedLocked(); err != nil {
		return nil, err
	}
	payload, err := decodeVaultPayload(s.vault.sessionPayload)
	if err != nil {
		return nil, err
	}
	defer func() {
		for i := range payload.Accounts {
			payload.Accounts[i].Secret = ""
		}
	}()

	batchID, idErr := randomPreviewID()
	if idErr != nil {
		return nil, idErr
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchID = batchID
	s.pendingRefs = make(map[string]qrPendingRef)

	var accepted []otp.Account
	defer func() {
		for i := range accepted {
			accepted[i].Secret = ""
		}
	}()
	previews := make([]QRImportPreview, 0, len(scanned))
	for _, item := range scanned {
		preview := item.preview
		if item.account == nil {
			previews = append(previews, preview)
			continue
		}
		candidate := *item.account
		assessment := assessImportDuplicates(payload.Accounts, accepted, candidate)
		preview.Status = assessment.Status
		preview.DuplicateType = assessment.Type
		preview.Message = assessment.Message
		if assessment.Status != "duplicate" {
			accepted = append(accepted, candidate)
			s.pendingRefs[preview.ID] = item.ref
		}
		// Drop the transient seed reference as soon as the preview is built.
		candidate.Secret = ""
		item.account.Secret = ""
		previews = append(previews, preview)
	}
	return previews, nil
}

// ConfirmQRImport rescans the original selected images, verifies their hashes,
// imports only selected preview IDs, and commits all selected accounts in one
// encrypted atomic vault update. Duplicate IDs or changed files fail closed.
func (s *QRImportService) ConfirmQRImport(ids []string) ([]AccountView, error) {
	if len(ids) == 0 || len(ids) > maxQRItemsPerBatch {
		return nil, fmt.Errorf("selecciona entre 1 y %d autenticadores válidos", maxQRItemsPerBatch)
	}
	seen := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		if len(id) != 32 {
			return nil, errors.New("identificador de vista previa no válido")
		}
		if _, ok := seen[id]; ok {
			return nil, errors.New("la selección contiene elementos repetidos")
		}
		seen[id] = struct{}{}
	}

	s.mu.Lock()
	batchID := s.batchID
	refs := make(map[string]qrPendingRef, len(ids))
	for _, id := range ids {
		ref, ok := s.pendingRefs[id]
		if !ok {
			s.mu.Unlock()
			return nil, errors.New("la vista previa expiró; vuelve a seleccionar las imágenes")
		}
		refs[id] = ref
	}
	s.mu.Unlock()
	if batchID == "" {
		return nil, errors.New("no hay una importación QR pendiente")
	}

	// Re-decode outside the vault lock. The selected image must be byte-for-byte
	// identical to the one reviewed in the preview.
	accounts := make(map[string]otp.Account, len(ids))
	defer clearAccountSecrets(accounts)
	decodedByPath := make(map[string][]qrScannedItem)
	defer clearDecodedScans(decodedByPath)
	budget := newQRImageScanBudget()
	for id, ref := range refs {
		items, ok := decodedByPath[ref.Path]
		if !ok {
			var err error
			items, err = scanQRImage(ref.Path, budget)
			if err != nil {
				clearDecodedScans(decodedByPath)
				clearAccountSecrets(accounts)
				return nil, fmt.Errorf("no se pudo verificar %s: %w", filepath.Base(ref.Path), err)
			}
			decodedByPath[ref.Path] = items
		}
		var selected *otp.Account
		for _, item := range items {
			if item.ref.Symbol == ref.Symbol && item.ref.Entry == ref.Entry && item.ref.FileDigest == ref.FileDigest && item.account != nil {
				copyAccount := *item.account
				selected = &copyAccount
				break
			}
		}
		if selected == nil {
			clearDecodedScans(decodedByPath)
			clearAccountSecrets(accounts)
			return nil, fmt.Errorf("el código QR de %s cambió o ya no se puede leer", filepath.Base(ref.Path))
		}
		accounts[id] = *selected
	}
	clearDecodedScans(decodedByPath)

	// Lock order is vault -> QR service. Confirm the preview batch is still live.
	s.vault.mu.Lock()
	defer s.vault.mu.Unlock()
	if err := s.vault.requireUnlockedLocked(); err != nil {
		clearAccountSecrets(accounts)
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.batchID != batchID {
		clearAccountSecrets(accounts)
		return nil, errors.New("la vista previa cambió; vuelve a revisar la importación")
	}
	for id, ref := range refs {
		current, ok := s.pendingRefs[id]
		if !ok || current != ref {
			clearAccountSecrets(accounts)
			return nil, errors.New("la vista previa expiró; vuelve a seleccionar las imágenes")
		}
	}

	payload, err := decodeVaultPayload(s.vault.sessionPayload)
	if err != nil {
		clearAccountSecrets(accounts)
		return nil, err
	}
	defer func() {
		for i := range payload.Accounts {
			payload.Accounts[i].Secret = ""
		}
	}()
	if len(payload.Accounts)+len(accounts) > maxAccounts {
		clearAccountSecrets(accounts)
		return nil, errors.New("la importación superaría el máximo de autenticadores de la bóveda")
	}

	newRecords := make([]vaultAccount, 0, len(ids))
	defer func() {
		for i := range newRecords {
			newRecords[i].Secret = ""
		}
	}()
	for _, id := range ids {
		candidate := accounts[id]
		if duplicateInVault(payload.Accounts, candidate) {
			clearAccountSecrets(accounts)
			return nil, errors.New("una cuenta ya existe en la bóveda; cancela y vuelve a generar la vista previa")
		}
		if duplicateInBatchRecords(newRecords, candidate) {
			clearAccountSecrets(accounts)
			return nil, errors.New("la selección contiene cuentas duplicadas")
		}
		issuer, err := normalizeDisplayField(candidate.Issuer, true)
		if err != nil {
			clearAccountSecrets(accounts)
			return nil, err
		}
		accountName, err := normalizeDisplayField(candidate.Account, false)
		if err != nil {
			clearAccountSecrets(accounts)
			return nil, err
		}
		secret, err := otp.NormalizeSecret(candidate.Secret)
		if err != nil {
			clearAccountSecrets(accounts)
			return nil, err
		}
		options, err := otp.NormalizeOptions(otp.Options{Algorithm: candidate.Algorithm, Digits: candidate.Digits, Period: candidate.Period})
		if err != nil {
			clearAccountSecrets(accounts)
			return nil, err
		}
		idBytes := make([]byte, 16)
		if _, err := rand.Read(idBytes); err != nil {
			clearAccountSecrets(accounts)
			return nil, fmt.Errorf("generar identificador de cuenta: %w", err)
		}
		record := vaultAccount{
			ID: hex.EncodeToString(idBytes), Issuer: issuer, Account: accountName,
			Kind: candidate.Kind, Secret: secret, Algorithm: options.Algorithm,
			Digits: options.Digits, Period: options.Period, Counter: candidate.Counter,
			CreatedAt: time.Now().Unix(),
			SortOrder: nextAccountSortOrder(payload.Accounts) + len(newRecords),
			Tags:      []string{},
		}
		if record.Kind != otp.TOTP && record.Kind != otp.HOTP {
			clearAccountSecrets(accounts)
			return nil, errors.New("tipo de autenticador no válido")
		}
		newRecords = append(newRecords, record)
	}

	// Build every frontend view before changing the encrypted vault. If view
	// construction fails, the operation must fail before any account is saved.
	views := make([]AccountView, 0, len(newRecords))
	now := time.Now()
	for _, record := range newRecords {
		view, viewErr := makeAccountView(record, now)
		if viewErr != nil {
			clearAccountSecrets(accounts)
			return nil, viewErr
		}
		views = append(views, view)
	}

	payload.Accounts = append(payload.Accounts, newRecords...)
	if err := s.vault.persistPayloadLocked(payload); err != nil {
		clearAccountSecrets(accounts)
		return nil, err
	}
	clearAccountSecrets(accounts)
	for i := range newRecords {
		newRecords[i].Secret = ""
	}
	s.batchID = ""
	s.pendingRefs = nil
	return views, nil
}

// CancelQRImport discards the pending image references and preview state.
func (s *QRImportService) CancelQRImport() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.batchID = ""
	s.pendingRefs = nil
	return nil
}

// ServiceShutdown releases any pending image references when Wails exits.
func (s *QRImportService) ServiceShutdown() error {
	return s.CancelQRImport()
}

func scanQRImage(path string, budgets ...*qrImageScanBudget) (items []qrScannedItem, retErr error) {
	if len(budgets) > 1 {
		return nil, errors.New("presupuesto de escaneo no válido")
	}

	var budget *qrImageScanBudget
	if len(budgets) == 1 {
		budget = budgets[0]
	}

	if err := budget.checkTime(); err != nil {
		return nil, err
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".png", ".jpg", ".jpeg", ".gif":
	default:
		return nil, errors.New("formato no compatible; utiliza PNG, JPG o GIF")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, errors.New("no se pudo abrir la imagen seleccionada")
	}
	if !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > maxQRFileBytes {
		return nil, errors.New("la imagen está vacía, no es un archivo normal o supera 12 MiB")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("no se pudo leer la imagen seleccionada")
	}
	openedInfo, statErr := file.Stat()
	if statErr != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) || openedInfo.Size() != info.Size() {
		_ = file.Close()
		return nil, errors.New("el archivo seleccionado cambió durante la apertura")
	}
	if err := budget.reserveBytes(openedInfo.Size()); err != nil {
		_ = file.Close()
		return nil, err
	}
	data, readErr := io.ReadAll(io.LimitReader(file, maxQRFileBytes+1))
	defer wipeBytes(data)
	closeErr := file.Close()
	if readErr != nil || closeErr != nil || len(data) == 0 || len(data) > maxQRFileBytes || int64(len(data)) != openedInfo.Size() {
		return nil, errors.New("no se pudo leer la imagen dentro del límite permitido")
	}
	digest := sha256.Sum256(data)
	config, format, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("el archivo no contiene una imagen válida")
	}
	if err := budget.checkTime(); err != nil {
		return nil, err
	}
	if format != "png" && format != "jpeg" && format != "gif" {
		return nil, errors.New("formato de imagen no compatible")
	}
	if config.Width < 1 || config.Height < 1 || config.Width > maxQRImageSide || config.Height > maxQRImageSide || int64(config.Width)*int64(config.Height) > maxQRImagePixels {
		return nil, errors.New("las dimensiones de la imagen superan el límite permitido")
	}
	if err := budget.reservePixels(int64(config.Width) * int64(config.Height)); err != nil {
		return nil, err
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("no se pudo decodificar la imagen")
	}
	defer wipeQRImage(img)
	if err := budget.checkTime(); err != nil {
		return nil, err
	}
	ctx, cancel, ctxErr := budget.newDecodeContext()
	if ctxErr != nil {
		return nil, ctxErr
	}
	defer cancel()
	results, decodeErr := qr.DecodeAllContext(ctx, img, qr.WithMaxSymbols(maxQRSymbolsPerFile))
	defer clearQRDecodeResults(results)
	if err := budget.checkTime(); err != nil {
		return nil, err
	}
	if decodeErr != nil {
		// Never use partial decoder output. A timeout, symbol-limit error, or any
		// other decode failure invalidates the entire image scan.
		return nil, qrDecodeFailure(len(results), decodeErr)
	}
	items = make([]qrScannedItem, 0, len(results)+1)

	defer func() {
		if retErr != nil {
			for i := range items {
				if items[i].account != nil {
					items[i].account.Secret = ""
				}
			}
		}
	}()
	for index, result := range results {
		previewID, idErr := randomPreviewID()
		if idErr != nil {
			return nil, idErr
		}
		preview := QRImportPreview{ID: previewID, FileName: filepath.Base(path), Status: "invalid", Message: "El QR no contiene una cuenta TOTP/HOTP compatible."}
		ref := qrPendingRef{Path: path, Symbol: index, FileDigest: digest}
		decodedText := strings.TrimSpace(result.Text)
		if len(decodedText) > maxQRPayloadText {
			preview.Message = "El contenido del QR supera el tamaño permitido."
			items = append(items, qrScannedItem{preview: preview, ref: ref})
			continue
		}
		if strings.HasPrefix(strings.ToLower(decodedText), "otpauth-migration://") {
			googleExport, migrationErr := migration.ParseGoogleMigrationURI(decodedText)
			if migrationErr != nil {
				if errors.Is(migrationErr, migration.ErrUnsupportedGoogle) {
					preview.Status = "unsupported"
					preview.Message = "La exportación de Google utiliza un algoritmo, tipo o versión que GEN2FA todavía no admite."
				} else {
					preview.Message = "No se pudo interpretar el QR de migración de Google Authenticator."
				}
				items = append(items, qrScannedItem{preview: preview, ref: ref})
				continue
			}
			defer func() {
				for i := range googleExport.Accounts {
					googleExport.Accounts[i].Secret = ""
				}
			}()
			for entryIndex := range googleExport.Accounts {
				entryPreviewID, idErr := randomPreviewID()
				if idErr != nil {
					return nil, idErr
				}
				account := googleExport.Accounts[entryIndex]
				entryPreview := QRImportPreview{
					ID: entryPreviewID, FileName: filepath.Base(path),
					Issuer: account.Issuer, Account: account.Account,
					Kind: string(account.Kind), Algorithm: string(account.Algorithm),
					Digits: account.Digits, Period: account.Period,
					Counter: fmt.Sprint(account.Counter), Status: "invalid",
					Message: "Cuenta de Google Authenticator válida; se comprobarán duplicados.",
				}
				entryRef := ref
				entryRef.Entry = entryIndex
				batch := googleExport.Batch
				items = append(items, qrScannedItem{preview: entryPreview, account: &account, ref: entryRef, migration: &batch})
				googleExport.Accounts[entryIndex].Secret = ""
			}
			continue
		}
		account, parseErr := otp.ParseOTPAuthURI(decodedText)
		if parseErr != nil {
			items = append(items, qrScannedItem{preview: preview, ref: ref})
			continue
		}
		preview.Issuer = account.Issuer
		preview.Account = account.Account
		preview.Kind = string(account.Kind)
		preview.Algorithm = string(account.Algorithm)
		preview.Digits = account.Digits
		preview.Period = account.Period
		preview.Counter = fmt.Sprint(account.Counter)
		items = append(items, qrScannedItem{preview: preview, account: &account, ref: ref})
	}
	if len(results) == 0 {
		previewID, idErr := randomPreviewID()
		if idErr != nil {
			return nil, idErr
		}
		items = append(items, qrScannedItem{preview: QRImportPreview{ID: previewID, FileName: filepath.Base(path), Status: "invalid", Message: "No se encontró ningún código QR legible."}})
	}
	return items, nil
}

// clearQRDecodeResults releases sensitive decoder payload references.
// Mutable segment data is overwritten before being released. DecodeResult.Text
// is an immutable Go string: clearing the field releases its reference but
// cannot guarantee physical zeroization of its previous backing storage.
func clearQRDecodeResults(results []*qr.DecodeResult) {
	for i, result := range results {
		if result == nil {
			continue
		}

		result.Text = ""

		for j := range result.Segments {
			clear(result.Segments[j].Data)
			result.Segments[j].Data = nil
		}

		result.Segments = nil
		result.StructuredAppend = nil

		results[i] = nil
	}
}

// qrDecodeFailure rejects every decoder error, even when the QR library also
// returned one or more symbols. Partial results are never safe to import.
func qrDecodeFailure(resultCount int, decodeErr error) error {
	if decodeErr == nil {
		return nil
	}
	if errors.Is(decodeErr, context.DeadlineExceeded) {
		return errors.New("se alcanzó el límite de tiempo de lectura; no se importará ningún código de esta imagen")
	}
	if resultCount > 0 {
		return errors.New("la lectura de la imagen quedó incompleta; por seguridad no se importará ningún código de esta imagen")
	}
	return errors.New("no se pudo completar la lectura de la imagen; no se importará ningún código")
}

// wipeQRImage releases common standard-library decoder buffers on a best-effort
// basis. Go's image decoders and QR decoder may have made other internal copies.
func wipeQRImage(img image.Image) {
	switch value := img.(type) {
	case *image.RGBA:
		wipeBytes(value.Pix)
	case *image.NRGBA:
		wipeBytes(value.Pix)
	case *image.RGBA64:
		wipeBytes(value.Pix)
	case *image.NRGBA64:
		wipeBytes(value.Pix)
	case *image.Alpha:
		wipeBytes(value.Pix)
	case *image.Alpha16:
		wipeBytes(value.Pix)
	case *image.Gray:
		wipeBytes(value.Pix)
	case *image.Gray16:
		wipeBytes(value.Pix)
	case *image.CMYK:
		wipeBytes(value.Pix)
	case *image.YCbCr:
		wipeBytes(value.Y)
		wipeBytes(value.Cb)
		wipeBytes(value.Cr)
	case *image.Paletted:
		wipeBytes(value.Pix)
	}
}

// validateGoogleMigrationShards prevents importing a partial Google Authenticator
// export. Every account in a migration QR shares the same shard metadata, so
// shard counts are deduplicated by batch index rather than by account count.
func validateGoogleMigrationShards(items []qrScannedItem) {
	type shardGroup struct {
		size    int32
		indexes map[int32][32]byte
		rows    []int
		invalid bool
	}
	groups := make(map[int32]*shardGroup)
	for index := range items {
		meta := items[index].migration
		if meta == nil || meta.Size <= 1 {
			continue
		}
		group := groups[meta.ID]
		if group == nil {
			group = &shardGroup{size: meta.Size, indexes: make(map[int32][32]byte)}
			groups[meta.ID] = group
		}
		group.rows = append(group.rows, index)
		if group.size != meta.Size {
			group.invalid = true
			continue
		}
		if previous, exists := group.indexes[meta.Index]; exists {
			if previous != meta.Digest {
				group.invalid = true
			}
		} else {
			group.indexes[meta.Index] = meta.Digest
		}
	}

	for _, group := range groups {
		missing := group.size - int32(len(group.indexes))
		message := ""
		status := ""
		switch {
		case group.invalid:
			status = "invalid"
			message = "La exportación de Google contiene partes contradictorias; vuelve a seleccionar los QR originales."
		case missing > 0:
			status = "unsupported"
			message = fmt.Sprintf("Faltan %d de %d partes de la exportación de Google Authenticator. Selecciona todos los QR antes de importar.", missing, group.size)
		default:
			continue
		}
		for _, row := range group.rows {
			items[row].preview.Status = status
			items[row].preview.Message = message
			if items[row].account != nil {
				items[row].account.Secret = ""
				items[row].account = nil
			}
			items[row].migration = nil
		}
	}
}

func randomPreviewID() (string, error) {
	return randomPreviewIDFrom(rand.Reader)
}

func randomPreviewIDFrom(reader io.Reader) (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(reader, raw[:]); err != nil {
		return "", fmt.Errorf("generar identificador de previsualización: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func safeQRFileError(err error) string {
	if err == nil {
		return "No se pudo procesar la imagen."
	}
	return err.Error()
}

func clearDecodedScans(scans map[string][]qrScannedItem) {
	for path, items := range scans {
		for i := range items {
			if items[i].account != nil {
				items[i].account.Secret = ""
			}
			items[i].preview = QRImportPreview{}
		}
		delete(scans, path)
	}
}

func clearAccountSecrets(accounts map[string]otp.Account) {
	for id, account := range accounts {
		account.Secret = ""
		accounts[id] = account
		delete(accounts, id)
	}
}
