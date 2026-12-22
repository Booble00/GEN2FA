import { useState } from 'react'
import { QRExportService, type QRExportResult } from '../bindings/gen2fa.local/desktop'
import './QRExportDialog.css'

type ExportAccount = {
  id: string
  issuer: string
  account: string
  customName: string
  kind: string
}

type ExportMode = 'standard' | 'google'

type Props = {
  accounts: ExportAccount[]
  onClose: () => void
}

function accountTitle(account: ExportAccount): string {
  const customName = account.customName?.trim()
  if (customName) return customName

  const issuer = account.issuer?.trim()
  const name = account.account?.trim()

  if (issuer && name) return `${issuer} — ${name}`
  if (issuer) return issuer
  if (name) return name

  return 'Autenticador'
}

function accountSubtitle(account: ExportAccount): string {
  const issuer = account.issuer?.trim()
  const name = account.account?.trim()

  if (issuer && name) return `${name} · ${account.kind.toUpperCase()}`
  return account.kind.toUpperCase()
}

function errorMessage(reason: unknown): string {
  if (reason instanceof Error) return reason.message
  if (typeof reason === 'string' && reason.trim()) return reason
  return 'No se pudieron generar los códigos QR.'
}

export default function QRExportDialog({ accounts, onClose }: Props) {
  const [mode, setMode] = useState<ExportMode>(
    accounts.length === 1 ? 'standard' : 'google',
  )
  const [acknowledged, setAcknowledged] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<QRExportResult | null>(null)
  const [activeIndex, setActiveIndex] = useState(0)

  const qrItems = result?.qrs ?? []
  const currentQR = qrItems[activeIndex] ?? null

  const close = () => {
    if (busy) return

    // Descarta las referencias a las imágenes que contienen los secretos.
    setResult(null)
    setAcknowledged(false)
    onClose()
  }

  const changeMode = (nextMode: ExportMode) => {
    if (busy) return

    setMode(nextMode)
    setResult(null)
    setActiveIndex(0)
    setAcknowledged(false)
    setError('')
  }

  const generate = async () => {
    if (busy || !acknowledged || accounts.length === 0) return
    if (mode === 'standard' && accounts.length !== 1) return

    setBusy(true)
    setError('')
    setResult(null)
    setActiveIndex(0)

    try {
      const generated = mode === 'standard'
        ? await QRExportService.GenerateOTPAuthQR(accounts[0].id, true)
        : await QRExportService.GenerateGoogleMigrationQRs(
            accounts.map(account => account.id),
            true,
          )

      if (!generated || !Array.isArray(generated.qrs) || generated.qrs.length === 0) {
        throw new Error('El servicio no devolvió ningún código QR.')
      }

      if (generated.qrs.some(qr => typeof qr.png !== 'string' || qr.png.length === 0)) {
        throw new Error('Una de las imágenes QR recibidas está vacía.')
      }

      setResult(generated)
      setActiveIndex(0)
      setAcknowledged(false)
    } catch (reason) {
      setError(errorMessage(reason))
    } finally {
      setBusy(false)
    }
  }

  const generateAnother = () => {
    if (busy) return

    setResult(null)
    setActiveIndex(0)
    setAcknowledged(false)
    setError('')
  }

  const previousQR = () => {
    if (!result || activeIndex <= 0) return
    setActiveIndex(current => current - 1)
  }

  const nextQR = () => {
    if (!result || activeIndex >= qrItems.length - 1) return
    setActiveIndex(current => current + 1)
  }

  const canGenerate =
    acknowledged &&
    !busy &&
    accounts.length > 0 &&
    (mode !== 'standard' || accounts.length === 1)

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={event => {
        if (event.target === event.currentTarget) close()
      }}
    >
      <section
        className="modal-card vault-modal qr-export-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="qr-export-title"
      >
        <button
          className="modal-close icon-button"
          type="button"
          onClick={close}
          aria-label="Cerrar"
          disabled={busy}
        >
          ×
        </button>

        <div className="modal-icon">▦</div>

        <div className="feature-kicker">
          EXPORTACIÓN SEGURA · GEN2FA
        </div>

        <h2 id="qr-export-title">Exportar códigos QR</h2>

        <p className="modal-body">
          Genera códigos QR a partir de los autenticadores seleccionados.
          Las semillas permanecen en el backend de GEN2FA y no se muestran
          como texto en la interfaz.
        </p>

        <div className="qr-export-selection">
          <div className="qr-export-selection-heading">
            <strong>CUENTAS SELECCIONADAS</strong>
            <span>{accounts.length}</span>
          </div>

          <div className="qr-export-account-list">
            {accounts.map(account => (
              <div className="qr-export-account" key={account.id}>
                <span className="qr-export-account-icon">◈</span>
                <span className="qr-export-account-text">
                  <strong>{accountTitle(account)}</strong>
                  <small>{accountSubtitle(account)}</small>
                </span>
              </div>
            ))}

            {accounts.length === 0 && (
              <div className="qr-empty-state">
                No hay autenticadores disponibles para exportar.
              </div>
            )}
          </div>
        </div>

        <div className="qr-export-mode-heading">
          <strong>FORMATO DE EXPORTACIÓN</strong>
        </div>

        <div className="qr-export-mode-grid">
          <button
            type="button"
            className={`qr-export-mode ${mode === 'standard' ? 'active' : ''}`}
            onClick={() => changeMode('standard')}
            disabled={busy || accounts.length !== 1}
            aria-pressed={mode === 'standard'}
          >
            <span className="qr-export-mode-icon">▦</span>
            <strong>QR estándar</strong>
            <small>Formato otpauth compatible con aplicaciones autenticadoras.</small>
            {accounts.length !== 1 && (
              <small className="qr-export-mode-requirement">
                Requiere exactamente una cuenta.
              </small>
            )}
          </button>

          <button
            type="button"
            className={`qr-export-mode ${mode === 'google' ? 'active' : ''}`}
            onClick={() => changeMode('google')}
            disabled={busy}
            aria-pressed={mode === 'google'}
          >
            <span className="qr-export-mode-icon">◈</span>
            <strong>Migración Google</strong>
            <small>
              Formato de transferencia de Google Authenticator.
              Admite varias cuentas y lotes de QR.
            </small>
          </button>
        </div>

        {error && (
          <div className="modal-error" role="alert">
            {error}
          </div>
        )}

        {!result && (
          <>
            <div className="qr-export-warning" role="note">
              <strong>Protección de tus autenticadores</strong>
              <p>
                Un código QR de exportación contiene el secreto necesario
                para generar los códigos 2FA. Cualquier persona que pueda
                fotografiarlo o escanearlo podría añadir esas cuentas a
                otro dispositivo.
              </p>
              <p>
                Genera y muestra los códigos en un entorno privado. No
                compartas capturas de pantalla y cierra este diálogo
                cuando termines.
              </p>
            </div>

            <label className="qr-export-confirm">
              <input
                type="checkbox"
                checked={acknowledged}
                disabled={busy || accounts.length === 0}
                onChange={event => setAcknowledged(event.target.checked)}
              />
              <span>
                Comprendo que los códigos QR contienen secretos de
                autenticación y confirmo que deseo mostrarlos.
              </span>
            </label>
          </>
        )}

        {result && currentQR && (
          <div className="qr-export-result">
            <div className="qr-export-result-heading">
              <div>
                <strong>
                  {result.format === 'google-migration'
                    ? 'MIGRACIÓN GOOGLE'
                    : 'QR ESTÁNDAR'}
                </strong>
                <span>
                  {result.accountCount} cuenta{result.accountCount === 1 ? '' : 's'}
                  {' · '}
                  {result.qrCount} QR
                  {result.qrCount === 1 ? '' : 's'}
                </span>
              </div>

              {result.qrCount > 1 && (
                <span className="qr-export-counter">
                  {currentQR.index} / {result.qrCount}
                </span>
              )}
            </div>

            <div className="qr-export-image-stage">
              <img
                src={`data:image/png;base64,${currentQR.png}`}
                alt={`Código QR de exportación ${currentQR.index} de ${currentQR.total}`}
                draggable={false}
              />
            </div>

            <div className="qr-export-image-caption">
              <strong>
                Código {currentQR.index} de {currentQR.total}
              </strong>
              <span>
                {currentQR.accountCount} cuenta
                {currentQR.accountCount === 1 ? '' : 's'} en este código
              </span>
            </div>

            <div className="qr-export-labels">
              {(currentQR.labels ?? []).map((label, index) => (
                <span key={`${index}-${label}`} className="qr-export-label">
                  {label}
                </span>
              ))}
            </div>

            {result.qrCount > 1 && (
              <div className="qr-export-navigation">
                <button
                  type="button"
                  className="button button-secondary"
                  onClick={previousQR}
                  disabled={activeIndex === 0}
                >
                  Anterior
                </button>

                <span>
                  {activeIndex + 1} de {result.qrCount}
                </span>

                <button
                  type="button"
                  className="button button-secondary"
                  onClick={nextQR}
                  disabled={activeIndex >= result.qrCount - 1}
                >
                  Siguiente
                </button>
              </div>
            )}

            {result.format === 'google-migration' && result.qrCount > 1 && (
              <div className="qr-export-instruction">
                Este lote contiene varios códigos. Recorre todos los QR
                siguiendo el orden indicado. Para importar el lote en
                GEN2FA, selecciona todas las imágenes correspondientes.
              </div>
            )}

            <div className="qr-export-security-reminder">
              Estos códigos contienen información sensible. No dejes
              esta ventana abierta ni compartas sus imágenes.
            </div>
          </div>
        )}

        <div className="modal-actions">
          <button
            type="button"
            className="button button-secondary"
            onClick={close}
            disabled={busy}
          >
            {result ? 'Cerrar y descartar' : 'Cancelar'}
          </button>

          {result ? (
            <button
              type="button"
              className="button button-primary"
              onClick={generateAnother}
              disabled={busy}
            >
              Generar otros QR
            </button>
          ) : (
            <button
              type="button"
              className="button button-primary"
              onClick={() => void generate()}
              disabled={!canGenerate}
            >
              {busy ? 'Generando códigos…' : 'Generar códigos QR'}
            </button>
          )}
        </div>
      </section>
    </div>
  )
}