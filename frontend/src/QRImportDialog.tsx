import { useEffect, useMemo, useState } from 'react'
import './QRImportDialog.css'
import { FileImportService, QRImportService } from '../bindings/gen2fa.local/desktop'

type ImportPreviewItem = {
  id: string
  fileName: string
  format?: string
  issuer: string
  account: string
  kind: string
  algorithm: string
  digits: number
  period: number
  counter: string
  status: string
  duplicateType?: string
  message: string
}

type ImportMode = 'qr' | 'files'

export default function QRImportDialog({ onClose, onImported }: { onClose: () => void; onImported: () => void | Promise<void> }) {
  const [items, setItems] = useState<ImportPreviewItem[]>([])
  const [selected, setSelected] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [completionMessage, setCompletionMessage] = useState('')
  const [importCommitted, setImportCommitted] = useState(false)
  const [scanned, setScanned] = useState(false)
  const [mode, setMode] = useState<ImportMode>('qr')

  const selectableItems = useMemo(() => items.filter(item => item.status === 'ready' || item.status === 'review'), [items])
  const readyItems = useMemo(() => items.filter(item => item.status === 'ready'), [items])
  const reviewItems = useMemo(() => items.filter(item => item.status === 'review'), [items])
  const selectedSet = useMemo(() => new Set(selected), [selected])

  useEffect(() => {
    return () => {
      void QRImportService.CancelQRImport().catch(() => undefined)
      void FileImportService.CancelImport().catch(() => undefined)
    }
  }, [])

  const choose = async (nextMode: ImportMode) => {
    if (busy || importCommitted) return

    setBusy(true)
    setMode(nextMode)
    setError('')
    setCompletionMessage('')
    setItems([])
    setSelected([])
    setScanned(false)
    try {
      const result = nextMode === 'qr'
        ? await QRImportService.SelectAndPreviewQRImages()
        : await FileImportService.SelectAndPreviewFiles()
      const normalized = Array.isArray(result) ? result as ImportPreviewItem[] : []
      setItems(normalized)
      setSelected(normalized.filter(item => item.status === 'ready').map(item => item.id))
      setScanned(true)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudieron analizar los archivos seleccionados.')
    } finally {
      setBusy(false)
    }
  }

  const confirmImport = async () => {
    if (selected.length === 0 || busy || importCommitted) return

    setBusy(true)
    setError('')
    setCompletionMessage('')

    // First confirm the durable operation in Go. Errors in this block mean
    // that the backend did not confirm the import.
    try {
      if (mode === 'qr') {
        await QRImportService.ConfirmQRImport(selected)
      } else {
        await FileImportService.ConfirmImport(selected)
      }
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudieron importar las cuentas seleccionadas.')
      setBusy(false)
      return
    }

    // From this point onward the vault has already been updated successfully.
    // Never report a refresh/callback error as an import failure or let the
    // user submit the same preview batch a second time.
    setImportCommitted(true)
    setSelected([])
    setCompletionMessage('Las cuentas se importaron y guardaron correctamente.')

    try {
      await onImported()
    } catch {
      setCompletionMessage('Las cuentas se guardaron correctamente, pero no se pudo actualizar la lista. Cierra este diálogo y vuelve a abrirlo para consultar las cuentas guardadas.')
    } finally {
      setBusy(false)
    }
  }

  const close = async () => {
    if (busy) return
    try {
      await Promise.all([QRImportService.CancelQRImport(), FileImportService.CancelImport()])
    } catch { /* closing must remain possible */ }
    onClose()
  }

  const toggle = (id: string, checked: boolean) => {
    setSelected(current => checked ? [...current, id] : current.filter(value => value !== id))
  }

  const selectAll = () => setSelected(selectableItems.map(item => item.id))
  const selectNone = () => setSelected([])

  return <div className="modal-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget) void close() }}>
    <section className="modal-card vault-modal qr-import-modal" role="dialog" aria-modal="true" aria-labelledby="qr-import-title">
      <button className="modal-close icon-button" onClick={() => void close()} aria-label="Cerrar" disabled={busy}>×</button>
      <div className="modal-icon">▦</div>
      <div className="feature-kicker">CENTRO DE MIGRACIÓN · GEN2FA 0.8.0</div>
      <h2 id="qr-import-title">Importar autenticadores</h2>
      <p className="modal-body">Importa desde códigos QR o desde copias locales de otros autenticadores. GEN2FA procesa los archivos en este equipo y muestra una vista previa sin revelar las semillas.</p>

      <div className="qr-import-actions">
        <button className={`button ${mode === 'qr' ? 'button-primary' : 'button-secondary'}`} onClick={() => void choose('qr')} disabled={busy || importCommitted}>
          {busy && mode === 'qr' ? 'Analizando QR…' : 'Imágenes QR'}
        </button>
        <button className={`button ${mode === 'files' ? 'button-primary' : 'button-secondary'}`} onClick={() => void choose('files')} disabled={busy || importCommitted}>
          {busy && mode === 'files' ? 'Analizando archivos…' : 'Archivos de otros autenticadores'}
        </button>
        {scanned && <span className="qr-import-count">{readyItems.length} nuevas · {reviewItems.length} para revisar · {items.length} resultados</span>}
      </div>

      <p className="vault-hint qr-import-supported">Formatos actuales: Google Authenticator QR, Aegis JSON sin cifrar, 2FAS sin contraseña, Bitwarden JSON/CSV, LastPass Authenticator JSON, Raivo JSON descifrado y archivos TXT con URI otpauth.</p>
      {error && <div className="modal-error" role="alert">{error}</div>}
      {completionMessage && <div className="modal-notice" role="status" aria-live="polite"><span>ⓘ</span><span>{completionMessage}</span></div>}

      {scanned && <>
        <div className="qr-preview-toolbar">
          <span>VISTA PREVIA</span>
          <div>
            <button type="button" className="qr-link-button" onClick={selectAll} disabled={selectableItems.length === 0 || busy || importCommitted}>Seleccionar nuevas y revisables</button>
            <button type="button" className="qr-link-button" onClick={selectNone} disabled={selected.length === 0 || busy || importCommitted}>Ninguna</button>
          </div>
        </div>
        <div className="qr-preview-list">
          {items.map(item => <label key={item.id} className={`qr-preview-row qr-status-${item.status}`}>
            <input type="checkbox" checked={selectedSet.has(item.id)} disabled={(item.status !== 'ready' && item.status !== 'review') || busy || importCommitted} onChange={event => toggle(item.id, event.target.checked)} />
            <span className="qr-preview-main">
              <strong>{item.issuer || item.account || item.fileName}</strong>
              <span>{item.account && item.issuer ? item.account : item.fileName}</span>
              <small>{item.format ? `${item.format} · ` : ''}{item.kind ? `${item.kind.toUpperCase()} · ${item.algorithm} · ${item.digits} dígitos${item.kind === 'totp' ? ` · ${item.period}s` : ` · contador ${item.counter}`}` : item.message}</small>
              {item.kind && <small>{item.message}</small>}
            </span>
            <span className="qr-preview-badge">{item.status === 'ready' ? 'Lista' : item.status === 'review' ? 'Revisar' : item.status === 'duplicate' ? 'Duplicada' : item.status === 'unsupported' ? 'No compatible' : 'No válida'}</span>
          </label>)}
          {items.length === 0 && <div className="qr-empty-state">No se encontraron resultados.</div>}
        </div>
      </>}

      <div className="modal-notice"><span>ⓘ</span><span>Las filas marcadas «Revisar» son posibles coincidencias: no se seleccionan automáticamente y solo se importarán si las marcas expresamente. Los duplicados exactos quedan bloqueados. Las semillas nunca se incluyen en la vista previa ni se envían a servicios externos. La importación seleccionada se guarda en una única actualización cifrada de la bóveda. Los archivos de origen pueden contener semillas en texto claro: consérvalos protegidos y elimínalos de forma segura cuando ya no los necesites.</span></div>
      <div className="modal-actions">
        <button type="button" className="button button-secondary" onClick={() => void close()} disabled={busy}>{importCommitted ? 'Cerrar' : 'Cancelar'}</button>
        <button type="button" className="button button-primary" onClick={() => void confirmImport()} disabled={busy || importCommitted || selected.length === 0}>
          {busy ? 'Importando…' : importCommitted ? 'Importación completada' : `Importar ${selected.length} cuenta${selected.length === 1 ? '' : 's'}`}
        </button>
      </div>
    </section>
  </div>
}
