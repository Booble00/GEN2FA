import { useEffect, useMemo, useState } from 'react'
import './QRImportDialog.css'
import { FileImportService, QRImportService } from '../bindings/gen2fa.local/desktop'

type ImportPreviewItem = {
  id: string
  sourceId?: string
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

export default function QRImportDialog({
  onClose,
  onImported,
}: {
  onClose: () => void
  onImported: () => void | Promise<void>
}) {
  const [items, setItems] = useState<ImportPreviewItem[]>([])
  const [selected, setSelected] = useState<string[]>([])
  const [passwords, setPasswords] = useState<Record<string, string>>({})
  const [unlockingID, setUnlockingID] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [completionMessage, setCompletionMessage] = useState('')
  const [importCommitted, setImportCommitted] = useState(false)
  const [scanned, setScanned] = useState(false)
  const [mode, setMode] = useState<ImportMode>('qr')

  const selectableItems = useMemo(
    () => items.filter(item => item.status === 'ready' || item.status === 'review'),
    [items],
  )

  const readyItems = useMemo(
    () => items.filter(item => item.status === 'ready'),
    [items],
  )

  const reviewItems = useMemo(
    () => items.filter(item => item.status === 'review'),
    [items],
  )

  const selectedSet = useMemo(() => new Set(selected), [selected])

  const selectedEncryptedSourceIDs = useMemo(() => {
    const sourceIDs = items
      .filter(item => selectedSet.has(item.id))
      .map(item => item.sourceId)
      .filter((value): value is string => Boolean(value))

    return [...new Set(sourceIDs)]
  }, [items, selectedSet])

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
    setPasswords({})
    setUnlockingID('')
    setScanned(false)

    try {
      const result = nextMode === 'qr'
        ? await QRImportService.SelectAndPreviewQRImages()
        : await FileImportService.SelectAndPreviewFiles()

      const normalized = Array.isArray(result)
        ? result as ImportPreviewItem[]
        : []

      setItems(normalized)
      setSelected(normalized.filter(item => item.status === 'ready').map(item => item.id))
      setScanned(true)
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : 'No se pudieron analizar los archivos seleccionados.',
      )
    } finally {
      setBusy(false)
    }
  }

  const unlockFile = async (item: ImportPreviewItem) => {
    if (busy || item.status !== 'locked') return

    const password = passwords[item.id] ?? ''

    if (!password) {
      setError('Introduce la contraseña de la copia cifrada.')
      return
    }

    setBusy(true)
    setUnlockingID(item.id)
    setError('')

    try {
      const result = await FileImportService.UnlockEncryptedFile(item.id, password)

      const normalized = Array.isArray(result)
        ? result as ImportPreviewItem[]
        : []

      if (normalized.length === 0) {
        throw new Error('El archivo cifrado no contiene cuentas importables.')
      }

      setItems(current => [
        ...current.filter(candidate => candidate.id !== item.id),
        ...normalized,
      ])

      setSelected(current => [
        ...new Set([
          ...current,
          ...normalized
            .filter(candidate => candidate.status === 'ready')
            .map(candidate => candidate.id),
        ]),
      ])

      setPasswords(current => {
        const next = { ...current }
        delete next[item.id]
        return next
      })
      setError('')
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : 'No se pudo desbloquear la copia cifrada.',
      )
    } finally {
      setBusy(false)
      setUnlockingID('')
    }
  }

  const confirmImport = async () => {
    if (selected.length === 0 || busy || importCommitted) return

    const missingPasswords = selectedEncryptedSourceIDs.filter(
      sourceID => !passwords[sourceID],
    )

    if (missingPasswords.length > 0) {
      setError('Introduce nuevamente la contraseña de cada copia cifrada seleccionada.')
      return
    }

    setBusy(true)
    setError('')
    setCompletionMessage('')

    try {
      if (mode === 'qr') {
        await QRImportService.ConfirmQRImport(selected)
      } else if (selectedEncryptedSourceIDs.length > 0) {
        const passwordPayload: Record<string, string> = {}

        for (const sourceID of selectedEncryptedSourceIDs) {
          passwordPayload[sourceID] = passwords[sourceID]
        }

        try {
          await FileImportService.ConfirmImportWithPasswords(
            selected,
            passwordPayload,
          )
        } finally {
          for (const sourceID of Object.keys(passwordPayload)) {
            passwordPayload[sourceID] = ''
            delete passwordPayload[sourceID]
          }
        }
      } else {
        await FileImportService.ConfirmImport(selected)
      }
    } catch (reason) {
      setError(
        reason instanceof Error
          ? reason.message
          : 'No se pudieron importar las cuentas seleccionadas.',
      )
      setBusy(false)
      return
    } finally {
      setPasswords({})
    }

    // Desde aquí la bóveda ya ha sido actualizada correctamente.
    setImportCommitted(true)
    setSelected([])
    setCompletionMessage('Las cuentas se importaron y guardaron correctamente.')

    try {
      await onImported()
    } catch {
      setCompletionMessage(
        'Las cuentas se guardaron correctamente, pero no se pudo actualizar la lista. Cierra este diálogo y vuelve a abrirlo para consultar las cuentas guardadas.',
      )
    } finally {
      setBusy(false)
    }
  }

  const close = async () => {
    if (busy) return

    setPasswords({})

    try {
      await Promise.all([
        QRImportService.CancelQRImport(),
        FileImportService.CancelImport(),
      ])
    } catch {
      // Closing must remain possible.
    }

    onClose()
  }

  const toggle = (id: string, checked: boolean) => {
    setSelected(current =>
      checked
        ? [...current, id]
        : current.filter(value => value !== id),
    )
  }

  const selectAll = () => {
    setSelected(selectableItems.map(item => item.id))
  }

  const selectNone = () => {
    setSelected([])
    setPasswords({})
  }

  const statusLabel = (status: string) => {
    switch (status) {
      case 'ready': return 'Lista'
      case 'review': return 'Revisar'
      case 'duplicate': return 'Duplicada'
      case 'unsupported': return 'No compatible'
      case 'locked': return 'Protegida'
      default: return 'No válida'
    }
  }

  return (
    <div
      className="modal-backdrop"
      role="presentation"
      onMouseDown={event => {
        if (event.target === event.currentTarget) void close()
      }}
    >
      <section
        className="modal-card vault-modal qr-import-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="qr-import-title"
      >
        <button
          className="modal-close icon-button"
          onClick={() => void close()}
          aria-label="Cerrar"
          disabled={busy}
        >
          ×
        </button>

        <div className="modal-icon">▦</div>

        <div className="feature-kicker">
          CENTRO DE MIGRACIÓN · GEN2FA 0.10.0
        </div>

        <h2 id="qr-import-title">Importar autenticadores</h2>

        <p className="modal-body">
          Importa desde códigos QR o desde copias locales de otros autenticadores.
          GEN2FA procesa los archivos en este equipo y muestra una vista previa
          sin revelar las semillas.
        </p>

        <div className="qr-import-actions">
          <button
            className={`button ${mode === 'qr' ? 'button-primary' : 'button-secondary'}`}
            onClick={() => void choose('qr')}
            disabled={busy || importCommitted}
          >
            {busy && mode === 'qr' ? 'Analizando QR…' : 'Imágenes QR'}
          </button>

          <button
            className={`button ${mode === 'files' ? 'button-primary' : 'button-secondary'}`}
            onClick={() => void choose('files')}
            disabled={busy || importCommitted}
          >
            {busy && mode === 'files' ? 'Analizando archivos…' : 'Archivos de otros autenticadores'}
          </button>

          {scanned && (
            <span className="qr-import-count">
              {readyItems.length} nuevas · {reviewItems.length} para revisar · {items.length} resultados
            </span>
          )}
        </div>

        <p className="vault-hint qr-import-supported">
          Formatos: Google Authenticator QR, Aegis cifrado y sin cifrar,
          2FAS cifrado y sin cifrar, Bitwarden, LastPass, Raivo y archivos TXT con URI otpauth.
        </p>

        {error && (
          <div className="modal-error" role="alert">
            {error}
          </div>
        )}

        {completionMessage && (
          <div className="modal-notice" role="status" aria-live="polite">
            <span>ⓘ</span>
            <span>{completionMessage}</span>
          </div>
        )}

        {scanned && (
          <>
            <div className="qr-preview-toolbar">
              <span>VISTA PREVIA</span>

              <div>
                <button
                  type="button"
                  className="qr-link-button"
                  onClick={selectAll}
                  disabled={selectableItems.length === 0 || busy || importCommitted}
                >
                  Seleccionar nuevas y revisables
                </button>

                <button
                  type="button"
                  className="qr-link-button"
                  onClick={selectNone}
                  disabled={selected.length === 0 || busy || importCommitted}
                >
                  Ninguna
                </button>
              </div>
            </div>

            <div className="qr-preview-list">
              {items.map(item => {
                const checkboxID = `qr-preview-${item.id}`

                return (
                  <div
                    key={item.id}
                    className={`qr-preview-row qr-status-${item.status}${item.status === 'locked' ? ' qr-preview-row-locked' : ''}`}
                  >
                    <input
                      id={checkboxID}
                      type="checkbox"
                      checked={selectedSet.has(item.id)}
                      disabled={
                        (item.status !== 'ready' && item.status !== 'review') ||
                        busy ||
                        importCommitted
                      }
                      onChange={event => toggle(item.id, event.target.checked)}
                    />

                    <span className="qr-preview-main">
                      <label htmlFor={checkboxID}>
                        <strong>
                          {item.issuer || item.account || item.fileName}
                        </strong>
                      </label>

                      <span>
                        {item.account && item.issuer
                          ? item.account
                          : item.fileName}
                      </span>

                      <small>
                        {item.format ? `${item.format} · ` : ''}
                        {item.kind
                          ? `${item.kind.toUpperCase()} · ${item.algorithm} · ${item.digits} dígitos${item.kind === 'totp' ? ` · ${item.period}s` : ` · contador ${item.counter}`}`
                          : item.message}
                      </small>

                      {item.kind && item.message && (
                        <small>{item.message}</small>
                      )}
                    </span>

                    <span className="qr-preview-badge">
                      {statusLabel(item.status)}
                    </span>

                    {item.status === 'locked' && (
                      <div className="qr-locked-actions">
                        <input
                          className="qr-password-input"
                          type="password"
                          autoComplete="off"
                          value={passwords[item.id] ?? ''}
                          onChange={event => {
                            const value = event.target.value
                            setPasswords(current => ({
                              ...current,
                              [item.id]: value,
                            }))
                          }}
                          placeholder="Contraseña de la copia"
                          aria-label={`Contraseña de ${item.fileName}`}
                          disabled={busy || importCommitted}
                          onKeyDown={event => {
                            if (event.key === 'Enter') {
                              event.preventDefault()
                              void unlockFile(item)
                            }
                          }}
                        />

                        <button
                          type="button"
                          className="button button-secondary qr-unlock-button"
                          onClick={() => void unlockFile(item)}
                          disabled={
                            busy ||
                            importCommitted ||
                            !(passwords[item.id] ?? '')
                          }
                        >
                          {unlockingID === item.id
                            ? 'Desbloqueando…'
                            : 'Desbloquear'}
                        </button>
                      </div>
                    )}
                  </div>
                )
              })}

              {items.length === 0 && (
                <div className="qr-empty-state">
                  No se encontraron resultados.
                </div>
              )}
            </div>
          </>
        )}

        {mode === 'files' && selectedEncryptedSourceIDs.length > 0 && (
          <section className="qr-encrypted-passwords">
            <div className="qr-encrypted-passwords-header">
              <strong>Confirmar copias cifradas</strong>
              <span>
                Por seguridad, introduce nuevamente las contraseñas antes de guardar.
              </span>
            </div>

            {selectedEncryptedSourceIDs.map(sourceID => {
              const sourceItem = items.find(item => item.sourceId === sourceID)

              return (
                <label
                  key={sourceID}
                  className="qr-encrypted-password-row"
                >
                  <span>{sourceItem?.fileName || 'Copia cifrada'}</span>

                  <input
                    className="qr-password-input"
                    type="password"
                    autoComplete="off"
                    value={passwords[sourceID] ?? ''}
                    onChange={event => {
                      const value = event.target.value

                      setPasswords(current => ({
                        ...current,
                        [sourceID]: value,
                      }))
                    }}
                    placeholder="Vuelve a introducir la contraseña"
                    disabled={busy || importCommitted}
                  />
                </label>
              )
            })}
          </section>
        )}

        <div className="modal-notice">
          <span>ⓘ</span>
          <span>
            Las filas marcadas «Revisar» son posibles coincidencias: no se
            seleccionan automáticamente y solo se importarán si las marcas
            expresamente. Los duplicados exactos quedan bloqueados. Las semillas
            nunca se incluyen en la vista previa ni se envían a servicios externos.
            La importación seleccionada se guarda en una única actualización
            cifrada de la bóveda.
            {'\n\n'}
            Los archivos de origen pueden contener semillas en texto claro:
            consérvalos protegidos y elimínalos de forma segura cuando ya no
            los necesites.
          </span>
        </div>

        <div className="modal-actions">
          <button
            type="button"
            className="button button-secondary"
            onClick={() => void close()}
            disabled={busy}
          >
            {importCommitted ? 'Cerrar' : 'Cancelar'}
          </button>

          <button
            type="button"
            className="button button-primary"
            onClick={() => void confirmImport()}
            disabled={
              busy ||
              importCommitted ||
              selected.length === 0 ||
              selectedEncryptedSourceIDs.some(sourceID => !passwords[sourceID])
            }
          >
            {busy
              ? 'Importando…'
              : importCommitted
                ? 'Importación completada'
                : `Importar ${selected.length} cuenta${selected.length === 1 ? '' : 's'}`}
          </button>
        </div>
      </section>
    </div>
  )
}
