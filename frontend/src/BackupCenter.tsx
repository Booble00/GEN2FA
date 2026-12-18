import { useCallback, useEffect, useState } from 'react'
import { BackupService, VaultService } from '../bindings/gen2fa.local/desktop'
import type { BackupRecord } from '../bindings/gen2fa.local/desktop'
import './BackupCenter.css'

type Notice = { kind: 'success' | 'error' | 'info'; text: string }
type RestoreTarget = BackupRecord | null

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return 'Tamaño desconocido'
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function formatDate(value: string): string {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? 'Fecha no disponible' : date.toLocaleString()
}

export default function BackupCenter() {
  const [records, setRecords] = useState<BackupRecord[]>([])
  const [vaultUnlocked, setVaultUnlocked] = useState(false)
  const [restoreTarget, setRestoreTarget] = useState<RestoreTarget>(null)
  const [restoreMethod, setRestoreMethod] = useState<'password' | 'recovery'>('password')
  const [restoreCredential, setRestoreCredential] = useState('')
  const [restoreAcknowledged, setRestoreAcknowledged] = useState(false)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState('')
  const [notice, setNotice] = useState<Notice | null>(null)

  const refresh = useCallback(async () => {
    setLoading(true)
    try {
      const [result, status] = await Promise.all([BackupService.ListBackups(), VaultService.GetStatus()])
      setRecords(Array.isArray(result) ? result : [])
      setVaultUnlocked(Boolean(status?.unlocked))
    } catch (reason) {
      setNotice({ kind: 'error', text: reason instanceof Error ? reason.message : 'No se pudieron consultar las copias.' })
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { void refresh() }, [refresh])

  const createBackup = async () => {
    setBusy('create')
    setNotice(null)
    try {
      const record = await BackupService.CreateBackup()
      setNotice({ kind: 'success', text: `Copia cifrada creada correctamente: ${record.id}` })
      await refresh()
    } catch (reason) {
      setNotice({ kind: 'error', text: reason instanceof Error ? reason.message : 'No se pudo crear la copia.' })
    } finally {
      setBusy('')
    }
  }

  const importBackup = async () => {
    setBusy('import')
    setNotice(null)
    try {
      const record = await BackupService.ImportBackup()
      if (record?.id) {
        setNotice({ kind: 'success', text: `Copia importada; contenedor comprobado: ${record.id}` })
        await refresh()
      }
    } catch (reason) {
      setNotice({ kind: 'error', text: reason instanceof Error ? reason.message : 'No se pudo importar la copia.' })
    } finally {
      setBusy('')
    }
  }

  const exportBackup = async (record: BackupRecord) => {
    setBusy(`export:${record.id}`)
    setNotice(null)
    try {
      const exported = await BackupService.ExportBackup(record.id)
      setNotice(exported
        ? { kind: 'success', text: 'La copia cifrada se exportó sin sobrescribir archivos existentes.' }
        : { kind: 'info', text: 'Exportación cancelada.' })
    } catch (reason) {
      setNotice({ kind: 'error', text: reason instanceof Error ? reason.message : 'No se pudo exportar la copia.' })
    } finally {
      setBusy('')
    }
  }

  const openRestore = (record: BackupRecord) => {
    if (vaultUnlocked) {
      setNotice({ kind: 'info', text: 'Bloquea primero la bóveda actual para poder restaurar otra.' })
      return
    }
    setRestoreTarget(record)
    setRestoreMethod('password')
    setRestoreCredential('')
    setRestoreAcknowledged(false)
    setNotice(null)
  }

  const closeRestore = () => {
    if (busy === 'restore') return
    setRestoreTarget(null)
    setRestoreCredential('')
    setRestoreAcknowledged(false)
  }

  const restoreBackup = async () => {
    if (!restoreTarget || !restoreCredential.trim() || !restoreAcknowledged) return
    setBusy('restore')
    setNotice(null)
    try {
      const result = restoreMethod === 'password'
        ? await BackupService.RestoreBackupWithPassword(restoreTarget.id, restoreCredential)
        : await BackupService.RestoreBackupWithRecoveryCode(restoreTarget.id, restoreCredential)
      setRestoreTarget(null)
      setRestoreCredential('')
      setRestoreAcknowledged(false)
      const safety = result?.safetyBackupId
        ? ` Respaldo previo automático: ${result.safetyBackupId}.`
        : ' No había una bóveda anterior que respaldar.'
      setNotice({ kind: 'success', text: `Restauración verificada y completada. La bóveda quedó bloqueada; desbloquéala con las credenciales de la copia restaurada.${safety}` })
      await refresh()
    } catch (reason) {
      setNotice({ kind: 'error', text: reason instanceof Error ? reason.message : 'No se pudo verificar o restaurar la copia.' })
    } finally {
      setRestoreCredential('')
      setBusy('')
    }
  }

  const deleteBackup = async (record: BackupRecord) => {
    if (!window.confirm(`¿Eliminar definitivamente la copia ${record.id}? Esta acción no se puede deshacer.`)) return
    setBusy(`delete:${record.id}`)
    setNotice(null)
    try {
      await BackupService.DeleteBackup(record.id)
      setNotice({ kind: 'success', text: 'Copia eliminada.' })
      await refresh()
    } catch (reason) {
      setNotice({ kind: 'error', text: reason instanceof Error ? reason.message : 'No se pudo eliminar la copia.' })
    } finally {
      setBusy('')
    }
  }

  const busyNow = busy !== ''
  const validCount = records.filter(record => record.valid).length

  return <section className="backup-center">
    <div className="backup-center-hero content-card">
      <div className="backup-center-hero-copy">
        <div className="feature-kicker">RECUPERACIÓN Y PORTABILIDAD · GEN2FA 0.8.0</div>
        <h2>Tus copias, siempre bajo tu control.</h2>
        <p>GEN2FA guarda copias del archivo de bóveda ya cifrado. No se exportan semillas, códigos OTP ni contraseñas en texto claro.</p>
        <div className="backup-center-actions">
          <button className="button button-primary" onClick={() => void createBackup()} disabled={busyNow}>
            {busy === 'create' ? 'Creando copia…' : 'Crear copia cifrada'}
          </button>
          <button className="button button-secondary" onClick={() => void importBackup()} disabled={busyNow}>
            {busy === 'import' ? 'Comprobando archivo…' : 'Importar archivo de copia'}
          </button>
          <button className="button button-quiet" onClick={() => void refresh()} disabled={loading || busyNow}>
            Actualizar lista
          </button>
        </div>
      </div>
      <div className="backup-center-summary">
        <div className="backup-summary-icon">↗</div>
        <strong>{validCount}</strong>
        <span>contenedores íntegros</span>
        <small>{records.length} archivos gestionados</small>
      </div>
    </div>

    {vaultUnlocked && <div className="backup-notice backup-notice-info" role="status">La bóveda está desbloqueada. Bloquéala antes de restaurar una copia para evitar reemplazar una sesión activa.</div>}
    {notice && <div className={`backup-notice backup-notice-${notice.kind}`} role="status">{notice.text}</div>}

    <section className="content-card backup-list-card">
      <div className="backup-list-heading">
        <div><h3>Historial de copias</h3><p>Los archivos permanecen en el almacenamiento local de GEN2FA hasta que los exportes o elimines.</p></div>
        <span className="backup-count">{records.length} ARCHIVOS</span>
      </div>

      {loading ? <div className="backup-empty">Consultando las copias locales…</div> : records.length === 0 ? <div className="backup-empty">
        <div className="backup-empty-icon">▤</div>
        <h4>Aún no hay copias de seguridad</h4>
        <p>Crea una copia cifrada local o importa un archivo GEN2FA que ya tengas guardado en otro dispositivo.</p>
      </div> : <div className="backup-record-list">
        {records.map(record => {
          const rowBusy = busy.endsWith(record.id)
          return <article className={`backup-record ${record.valid ? '' : 'backup-record-invalid'}`} key={record.id}>
            <div className="backup-record-icon">{record.valid ? '▤' : '!'}</div>
            <div className="backup-record-main">
              <div className="backup-record-title-row">
                <strong>{record.kind === 'pre-restore' ? 'Respaldo automático previo a restauración' : record.kind === 'imported' ? 'Copia importada' : 'Copia local'}</strong>
                <span className={`backup-validity ${record.valid ? 'is-valid' : 'is-invalid'}`}>{record.valid ? 'Contenedor íntegro' : 'No verificable'}</span>
              </div>
              <span className="backup-record-date">{formatDate(record.createdAt)} · {formatBytes(record.sizeBytes)}</span>
              <code className="backup-record-id">{record.id}</code>
              {record.fingerprint && <small className="backup-fingerprint">SHA-256 · {record.fingerprint.slice(0, 20)}…</small>}
              {record.issue && <small className="backup-issue">{record.issue}</small>}
            </div>
            <div className="backup-record-actions">
              <button className="button button-quiet" onClick={() => void exportBackup(record)} disabled={!record.valid || busyNow} title="Exportar copia">Exportar</button>
              <button className="button button-secondary" onClick={() => openRestore(record)} disabled={!record.valid || busyNow || vaultUnlocked} title={vaultUnlocked ? 'Bloquea primero la bóveda' : 'Restaurar esta copia'}>Restaurar</button>
              <button className="button button-danger-quiet" onClick={() => void deleteBackup(record)} disabled={busyNow} title="Eliminar copia">Eliminar</button>
              {rowBusy && <small>Procesando…</small>}
            </div>
          </article>
        })}
      </div>}
    </section>

    <section className="backup-safety-note content-card">
      <div className="backup-safety-note-icon">i</div>
      <div>
        <strong>Antes de restaurar, ten en cuenta lo siguiente</strong>
        <p>Restaurar reemplaza la bóveda actual; no fusiona cuentas. GEN2FA crea primero una copia cifrada de seguridad de la bóveda que va a sustituir. La bóveda restaurada se inicia bloqueada y se abre con las credenciales que tenía cuando se creó esa copia.</p>
        <p>El SHA-256 detecta corrupción accidental, pero no autentica por sí solo el origen. Antes de reemplazar la bóveda, GEN2FA exige la contraseña o clave de recuperación correspondiente, verifica AES-256-GCM y valida el contenido descifrado.</p>
      </div>
    </section>

    {restoreTarget && <div className="modal-backdrop" role="presentation">
      <section className="modal-card vault-modal" role="dialog" aria-modal="true" aria-labelledby="backup-restore-title">
        <button className="modal-close icon-button" onClick={closeRestore} aria-label="Cerrar" disabled={busy === 'restore'}>×</button>
        <div className="modal-icon">▤</div>
        <div className="feature-kicker">RESTAURACIÓN VERIFICADA · GEN2FA</div>
        <h2 id="backup-restore-title">Verificar copia antes de restaurar</h2>
        <p className="modal-body">Introduce la credencial que protegía la bóveda cuando se creó esta copia. GEN2FA comprobará AES-256-GCM y el contenido antes de modificar el archivo actual.</p>
        <div className="vault-form">
          <label className="vault-label" htmlFor="backup-restore-method">Método de verificación</label>
          <select id="backup-restore-method" className="vault-input" value={restoreMethod} disabled={busy === 'restore'} onChange={event => { setRestoreMethod(event.target.value as 'password' | 'recovery'); setRestoreCredential('') }}>
            <option value="password">Contraseña maestra de esa copia</option>
            <option value="recovery">Clave de recuperación de esa copia</option>
          </select>
          <label className="vault-label" htmlFor="backup-restore-credential">{restoreMethod === 'password' ? 'Contraseña maestra' : 'Clave de recuperación'}</label>
          <input id="backup-restore-credential" className="vault-input recovery-input" type={restoreMethod === 'password' ? 'password' : 'text'} autoComplete="off" spellCheck={false} value={restoreCredential} onChange={event => setRestoreCredential(event.target.value)} disabled={busy === 'restore'} />
          <label className="vault-check"><input type="checkbox" checked={restoreAcknowledged} onChange={event => setRestoreAcknowledged(event.target.checked)} disabled={busy === 'restore'}/><span>Entiendo que la restauración reemplaza la bóveda actual. Se guardará una copia cifrada previa y la bóveda restaurada requerirá las credenciales de esta copia.</span></label>
          <div className="modal-notice"><span>La credencial se usa únicamente para verificar y descifrar temporalmente la copia en Go. No se guarda ni reemplaza la contraseña de la bóveda restaurada.</span></div>
          <div className="modal-actions"><button type="button" className="button button-secondary" onClick={closeRestore} disabled={busy === 'restore'}>Cancelar</button><button type="button" className="button button-primary" onClick={() => void restoreBackup()} disabled={busy === 'restore' || !restoreCredential.trim() || !restoreAcknowledged}>{busy === 'restore' ? 'Verificando y restaurando…' : 'Verificar y restaurar'}</button></div>
        </div>
      </section>
    </div>}
  </section>
}
