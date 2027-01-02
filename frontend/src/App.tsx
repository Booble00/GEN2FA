import { useCallback, useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react'
import { SecurityService, VaultService } from '../bindings/gen2fa.local/desktop'
import BackupCenter from './BackupCenter'
import QRImportDialog from './QRImportDialog'
import QRExportDialog from './QRExportDialog'

type PageKey = 'dashboard' | 'authenticators' | 'vault' | 'backups' | 'security' | 'settings'
type DialogKind = 'add' | 'import' | 'qr' | 'vault' | 'backup'  | 'password' | null
type IconName =
  | 'grid' | 'key' | 'vault' | 'archive' | 'shield' | 'settings'
  | 'plus' | 'search' | 'bell' | 'chevron' | 'shieldCheck' | 'cloud'
  | 'arrowUpRight' | 'clock' | 'sparkles' | 'lock' | 'info' | 'scan'
  | 'upload' | 'download' | 'check' | 'x' | 'more' | 'fingerprint'
  | 'monitor' | 'file' | 'copy' | 'refresh' | 'external' | 'trash' | 'star'
  | 'globe' | 'mail' | 'server' | 'code' | 'user' | 'phone' | 'wallet' | 'shoppingBag' | 'gamepad'
  | 'edit' | 'arrowUp' | 'arrowDown' | 'grip' | 'folder' | 'tag'

const iconShapes: Record<IconName, ReactNode> = {
  grid: <><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></>,
  key: <><circle cx="8" cy="15" r="5"/><path d="m11.5 11.5 8-8 2 2-2 2 2 2-3 3-2-2-3.5 3.5"/></>,
  vault: <><rect x="3" y="4" width="18" height="16" rx="2.5"/><path d="M7 4V2.8h10V4M7 20v1.2h10V20M12 9v6M9 12h6"/></>,
  archive: <><path d="M4 4h16l1 4H3l1-4Z"/><path d="M5 8v12h14V8M10 12h4"/></>,
  shield: <><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/></>,
  settings: <><circle cx="12" cy="12" r="3"/><path d="m19.4 15 .1.1 1.4 1.1-1.4 2.4-1.7-.7a8 8 0 0 1-1.7 1l-.3 1.8h-2.8l-.3-1.8a8 8 0 0 1-1.7-1l-1.7.7-1.4-2.4 1.4-1.1a7 7 0 0 1 0-2l-1.4-1.1 1.4-2.4 1.7.7a8 8 0 0 1 1.7-1l.3-1.8h2.8l.3 1.8a8 8 0 0 1 1.7 1l1.7-.7 1.4 2.4-1.4 1.1a7 7 0 0 1 0 2Z" transform="translate(-1 -1) scale(.96)"/></>,
  plus: <><path d="M12 5v14M5 12h14"/></>,
  search: <><circle cx="10.8" cy="10.8" r="6.8"/><path d="m16 16 5 5"/></>,
  bell: <><path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9M10 21h4"/></>,
  chevron: <path d="m8 10 4 4 4-4"/>,
  shieldCheck: <><path d="M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11Z"/><path d="m8.5 12 2.2 2.2 4.8-4.8"/></>,
  cloud: <><path d="M7 18h10a4 4 0 0 0 .4-8A6 6 0 0 0 6 9a4.5 4.5 0 0 0 1 9Z"/><path d="m9 13 3 3 3-3"/></>,
  arrowUpRight: <><path d="M7 17 17 7M7 7h10v10"/></>,
  clock: <><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></>,
  sparkles: <><path d="m12 3 1.5 5.5L19 10l-5.5 1.5L12 17l-1.5-5.5L5 10l5.5-1.5L12 3Z"/><path d="m19 16 .8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8L19 16Z"/></>,
  lock: <><rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></>,
  info: <><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/></>,
  scan: <><path d="M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3M4 12h16"/></>,
  upload: <><path d="M12 16V4m-5 5 5-5 5 5"/><path d="M4 16v4h16v-4"/></>,
  download: <><path d="M12 4v12m-5-5 5 5 5-5"/><path d="M4 16v4h16v-4"/></>,
  check: <path d="m5 12 4 4L19 6"/>,
  x: <path d="m18 6-12 12M6 6l12 12"/>,
  more: <><circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/></>,
  fingerprint: <><path d="M12 11a2 2 0 0 0-2 2c0 3-1 5-2 7M12 7a6 6 0 0 0-6 6c0 2-.3 4-1 6M12 3a10 10 0 0 0-10 10M12 3a10 10 0 0 1 10 10c0 3-.5 5.5-1.5 8M12 11a2 2 0 0 1 2 2c0 3 .5 5.2 1.5 7"/></>,
  monitor: <><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8M12 17v4"/></>,
  file: <><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8Z"/><path d="M14 2v6h6M8 13h8M8 17h8"/></>,
  copy: <><rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/></>,
  refresh: <><path d="M20 7v5h-5M4 17v-5h5"/><path d="M5.5 9A7 7 0 0 1 18 6l2 6M4 12l2 6a7 7 0 0 0 12.5-3"/></>,
  external: <><path d="M14 3h7v7M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></>,
  trash: <><path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6M10 11v5M14 11v5"/></>,
  star: <path d="m12 3 2.7 5.5 6.1.9-4.4 4.3 1 6.1-5.4-2.9-5.4 2.9 1-6.1-4.4-4.3 6.1-.9L12 3Z"/>,
  globe: <><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18M12 3a15 15 0 0 0 0 18"/></>,
  mail: <><rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/></>,
  server: <><rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01M11 7.5h6M11 16.5h6"/></>,
  code: <><path d="m8 8-4 4 4 4M16 8l4 4-4 4M14 5l-4 14"/></>,
  user: <><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></>,
  phone: <><rect x="6" y="2" width="12" height="20" rx="2"/><path d="M10 18h4"/></>,
  wallet: <><rect x="3" y="5" width="18" height="15" rx="2"/><path d="M3 9h18M16 14h2"/></>,
  shoppingBag: <><path d="M5 8h14l1 13H4L5 8Z"/><path d="M9 8V6a3 3 0 0 1 6 0v2"/></>,
  gamepad: <><path d="M7 9h10a4 4 0 0 1 3.8 5.2l-1 3a2 2 0 0 1-3.2 1l-2.2-1.7h-4.8l-2.2 1.7a2 2 0 0 1-3.2-1l-1-3A4 4 0 0 1 7 9Z"/><path d="M8 12v4M6 14h4M16 13h.01M18 15h.01"/></>,
  edit: <><path d="m4 16.5-.8 4.3 4.3-.8L20 7.5 16.5 4 4 16.5Z"/><path d="m14.8 5.7 3.5 3.5"/></>,
  arrowUp: <><path d="m5 14 7-7 7 7"/></>,
  arrowDown: <><path d="m5 10 7 7 7-7"/></>,
  grip: <><circle cx="8" cy="6" r="1"/><circle cx="16" cy="6" r="1"/><circle cx="8" cy="12" r="1"/><circle cx="16" cy="12" r="1"/><circle cx="8" cy="18" r="1"/><circle cx="16" cy="18" r="1"/></>,
  folder: <><path d="M3 6a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2Z"/><path d="M3 9h18"/></>,
  tag: <><path d="M20.6 13.4 13.4 20.6a2 2 0 0 1-2.8 0L3 13V4h9l8.6 8.6a.6.6 0 0 1 0 .8Z"/><circle cx="7.5" cy="8.5" r="1"/></>,
}

function Icon({ name, size = 18, strokeWidth = 1.8 }: { name: IconName; size?: number; strokeWidth?: number }) {
  return <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={strokeWidth} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{iconShapes[name]}</svg>
}

const pageMeta: Record<PageKey, { title: string; subtitle: string; eyebrow: string }> = {
  dashboard: { title: 'Resumen', subtitle: 'Tu centro de control para la autenticación.', eyebrow: 'ESPACIO DE TRABAJO' },
  authenticators: { title: 'Autenticadores', subtitle: 'Administra tus códigos de verificación en un solo lugar.', eyebrow: 'TUS CUENTAS' },
  vault: { title: 'Bóveda segura', subtitle: 'El espacio protegido donde vivirá tu información 2FA.', eyebrow: 'ALMACENAMIENTO' },
  backups: { title: 'Copias de seguridad', subtitle: 'Prepara copias cifradas para recuperar o trasladar tu bóveda.', eyebrow: 'RECUPERACIÓN' },
  security: { title: 'Seguridad', subtitle: 'Controla las medidas de protección de la aplicación.', eyebrow: 'PROTECCIÓN' },
  settings: { title: 'Configuración', subtitle: 'Personaliza el comportamiento de GEN2FA.', eyebrow: 'PREFERENCIAS' },
}

const navigation: { label: string; items: { id: PageKey; label: string; icon: IconName }[] }[] = [
  { label: 'GENERAL', items: [{ id: 'dashboard', label: 'Resumen', icon: 'grid' }, { id: 'authenticators', label: 'Autenticadores', icon: 'key' }] },
  { label: 'PROTECCIÓN', items: [{ id: 'vault', label: 'Bóveda segura', icon: 'vault' }, { id: 'backups', label: 'Copias de seguridad', icon: 'archive' }, { id: 'security', label: 'Seguridad', icon: 'shield' }] },
  { label: 'APLICACIÓN', items: [{ id: 'settings', label: 'Configuración', icon: 'settings' }] },
]

type VaultState = { vaultExists: boolean; unlocked: boolean; setupPending: boolean; storageReady: boolean }
type AccountView = {
  id: string
  issuer: string
  account: string
  kind: 'totp' | 'hotp'
  code: string
  algorithm: string
  digits: number
  period: number
  remainingSeconds: number
  counter: string
  favorite: boolean
  customName: string
  icon: string
  sortOrder: number
  groupId: string
  tags: string[]
}
type GroupView = { id: string; name: string; icon: string; sortOrder: number; accountCount: number }
type AccountActions = {
  onOrganize: (account: AccountView) => void
  onFavorite: (account: AccountView) => void
  onDelete: (account: AccountView) => void
  onAdvance: (account: AccountView) => void
  onCopy: (code: string) => void
  onEdit: (account: AccountView) => void
  onReorder: (draggedId: string, targetId: string) => void
  onMove: (account: AccountView, direction: -1 | 1) => void
  onToggleSelect?: (accountId: string) => void
}
type AccountIcon = '' | 'globe' | 'mail' | 'shield' | 'cloud' | 'server' | 'code' | 'user' | 'phone' | 'wallet' | 'shopping-bag' | 'gamepad'
const accountIconOptions: { value: AccountIcon; label: string; icon: IconName | null }[] = [
  { value: '', label: 'Inicial', icon: null },
  { value: 'globe', label: 'Web', icon: 'globe' },
  { value: 'mail', label: 'Correo', icon: 'mail' },
  { value: 'shield', label: 'Seguridad', icon: 'shield' },
  { value: 'cloud', label: 'Nube', icon: 'cloud' },
  { value: 'server', label: 'Servidor', icon: 'server' },
  { value: 'code', label: 'Desarrollo', icon: 'code' },
  { value: 'user', label: 'Personal', icon: 'user' },
  { value: 'phone', label: 'Teléfono', icon: 'phone' },
  { value: 'wallet', label: 'Finanzas', icon: 'wallet' },
  { value: 'shopping-bag', label: 'Compras', icon: 'shoppingBag' },
  { value: 'gamepad', label: 'Juegos', icon: 'gamepad' },
]
const emptyVaultState: VaultState = { vaultExists: false, unlocked: false, setupPending: false, storageReady: false }

function App() {
  const [page, setPage] = useState<PageKey>('dashboard')
  const [dialog, setDialog] = useState<DialogKind>(null)
  const [vaultManagerFromDashboard, setVaultManagerFromDashboard] = useState(false)
  const [query, setQuery] = useState('')
  const [vaultStatus, setVaultStatus] = useState<VaultState>(emptyVaultState)
  const [activeVaultName, setActiveVaultName] = useState<string | null>(null)
  const [vaultStatusLoaded, setVaultStatusLoaded] = useState(false)
  const [accounts, setAccounts] = useState<AccountView[]>([])
  const [selectedAccountIds, setSelectedAccountIds] = useState<string[]>([])
  const [qrExportOpen, setQrExportOpen] = useState(false)
  const [bulkOrganizationOpen, setBulkOrganizationOpen] = useState(false)
  const [groups, setGroups] = useState<GroupView[]>([])
  const [selectedGroupId, setSelectedGroupId] = useState('all')
  const [selectedTag, setSelectedTag] = useState('')
  const [groupDialog, setGroupDialog] = useState<GroupView | null | undefined>(undefined)
  const [organizingAccount, setOrganizingAccount] = useState<AccountView | null>(null)
  const [editingAccount, setEditingAccount] = useState<AccountView | null>(null)
  const [accountsError, setAccountsError] = useState('')
  const [copyNotice, setCopyNotice] = useState('')
  const meta = pageMeta[page]

  const refreshActiveVault = useCallback(async () => {
    try {
      const catalog = (await VaultService.ListVaults()) ?? []
      const active = catalog.find((vault) => vault.active)
      setActiveVaultName(active?.name ?? null)
    } catch (reason) {
      console.error('No se pudo consultar la bóveda activa:', reason)
      setActiveVaultName(null)
    }
  }, [])

  const refreshVaultStatus = useCallback(async () => {
    try {
      const status = await VaultService.GetStatus()
      if (status === null) throw new Error('VaultService.GetStatus devolvió un estado nulo.')
      setVaultStatus({
        vaultExists: Boolean(status.vaultExists),
        unlocked: Boolean(status.unlocked),
        setupPending: Boolean(status.setupPending),
        storageReady: Boolean(status.storageReady),
      })
    } catch (error) {
      console.error('No se pudo consultar el estado de la bóveda:', error)
      setVaultStatus(emptyVaultState)
      setAccounts([])
    } finally {
      setVaultStatusLoaded(true)
    }
  }, [])

  const refreshAccounts = useCallback(async () => {
    if (!vaultStatus.unlocked) {
      setAccounts([])
      setAccountsError('')
      return
    }
    try {
      const result = await VaultService.ListAccounts()
      setAccounts(Array.isArray(result) ? result as AccountView[] : [])
      setAccountsError('')
    } catch (error) {
      console.error('No se pudieron cargar los autenticadores:', error)
      setAccountsError(error instanceof Error ? error.message : 'No se pudieron cargar los autenticadores.')
      setAccounts([])
    }
  }, [vaultStatus.unlocked])

  const refreshGroups = useCallback(async () => {
    if (!vaultStatus.unlocked) {
      setGroups([])
      setSelectedGroupId('all')
      return
    }
    try {
      const result = await VaultService.ListGroups()
      setGroups(Array.isArray(result) ? result as GroupView[] : [])
    } catch (error) {
      console.error('No se pudieron cargar los grupos:', error)
      setAccountsError(error instanceof Error ? error.message : 'No se pudieron cargar los grupos.')
    }
  }, [vaultStatus.unlocked])

  useEffect(() => { void refreshVaultStatus() }, [refreshVaultStatus])
  useEffect(() => { void refreshActiveVault() }, [refreshActiveVault])
  useEffect(() => { void refreshGroups() }, [refreshGroups])
  useEffect(() => {
    if (!vaultStatus.unlocked) {
      setSelectedAccountIds([])
      setBulkOrganizationOpen(false)
      setQrExportOpen(false)
    }
  }, [vaultStatus.unlocked])

  // Refresh session state from Go so an automatic/native lock also clears
  // account codes from the rendered React view.
  useEffect(() => {
    const timer = window.setInterval(() => { void refreshVaultStatus() }, 1000)
    return () => window.clearInterval(timer)
  }, [refreshVaultStatus])

  // TOTP values are refreshed once per second. Only display-safe account views
  // are sent to React; the seed values stay in the Go service and encrypted vault.
  useEffect(() => {
    if (!vaultStatus.unlocked) {
      setAccounts([])
      return
    }
    void refreshAccounts()
    const timer = window.setInterval(() => { void refreshAccounts() }, 1000)
    return () => window.clearInterval(timer)
  }, [vaultStatus.unlocked, refreshAccounts])

  const filteredAccounts = useMemo(() => {
    const term = query.trim().toLocaleLowerCase()
    const filtered = accounts.filter((item) => {
      const matchesText = !term || `${item.customName} ${item.issuer} ${item.account} ${item.tags.join(' ')}`.toLocaleLowerCase().includes(term)
      const matchesGroup = selectedGroupId === 'all' || (selectedGroupId === 'unassigned' ? !item.groupId : item.groupId === selectedGroupId)
      const matchesTag = !selectedTag || item.tags.some(tag => tag.toLocaleLowerCase() === selectedTag.toLocaleLowerCase())
      return matchesText && matchesGroup && matchesTag
    })
    return [...filtered].sort((a, b) => a.sortOrder - b.sortOrder)
  }, [accounts, query, selectedGroupId, selectedTag])

  const openAddAccount = () => setDialog(vaultStatus.unlocked ? 'add' : 'vault')
  const openImportAccounts = () => setDialog(vaultStatus.unlocked ? 'import' : 'vault')
  const openQRImport = () => setDialog(vaultStatus.unlocked ? 'qr' : 'vault')
  const openQRExport = () => {
    if (!vaultStatus.unlocked || selectedAccountIds.length === 0) return
    setQrExportOpen(true)
  }

  const openPrimaryAction = () => {
    if (page === 'backups') setDialog('backup')
    else if (page === 'vault' || page === 'security') setDialog('vault')
    else openAddAccount()
  }

  const onAccountSaved = async () => {
    setDialog(null)
    await Promise.all([refreshAccounts(), refreshGroups()])
  }

  const copyCode = async (code: string) => {
    try {
      await SecurityService.CopyOTPCode(code)
      setCopyNotice('Código copiado. Se limpiará automáticamente.')
      window.setTimeout(() => setCopyNotice(''), 2200)
    } catch (error) {
      console.error('No se pudo copiar el código:', error)
      setCopyNotice(error instanceof Error ? error.message : 'No se pudo copiar el código.')
      window.setTimeout(() => setCopyNotice(''), 3000)
    }
  }

  const changeFavorite = async (account: AccountView) => {
    try {
      await VaultService.SetAccountFavorite(account.id, !account.favorite)
      await refreshAccounts()
    } catch (error) {
      setAccountsError(error instanceof Error ? error.message : 'No se pudo actualizar el favorito.')
    }
  }

  const reorderAccounts = async (draggedId: string, targetId: string) => {
    if (!draggedId || !targetId || draggedId === targetId) return
    const ordered = [...accounts].sort((a, b) => a.sortOrder - b.sortOrder)
    const from = ordered.findIndex((item) => item.id === draggedId)
    const to = ordered.findIndex((item) => item.id === targetId)
    if (from < 0 || to < 0 || from === to) return
    const [moved] = ordered.splice(from, 1)
    ordered.splice(to, 0, moved)
    try {
      await VaultService.SetAccountOrder(ordered.map((item) => item.id))
      await refreshAccounts()
    } catch (error) {
      setAccountsError(error instanceof Error ? error.message : 'No se pudo guardar el nuevo orden.')
    }
  }

  const editAccount = (account: AccountView) => setEditingAccount(account)

  const moveAccount = (account: AccountView, direction: -1 | 1) => {
    const ordered = [...accounts].sort((a, b) => a.sortOrder - b.sortOrder)
    const index = ordered.findIndex((item) => item.id === account.id)
    const target = ordered[index + direction]
    if (index < 0 || !target) return
    void reorderAccounts(account.id, target.id)
  }

  const onAppearanceSaved = async () => {
    setEditingAccount(null)
    await refreshAccounts()
  }

  const onOrganizationSaved = async () => {
    setOrganizingAccount(null)
    await Promise.all([refreshAccounts(), refreshGroups()])
  }

  const saveGroup = async (group: GroupView | null, name: string, icon: string) => {
    if (group?.id) await VaultService.UpdateGroup(group.id, name, icon)
    else await VaultService.CreateGroup(name, icon)
    setGroupDialog(undefined)
    await refreshGroups()
  }

  const deleteGroup = async (group: GroupView) => {
    const confirmed = window.confirm(`¿Eliminar el grupo «${group.name}»? Las cuentas se conservarán y quedarán sin grupo.`)
    if (!confirmed) return
    try {
      await VaultService.DeleteGroup(group.id)
      if (selectedGroupId === group.id) setSelectedGroupId('all')
      await Promise.all([refreshGroups(), refreshAccounts()])
    } catch (error) {
      setAccountsError(error instanceof Error ? error.message : 'No se pudo eliminar el grupo.')
    }
  }

  const deleteAccount = async (account: AccountView) => {
    const label = account.issuer ? `${account.issuer} — ${account.account}` : account.account
    if (!window.confirm(`¿Eliminar el autenticador ${label}? Esta operación no se puede deshacer.`)) return
    try {
      await VaultService.DeleteAccount(account.id)
      setSelectedAccountIds(current => current.filter(id => id !== account.id))
      await refreshAccounts()
    } catch (error) {
      setAccountsError(error instanceof Error ? error.message : 'No se pudo eliminar el autenticador.')
    }
  }

  const toggleAccountSelection = (accountId: string) => {
    setSelectedAccountIds(current => current.includes(accountId)
      ? current.filter(id => id !== accountId)
      : [...current, accountId])
  }

  const selectVisibleAccounts = (visibleIds: string[]) => {
    if (visibleIds.length === 0) return
    const visible = new Set(visibleIds)
    setSelectedAccountIds(current => {
      const allVisibleSelected = visibleIds.every(id => current.includes(id))
      return allVisibleSelected
        ? current.filter(id => !visible.has(id))
        : [...new Set([...current, ...visibleIds])]
    })
  }

  const setSelectedFavorites = async (favorite: boolean) => {
    const ids = [...selectedAccountIds]
    if (ids.length === 0) return
    try {
      await VaultService.SetAccountsFavorite(ids, favorite)
      setSelectedAccountIds([])
      await refreshAccounts()
    } catch (error) {
      setAccountsError(error instanceof Error ? error.message : 'No se pudieron actualizar los favoritos seleccionados.')
    }
  }

  const deleteSelectedAccounts = async () => {
    const ids = [...selectedAccountIds]
    if (ids.length === 0) return
    if (!window.confirm(`¿Eliminar ${ids.length} autenticadores seleccionados? Esta operación no se puede deshacer.`)) return
    try {
      await VaultService.DeleteAccounts(ids)
      setSelectedAccountIds([])
      await Promise.all([refreshAccounts(), refreshGroups()])
    } catch (error) {
      setAccountsError(error instanceof Error ? error.message : 'No se pudieron eliminar los autenticadores seleccionados.')
    }
  }

  const saveBulkOrganization = async (groupId: string, tags: string[]) => {
    const ids = [...selectedAccountIds]
    if (ids.length === 0) throw new Error('No hay autenticadores seleccionados.')
    await VaultService.UpdateAccountsOrganization(ids, groupId, tags)
    setBulkOrganizationOpen(false)
    setSelectedAccountIds([])
    await Promise.all([refreshAccounts(), refreshGroups()])
  }

  const advanceHOTP = async (account: AccountView) => {
    try {
      await VaultService.AdvanceHOTP(account.id)
      await refreshAccounts()
    } catch (error) {
      setAccountsError(error instanceof Error ? error.message : 'No se pudo avanzar el contador HOTP.')
    }
  }

  const primaryLabel = page === 'backups' ? 'Crear copia' : page === 'vault' || page === 'security' ? 'Configurar bóveda' : 'Añadir cuenta'
  const accountActions: AccountActions = { onOrganize: setOrganizingAccount, onFavorite: changeFavorite, onDelete: deleteAccount, onAdvance: advanceHOTP, onCopy: copyCode, onEdit: editAccount, onReorder: reorderAccounts, onMove: moveAccount, onToggleSelect: toggleAccountSelection }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand-lockup">
          <div className="brand-symbol"><img className="brand-logo" src="/GEN2FA-icon-1024.png" alt="" draggable={false}/></div>
          <div className="brand-copy"><span className="brand-name">GEN<span>2FA</span></span><span className="brand-caption">AUTHENTICATOR DESKTOP</span></div>
        </div>

        <div className="workspace-switcher">
          <div className="workspace-icon"><Icon name="monitor" size={16}/></div>
          <div className="workspace-copy"><strong>Este dispositivo</strong><span>Almacenamiento local</span></div>
          <Icon name="chevron" size={15}/>
        </div>

        <nav className="side-nav" aria-label="Navegación principal">
          {navigation.map((group) => (
            <div className="nav-group" key={group.label}>
              <div className="nav-label">{group.label}</div>
              {group.items.map((item) => (
                <button key={item.id} className={`nav-item ${page === item.id ? 'active' : ''}`} onClick={() => setPage(item.id)}>
                  <Icon name={item.icon} size={18}/><span>{item.label}</span>
                  {item.id === 'authenticators' && <span className="nav-count">{accounts.length}</span>}
                </button>
              ))}
            </div>
          ))}
        </nav>

        <div className="sidebar-bottom">
          <div className="local-card">
            <div className="local-card-icon"><Icon name="cloud" size={17}/></div>
            <div><strong>Solo en tu equipo</strong><span>Sin sincronización en nube</span></div>
            <span className="status-dot"/>
          </div>
          <div className="profile-row">
            <div className="profile-avatar">G</div>
            <div className="profile-copy"><strong>GEN2FA</strong><span>Núcleo OTP · 0.11.0</span></div>
            <button className="icon-button subtle" aria-label="Configuración" onClick={() => setPage('settings')}><Icon name="more" size={18}/></button>
          </div>
        </div>
      </aside>

      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb"><span>GEN2FA</span><span className="breadcrumb-slash">/</span><strong>{meta.title}</strong></div>
          <div className="topbar-actions">
            <div className="offline-indicator"><span className="status-dot"/> <span>Modo local</span></div>
            <div title={activeVaultName ? `Bóveda activa: ${activeVaultName}` : 'Sin bóveda activa'} style={{ display: 'flex', alignItems: 'center', gap: 8, padding: '6px 10px', border: '1px solid var(--border-color, #333)', borderRadius: 9, maxWidth: 250, minWidth: 0 }}>
              <Icon name="shieldCheck" size={17}/>
              <div style={{ display: 'flex', flexDirection: 'column', minWidth: 0, lineHeight: 1.25 }}>
                <strong style={{ fontSize: 12, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{activeVaultName ?? 'Sin bóveda activa'}</strong>
                <span style={{ fontSize: 10, opacity: 0.7 }}>{vaultStatus.setupPending ? 'Creación pendiente' : vaultStatus.unlocked ? 'Desbloqueada' : vaultStatus.vaultExists ? 'Bloqueada' : 'Sin configurar'}</span>
              </div>
            </div>
            <div className="topbar-divider"/>
            <button className="icon-button notification-button" aria-label="Abrir controles de bóveda" onClick={() => setDialog('vault')}><Icon name={vaultStatus.unlocked ? 'lock' : 'shieldCheck'} size={18}/><i/></button>
            <div className="top-avatar">G</div>
          </div>
        </header>

        <div className="page-content">
          <div className="page-heading">
            <div><div className="eyebrow">{meta.eyebrow}</div><h1>{meta.title}</h1><p>{meta.subtitle}</p></div>
            <div className="heading-actions">
              {(page === 'dashboard' || page === 'authenticators') && <><button className="button button-secondary" onClick={openImportAccounts}><Icon name="scan" size={16}/> Importar URI</button><button className="button button-secondary" onClick={openQRImport}><Icon name="upload" size={16}/> Importar QR</button></>}
              {page !== 'backups' && <button className="button button-primary" onClick={openPrimaryAction}><Icon name="plus" size={17}/>{primaryLabel}</button>}
            </div>
          </div>

          {page === 'dashboard' && <Dashboard vaultStatus={vaultStatus} vaultStatusLoaded={vaultStatusLoaded} accounts={accounts} accountsError={accountsError} onAdd={openAddAccount} onImport={openImportAccounts} onVault={() => setDialog('vault')} onOpenSecurity={() => setPage('security')} onManageVaults={() => { setVaultManagerFromDashboard(true); setDialog('vault') }} accountActions={accountActions}/>}
          {page === 'authenticators' && <Authenticators query={query} setQuery={setQuery} accounts={filteredAccounts} allAccounts={accounts} groups={groups} selectedGroupId={selectedGroupId} onSelectGroup={(value) => { setSelectedGroupId(value); setSelectedTag('') }} selectedTag={selectedTag} onSelectTag={setSelectedTag} availableTags={[...new Set(accounts.flatMap(account => account.tags))].sort((a, b) => a.localeCompare(b))} onCreateGroup={() => setGroupDialog(null)} onEditGroup={(group) => setGroupDialog(group)} onDeleteGroup={(group) => void deleteGroup(group)} accountsError={accountsError} onAdd={openAddAccount} onImport={openImportAccounts} accountActions={accountActions} selectedAccountIds={selectedAccountIds} onSelectVisibleAccounts={selectVisibleAccounts} onClearSelection={() => setSelectedAccountIds([])} onBulkOrganize={() => setBulkOrganizationOpen(true)} onBulkFavorite={(favorite) => void setSelectedFavorites(favorite)} onBulkDelete={() => void deleteSelectedAccounts()} onBulkExport={openQRExport}/>}
          {page === 'security' && <SecurityCenter vaultUnlocked={vaultStatus.unlocked} onChangePassword={() => setDialog('password')}/>}
          {page === 'backups' && <BackupCenter />}
          {page !== 'dashboard' && page !== 'authenticators' && page !== 'security' && page !== 'backups' && <FeaturePage page={page} onAction={() => setDialog('vault')}/>}

          <footer className="app-footer"><span>GEN2FA <b>0.11.0</b></span><span><i/> Aplicación de escritorio local</span><span>Hecho para mantener tus códigos bajo tu control.</span></footer>
        </div>
      </main>

      {copyNotice && <div className="copy-toast" role="status">{copyNotice}</div>}
      {dialog === 'vault' && <VaultDialog
        status={vaultStatus}
        statusLoaded={vaultStatusLoaded}
        onRefresh={refreshVaultStatus}
        startAtManager={vaultManagerFromDashboard}
        onVaultCatalogChanged={refreshActiveVault}
        onClose={() => { setVaultManagerFromDashboard(false); setDialog(null) }}
      />}
      {(dialog === 'add' || dialog === 'import') && vaultStatus.unlocked && <AccountDialog kind={dialog} onClose={() => setDialog(null)} onSaved={onAccountSaved}/>}
      {dialog === 'qr' && vaultStatus.unlocked && <QRImportDialog onClose={() => setDialog(null)} onImported={onAccountSaved}/>}
      {qrExportOpen && vaultStatus.unlocked && selectedAccountIds.length > 0 && <QRExportDialog accounts={accounts.filter(account => selectedAccountIds.includes(account.id))} onClose={() => setQrExportOpen(false)}/> }
      {dialog === 'backup' && <Dialog kind="backup" onClose={() => setDialog(null)}/>}
      {dialog === 'password' && <PasswordChangeDialog onClose={() => setDialog(null)}/> }
      {editingAccount && vaultStatus.unlocked && <AccountAppearanceDialog account={editingAccount} onClose={() => setEditingAccount(null)} onSaved={onAppearanceSaved}/> }
      {organizingAccount && vaultStatus.unlocked && <AccountOrganizationDialog account={organizingAccount} groups={groups} onClose={() => setOrganizingAccount(null)} onSaved={onOrganizationSaved}/> }
      {groupDialog !== undefined && vaultStatus.unlocked && <GroupDialog group={groupDialog} onClose={() => setGroupDialog(undefined)} onSave={saveGroup}/> }
      {bulkOrganizationOpen && vaultStatus.unlocked && selectedAccountIds.length > 0 && <BulkOrganizationDialog count={selectedAccountIds.length} groups={groups} onClose={() => setBulkOrganizationOpen(false)} onSave={saveBulkOrganization}/>}
    </div>
  )
}

function Dashboard({ vaultStatus, vaultStatusLoaded, accounts, accountsError, onAdd, onImport, onVault, onOpenSecurity, onManageVaults, accountActions }: {
  vaultStatus: VaultState
  vaultStatusLoaded: boolean
  accounts: AccountView[]
  accountsError: string
  onAdd: () => void
  onImport: () => void
  onVault: () => void
  onOpenSecurity: () => void
  onManageVaults: () => void
  accountActions: AccountActions
}) {
  const [securitySettings, setSecuritySettings] = useState<SecuritySettingsState | null>(null)
  const [securitySettingsLoading, setSecuritySettingsLoading] = useState(true)
  const [securitySettingsError, setSecuritySettingsError] = useState('')

  useEffect(() => {
    let active = true

    SecurityService.GetSettings()
      .then((value) => {
        if (!active) return

        setSecuritySettings({
          autoLockMinutes: value.autoLockMinutes,
          clipboardClearSeconds: value.clipboardClearSeconds,
          lockOnFocusLost: value.lockOnFocusLost,
          idleDetectionAvailable: value.idleDetectionAvailable,
          warning: value.warning || '',
        })
      })
      .catch((reason) => {
        if (active) {
          setSecuritySettingsError(
            reason instanceof Error ? reason.message : 'No se pudieron consultar las preferencias de seguridad.'
          )
        }
      })
      .finally(() => {
        if (active) setSecuritySettingsLoading(false)
      })

    return () => { active = false }
  }, [])

  const settingsVerified = Boolean(
    !securitySettingsLoading &&
    securitySettings &&
    !securitySettingsError &&
    !securitySettings.warning
  )

  const storageStatus = !vaultStatusLoaded
    ? 'Consultando'
    : vaultStatus.storageReady ? 'Accesible' : 'No disponible'

  const storageDescription = !vaultStatusLoaded
    ? 'Comprobando el almacenamiento local.'
    : vaultStatus.storageReady
      ? 'El almacenamiento local de GEN2FA está accesible.'
      : 'No se pudo comprobar el acceso al almacenamiento local.'

  const storageTone: 'good' | 'warning' | 'neutral' =
    !vaultStatusLoaded ? 'neutral' : vaultStatus.storageReady ? 'good' : 'warning'

  const vaultSecurityStatus = !vaultStatusLoaded
    ? 'Consultando'
    : !vaultStatus.storageReady
      ? 'No verificada'
      : !vaultStatus.vaultExists
        ? 'No creada'
        : vaultStatus.unlocked ? 'Desbloqueada' : 'Bloqueada'

  const vaultSecurityDescription = !vaultStatusLoaded
    ? 'Consultando el archivo de la bóveda.'
    : !vaultStatus.storageReady
      ? 'No es posible comprobar el archivo de la bóveda.'
      : vaultStatus.vaultExists
        ? 'Archivo de bóveda detectado en el almacenamiento local.'
        : 'Todavía no existe una bóveda en este perfil.'

  const vaultTone: 'good' | 'warning' | 'neutral' =
    !vaultStatusLoaded ? 'neutral'
      : !vaultStatus.storageReady || !vaultStatus.vaultExists ? 'warning'
        : vaultStatus.unlocked ? 'good' : 'neutral'

  const autoLockStatus = securitySettingsLoading
    ? 'Consultando'
    : !settingsVerified
      ? 'No verificado'
      : !securitySettings!.idleDetectionAvailable
        ? 'No disponible'
        : securitySettings!.autoLockMinutes === 0
          ? 'Desactivado'
          : `Configurado · ${securitySettings!.autoLockMinutes} min`

  const autoLockDescription = securitySettingsLoading
    ? 'Consultando las preferencias guardadas.'
    : !settingsVerified
      ? 'No se pudieron confirmar las preferencias guardadas.'
      : !securitySettings!.idleDetectionAvailable
        ? 'El sistema no ofrece detección nativa de inactividad; este bloqueo no podrá ejecutarse.'
        : securitySettings!.autoLockMinutes === 0
          ? 'El bloqueo automático por inactividad está desactivado.'
          : `La bóveda está configurada para bloquearse tras ${securitySettings!.autoLockMinutes} minutos de inactividad detectada.`

  const autoLockTone: 'good' | 'warning' | 'neutral' =
    !settingsVerified ? 'warning'
      : !securitySettings!.idleDetectionAvailable ? 'warning'
        : securitySettings!.autoLockMinutes === 0 ? 'neutral' : 'good'

  const focusLockStatus = securitySettingsLoading
    ? 'Consultando'
    : !settingsVerified
      ? 'No verificado'
      : securitySettings!.lockOnFocusLost ? 'Activado' : 'Desactivado'

  const focusLockDescription = !settingsVerified
    ? 'No se pudo comprobar esta preferencia.'
    : securitySettings!.lockOnFocusLost
      ? 'Programa el bloqueo 60 segundos después de que GEN2FA pierda el foco.'
      : 'No se solicita el bloqueo al cambiar a otra ventana.'

  const focusLockTone: 'good' | 'warning' | 'neutral' =
    !settingsVerified ? 'warning'
      : securitySettings!.lockOnFocusLost ? 'good' : 'neutral'

  const clipboardStatus = securitySettingsLoading
    ? 'Consultando'
    : !settingsVerified
      ? 'No verificado'
      : `${securitySettings!.clipboardClearSeconds} s`

  const clipboardDescription = !settingsVerified
    ? 'No se pudo comprobar el tiempo de limpieza del portapapeles.'
    : `GEN2FA intenta retirar el código OTP copiado tras ${securitySettings!.clipboardClearSeconds} segundos, si el contenido sigue siendo el mismo.`

  const clipboardTone: 'good' | 'warning' | 'neutral' =
    !settingsVerified ? 'warning' : 'good'

  return <>
    <section className="welcome-panel">
      <div className="welcome-content">
        <div className="welcome-kicker"><span className="welcome-kicker-dot"/> TU SEGURIDAD, TU CONTROL</div>
        <h2>{accounts.length > 0 ? <>Tus códigos,<br/><span>siempre a mano.</span></> : <>Todo empieza con<br/><span>una bóveda segura.</span></>}</h2>
        <p>Genera tus códigos localmente, sin nube ni servicios externos. Tus semillas permanecen cifradas dentro de la bóveda.</p>
        <button className="button button-light" onClick={vaultStatus.unlocked ? onAdd : onVault}>{vaultStatus.unlocked ? 'Añadir autenticador' : 'Abrir mi bóveda'} <Icon name="arrowUpRight" size={16}/></button>
      </div>
      <div className="welcome-art" aria-hidden="true">
        <div className="art-orbit orbit-one"/><div className="art-orbit orbit-two"/><div className="art-glow"/>
        <div className="art-shield"><Icon name="shieldCheck" size={62} strokeWidth={1.35}/></div>
        <div className="art-chip chip-top"><Icon name="lock" size={14}/> LOCAL FIRST</div>
        <div className="art-chip chip-bottom"><span className="status-dot"/> PRIVACIDAD POR DISEÑO</div>
      </div>
      <div className="welcome-noise"/>
    </section>

    <section className="stats-grid" aria-label="Resumen de la bóveda">
      <StatCard label="Cuentas protegidas" value={String(accounts.length)} note={accounts.length === 1 ? '1 cuenta cifrada' : `${accounts.length} cuentas cifradas`} icon="key" tone="violet"/>
      <StatCard label="Códigos activos" value={String(accounts.filter(a => a.kind === 'totp').length)} note="Generados localmente" icon="clock" tone="blue"/>
      <StatCard label="Favoritos" value={String(accounts.filter(a => a.favorite).length)} note="Acceso prioritario" icon="star" tone="green"/>
      <StatCard label="Estado de la bóveda" value={vaultStatus.unlocked ? 'Desbloqueada' : vaultStatus.vaultExists ? 'Bloqueada' : 'Pendiente'} note={vaultStatus.unlocked ? 'Sesión local activa' : vaultStatus.vaultExists ? 'Protegida y cerrada' : 'Configuración inicial necesaria'} icon="shield" tone={vaultStatus.unlocked ? 'green' : vaultStatus.vaultExists ? 'blue' : 'amber'} compact/>
    </section>

    <div className="dashboard-grid">
      <section className="content-card accounts-card">
        <div className="card-heading"><div><h3>Tus autenticadores</h3><p>Acceso rápido a tus códigos de verificación.</p></div><button className="text-button" onClick={onAdd}>Añadir cuenta <Icon name="arrowUpRight" size={15}/></button></div>
        {accountsError && <div className="modal-error account-inline-error" role="alert">{accountsError}</div>}
        {accounts.length === 0 ? <div className="empty-accounts">
          <div className="empty-icon"><Icon name="key" size={25}/></div>
          <h4>{vaultStatus.unlocked ? 'Tu bóveda está lista para tus cuentas' : 'Desbloquea tu bóveda'}</h4>
          <p>{vaultStatus.unlocked ? 'Añade tu primera cuenta TOTP o HOTP. Las semillas se guardarán cifradas y los códigos se calcularán en tu equipo.' : 'Desbloquea la bóveda para acceder a tus autenticadores.'}</p>
          <div className="empty-actions"><button className="button button-primary" onClick={vaultStatus.unlocked ? onAdd : onVault}><Icon name="plus" size={16}/> {vaultStatus.unlocked ? 'Añadir cuenta' : 'Desbloquear bóveda'}</button>{vaultStatus.unlocked && <button className="button button-quiet" onClick={onImport}><Icon name="scan" size={16}/> Importar URI</button>}</div>
        </div> : <div className="dashboard-account-list">{accounts.slice(0, 3).map(account => <AccountCard key={account.id} account={account} compact {...accountActions}/>)}</div>}
      </section>

      <section className="content-card security-card security-check-card">
        <div className="card-heading">
          <div>
            <h3>Estado de seguridad</h3>
            <p>Controles comprobables de este dispositivo.</p>
          </div>
          <span className="security-card-label">ESTADO LOCAL</span>
        </div>

        <div className="security-check-list" aria-live="polite">
          <SecurityCheck
            icon="monitor"
            title="Almacenamiento local"
            description={storageDescription}
            status={storageStatus}
            tone={storageTone}
          />

          <SecurityCheck
            icon="shieldCheck"
            title="Bóveda"
            description={vaultSecurityDescription}
            status={vaultSecurityStatus}
            tone={vaultTone}
          />

          <SecurityCheck
            icon="clock"
            title="Bloqueo automático"
            description={autoLockDescription}
            status={autoLockStatus}
            tone={autoLockTone}
          />

          <SecurityCheck
            icon="lock"
            title="Bloqueo al perder el foco"
            description={focusLockDescription}
            status={focusLockStatus}
            tone={focusLockTone}
          />

          <SecurityCheck
            icon="copy"
            title="Limpieza del portapapeles"
            description={clipboardDescription}
            status={clipboardStatus}
            tone={clipboardTone}
          />
        </div>

        {securitySettingsError && (
          <div className="security-check-notice" role="alert">
            <Icon name="info" size={15}/>
            <span>No se pudieron consultar las preferencias: {securitySettingsError}</span>
          </div>
        )}

        {securitySettings?.warning && (
          <div className="security-check-notice" role="status">
            <Icon name="info" size={15}/>
            <span>{securitySettings.warning}</span>
          </div>
        )}

        <button className="security-link" onClick={onOpenSecurity}>
          Abrir centro de seguridad <Icon name="arrowUpRight" size={15}/>
        </button>
        <button className="security-link" onClick={onManageVaults}>
          Administrar bóvedas <Icon name="arrowUpRight" size={15}/>
        </button>
      </section>
    </div>

    <section className="privacy-strip"><div className="privacy-icon"><Icon name="shieldCheck" size={19}/></div><div><strong>Sin nube. Sin cuenta externa. Sin telemetría propia.</strong><span>Los secretos se conservan dentro del contenido cifrado. La interfaz recibe únicamente metadatos y códigos temporales para mostrarlos.</span></div><span className="privacy-tag">LOCAL FIRST</span></section>
  </>
}

function StatCard({ label, value, note, icon, tone, compact = false }: { label: string; value: string; note: string; icon: IconName; tone: string; compact?: boolean }) {
  return <div className="stat-card"><div className={`stat-icon ${tone}`}><Icon name={icon} size={18}/></div><div className="stat-label">{label}</div><div className={`stat-value ${compact ? 'small-value' : ''}`}>{value}</div><div className="stat-note">{note}</div></div>
}

function SecurityCheck({ icon, title, description, status, tone }: {
  icon: IconName
  title: string
  description: string
  status: string
  tone: 'good' | 'warning' | 'neutral'
}) {
  return (
    <div className="security-check">
      <div className="security-check-icon">
        <Icon name={icon} size={16}/>
      </div>
      <div className="security-check-copy">
        <strong>{title}</strong>
        <span>{description}</span>
      </div>
      <span className={`security-check-status ${tone}`}>{status}</span>
    </div>
  )
}

function Authenticators({ query, setQuery, accounts, allAccounts, groups, selectedGroupId, onSelectGroup, selectedTag, onSelectTag, availableTags, onCreateGroup, onEditGroup, onDeleteGroup, accountsError, onAdd, onImport, accountActions, selectedAccountIds, onSelectVisibleAccounts, onClearSelection, onBulkOrganize, onBulkFavorite, onBulkDelete, onBulkExport }: {
  query: string
  setQuery: (value: string) => void
  accounts: AccountView[]
  allAccounts: AccountView[]
  groups: GroupView[]
  selectedGroupId: string
  onSelectGroup: (value: string) => void
  selectedTag: string
  onSelectTag: (value: string) => void
  availableTags: string[]
  onCreateGroup: () => void
  onEditGroup: (group: GroupView) => void
  onDeleteGroup: (group: GroupView) => void
  accountsError: string
  onAdd: () => void
  onImport: () => void
  accountActions: AccountActions
  selectedAccountIds: string[]
  onSelectVisibleAccounts: (ids: string[]) => void
  onClearSelection: () => void
  onBulkOrganize: () => void
  onBulkFavorite: (favorite: boolean) => void
  onBulkDelete: () => void
  onBulkExport: () => void
}) {
  const visibleSelected = accounts.length > 0 && accounts.every(account => selectedAccountIds.includes(account.id))
  return <section className="content-card authenticator-page-card">
    <div className="group-manager-heading"><div><strong>Organización</strong><span>Agrupa tus cuentas y filtra por etiquetas.</span></div><button className="button button-secondary group-create-button" onClick={onCreateGroup}><Icon name="plus" size={15}/> Nuevo grupo</button></div>
    <div className="group-filter-row">
      <button className={`group-filter-chip ${selectedGroupId === 'all' ? 'active' : ''}`} onClick={() => onSelectGroup('all')}><Icon name="grid" size={14}/> Todas <span>{allAccounts.length}</span></button>
      <button className={`group-filter-chip ${selectedGroupId === 'unassigned' ? 'active' : ''}`} onClick={() => onSelectGroup('unassigned')}><Icon name="folder" size={14}/> Sin grupo <span>{allAccounts.filter(item => !item.groupId).length}</span></button>
      {groups.map(group => <div className={`group-filter-wrap ${selectedGroupId === group.id ? 'active' : ''}`} key={group.id}>
        <button className={`group-filter-chip ${selectedGroupId === group.id ? 'active' : ''}`} onClick={() => onSelectGroup(group.id)}><Icon name={(group.icon === 'shopping-bag' ? 'shoppingBag' : group.icon || 'folder') as IconName} size={14}/> {group.name} <span>{group.accountCount}</span></button>
        <button className="group-mini-action" onClick={() => onEditGroup(group)} title={`Editar ${group.name}`} aria-label={`Editar ${group.name}`}><Icon name="edit" size={13}/></button>
        <button className="group-mini-action danger-action" onClick={() => onDeleteGroup(group)} title={`Eliminar ${group.name}`} aria-label={`Eliminar ${group.name}`}><Icon name="trash" size={13}/></button>
      </div>)}
    </div>
    {availableTags.length > 0 && <div className="tag-filter-row"><span>ETIQUETAS</span><button className={`tag-filter-chip ${selectedTag === '' ? 'active' : ''}`} onClick={() => onSelectTag('')}>Todas</button>{availableTags.map(tag => <button key={tag} className={`tag-filter-chip ${selectedTag === tag ? 'active' : ''}`} onClick={() => onSelectTag(selectedTag === tag ? '' : tag)}><Icon name="tag" size={11}/>{tag}</button>)}</div>}
    <div className="toolbar-row"><div className="search-box"><Icon name="search" size={17}/><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Buscar por servicio, cuenta o etiqueta..." aria-label="Buscar autenticadores"/><kbd>Ctrl K</kbd></div><div className="filter-label">{accounts.length} CUENTAS · ORDEN MANUAL</div></div>
    <div className="bulk-selection-toolbar">
      <button type="button" className="bulk-select-visible" onClick={() => onSelectVisibleAccounts(accounts.map(account => account.id))} disabled={accounts.length === 0}>{visibleSelected ? 'Quitar selección visible' : 'Seleccionar visibles'}</button>
      {selectedAccountIds.length > 0 && <>
        <span className="bulk-selection-count">{selectedAccountIds.length} seleccionadas</span>
        <button type="button" className="bulk-action" onClick={onBulkExport}><Icon name="download" size={14}/> Exportar QR</button>
        <button type="button" className="bulk-action" onClick={onBulkOrganize}><Icon name="folder" size={14}/> Grupo y etiquetas</button>
        <button type="button" className="bulk-action" onClick={() => onBulkFavorite(true)}><Icon name="star" size={14}/> Favoritos</button>
        <button type="button" className="bulk-action" onClick={() => onBulkFavorite(false)}>Quitar favoritos</button>
        <button type="button" className="bulk-action bulk-action-danger" onClick={onBulkDelete}><Icon name="trash" size={14}/> Eliminar</button>
        <button type="button" className="bulk-clear-action" onClick={onClearSelection}>Cancelar</button>
      </>}
    </div>
    {accountsError && <div className="modal-error account-inline-error" role="alert">{accountsError}</div>}
    {accounts.length === 0 ? <div className="empty-accounts page-empty"><div className="empty-icon"><Icon name="key" size={25}/></div><h4>{query ? 'No hay coincidencias' : 'No hay autenticadores todavía'}</h4><p>{query ? 'Prueba con otro nombre de servicio o cuenta.' : 'Añade una cuenta manualmente o importa un enlace otpauth://. Los códigos se calcularán localmente.'}</p><div className="empty-actions"><button className="button button-primary" onClick={onAdd}><Icon name="plus" size={16}/> Añadir cuenta</button><button className="button button-quiet" onClick={onImport}><Icon name="scan" size={16}/> Importar URI</button></div></div> : <div className="account-grid">{accounts.map(account => <AccountCard key={account.id} account={account} {...accountActions} reorderable selectable selected={selectedAccountIds.includes(account.id)}/>)}</div>}
  </section>
}

function AccountCard({ account, onOrganize, onFavorite, onDelete, onAdvance, onCopy, onEdit, onReorder, onMove, onToggleSelect, compact = false, reorderable = false, selectable = false, selected = false }: {
  account: AccountView
  onOrganize: (account: AccountView) => void
  onFavorite: (account: AccountView) => void
  onDelete: (account: AccountView) => void
  onAdvance: (account: AccountView) => void
  onCopy: (code: string) => void
  onEdit: (account: AccountView) => void
  onReorder: (draggedId: string, targetId: string) => void
  onMove: (account: AccountView, direction: -1 | 1) => void
  onToggleSelect?: (accountId: string) => void
  compact?: boolean
  reorderable?: boolean
  selectable?: boolean
  selected?: boolean
}) {
  const progress = account.kind === 'totp' && account.period > 0 ? Math.max(0, Math.min(100, account.remainingSeconds / account.period * 100)) : 100
  const displayName = account.customName.trim() || account.issuer || account.account
  const subtitle = account.customName ? `${account.issuer ? `${account.issuer} · ` : ''}${account.account}` : account.account
  const iconName: IconName = account.icon === 'shopping-bag' ? 'shoppingBag' : (account.icon as IconName)
  return <article
    className={`account-card ${compact ? 'compact' : ''} ${reorderable ? 'account-card-reorderable' : ''} ${selected ? 'account-card-selected' : ''}`}
    draggable={reorderable}
    onDragStart={reorderable ? (event) => { event.dataTransfer.setData('text/plain', account.id); event.dataTransfer.effectAllowed = 'move' } : undefined}
    onDragOver={reorderable ? (event) => { event.preventDefault(); event.dataTransfer.dropEffect = 'move' } : undefined}
    onDrop={reorderable ? (event) => { event.preventDefault(); onReorder(event.dataTransfer.getData('text/plain'), account.id) } : undefined}
  >
    <div className="account-card-top">
      {selectable && <label className="account-select-check" title="Seleccionar autenticador"><input type="checkbox" checked={selected} onChange={() => onToggleSelect?.(account.id)} aria-label={`Seleccionar ${displayName}`}/></label>}
      <div className="account-service-mark">{account.icon ? <Icon name={iconName} size={19}/> : (account.issuer || account.account).trim().slice(0, 1).toUpperCase()}</div>
      <div className="account-identity"><strong>{displayName}</strong><span>{subtitle}</span>{account.tags.length > 0 && <div className="account-tag-list">{account.tags.map(tag => <span key={tag}><Icon name="tag" size={10}/>{tag}</span>)}</div>}</div>
      {reorderable && <span className="account-drag-indicator" title="Arrastra esta tarjeta para reorganizarla"><Icon name="grip" size={15}/></span>}
      <button className="account-icon-action" onClick={() => onOrganize(account)} title="Asignar grupo y etiquetas" aria-label="Asignar grupo y etiquetas"><Icon name="folder" size={15}/></button>
      <button className="account-icon-action" onClick={() => onEdit(account)} title="Editar nombre e icono" aria-label="Editar nombre e icono"><Icon name="edit" size={15}/></button>
      <button className={`account-icon-action ${account.favorite ? 'is-favorite' : ''}`} onClick={() => onFavorite(account)} title={account.favorite ? 'Quitar de favoritos' : 'Añadir a favoritos'} aria-label={account.favorite ? 'Quitar de favoritos' : 'Añadir a favoritos'}><Icon name="star" size={16}/></button>
      <button className="account-icon-action danger-action" onClick={() => onDelete(account)} title="Eliminar cuenta" aria-label="Eliminar cuenta"><Icon name="trash" size={16}/></button>
    </div>
    <div className="account-code-row"><div className="account-code">{account.code}</div><button className="button button-secondary account-copy-button" onClick={() => onCopy(account.code)}><Icon name="copy" size={15}/> Copiar</button></div>
    <div className="account-card-bottom"><span>{account.kind.toUpperCase()} · {account.algorithm} · {account.digits} DÍGITOS</span>{account.kind === 'totp' ? <span><Icon name="clock" size={13}/> {account.remainingSeconds}s</span> : <span>Contador {account.counter}</span>}</div>
    {account.kind === 'totp' ? <div className="otp-progress"><span style={{ width: `${progress}%` }}/></div> : <button className="hotp-advance" onClick={() => onAdvance(account)}>Código utilizado · avanzar contador</button>}
    {reorderable && <div className="account-reorder-actions"><span>Posición manual</span><div><button className="account-icon-action" onClick={() => onMove(account, -1)} title="Mover hacia arriba" aria-label="Mover hacia arriba"><Icon name="arrowUp" size={15}/></button><button className="account-icon-action" onClick={() => onMove(account, 1)} title="Mover hacia abajo" aria-label="Mover hacia abajo"><Icon name="arrowDown" size={15}/></button></div></div>}
  </article>
}

function AccountDialog({ kind, onClose, onSaved }: { kind: 'add' | 'import'; onClose: () => void; onSaved: () => void | Promise<void> }) {
  const [otpKind, setOtpKind] = useState<'totp' | 'hotp'>('totp')
  const [issuer, setIssuer] = useState('')
  const [accountName, setAccountName] = useState('')
  const [secret, setSecret] = useState('')
  const [algorithm, setAlgorithm] = useState('SHA1')
  const [digits, setDigits] = useState('6')
  const [period, setPeriod] = useState('30')
  const [counter, setCounter] = useState('0')
  const [uri, setUri] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError('')
    setBusy(true)
    try {
      if (kind === 'import') {
        await VaultService.ImportOTPAuthURI(uri.trim())
      } else {
        await VaultService.AddAccount(otpKind, issuer, accountName, secret, algorithm, Number(digits), Number(period), counter)
      }
      setSecret('')
      setUri('')
      setAccountName('')
      await onSaved()
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo guardar el autenticador.')
    } finally {
      setBusy(false)
    }
  }

  const close = () => {
    if (busy) return
    setSecret('')
    setUri('')
    onClose()
  }

  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) close() }}>
    <section className="modal-card vault-modal account-modal" role="dialog" aria-modal="true" aria-labelledby="account-dialog-title">
      <button className="modal-close icon-button" onClick={close} aria-label="Cerrar" disabled={busy}><Icon name="x" size={19}/></button>
      <div className="modal-icon"><Icon name={kind === 'add' ? 'key' : 'scan'} size={25}/></div>
      <div className="feature-kicker">{kind === 'add' ? 'NUEVO AUTENTICADOR' : 'IMPORTAR AUTENTICADOR'}</div>
      <h2 id="account-dialog-title">{kind === 'add' ? 'Añadir una cuenta' : 'Importar enlace otpauth://'}</h2>
      <p className="modal-body">{kind === 'add' ? 'Introduce los datos proporcionados por el servicio que estás protegiendo.' : 'Pega el URI otpauth:// completo. Se analizará en Go y la semilla solo se guardará dentro de la bóveda cifrada.'}</p>
      <form className="vault-form" onSubmit={submit}>
        {kind === 'add' ? <>
          <label className="vault-label" htmlFor="otp-kind">Tipo de autenticador</label>
          <select id="otp-kind" className="vault-input" value={otpKind} onChange={(event) => setOtpKind(event.target.value as 'totp' | 'hotp')}>
            <option value="totp">TOTP · basado en tiempo</option>
            <option value="hotp">HOTP · basado en contador</option>
          </select>
          <label className="vault-label" htmlFor="otp-issuer">Servicio / emisor</label>
          <input id="otp-issuer" className="vault-input" value={issuer} onChange={(event) => setIssuer(event.target.value)} maxLength={128} placeholder="Ej. GitHub" autoComplete="off" />
          <label className="vault-label" htmlFor="otp-account">Nombre de cuenta</label>
          <input id="otp-account" className="vault-input" value={accountName} onChange={(event) => setAccountName(event.target.value)} maxLength={128} placeholder="usuario@ejemplo.com" autoComplete="off" required />
          <label className="vault-label" htmlFor="otp-secret">Semilla secreta (Base32)</label>
          <input id="otp-secret" className="vault-input recovery-input" type="password" value={secret} onChange={(event) => setSecret(event.target.value)} autoComplete="off" spellCheck={false} required />
          <span className="vault-hint">La semilla se procesa en el backend Go y se guarda cifrada. El formulario la mantiene temporalmente en memoria mientras se envía.</span>
          <div className="account-form-grid">
            <div><label className="vault-label" htmlFor="otp-algorithm">Algoritmo</label><select id="otp-algorithm" className="vault-input" value={algorithm} onChange={(event) => setAlgorithm(event.target.value)}><option>SHA1</option><option>SHA256</option><option>SHA512</option></select></div>
            <div><label className="vault-label" htmlFor="otp-digits">Dígitos</label><select id="otp-digits" className="vault-input" value={digits} onChange={(event) => setDigits(event.target.value)}><option value="6">6</option><option value="8">8</option></select></div>
          </div>
          {otpKind === 'totp' ? <><label className="vault-label" htmlFor="otp-period">Intervalo (segundos)</label><select id="otp-period" className="vault-input" value={period} onChange={(event) => setPeriod(event.target.value)}><option value="30">30 segundos</option><option value="60">60 segundos</option><option value="90">90 segundos</option></select></> : <><label className="vault-label" htmlFor="otp-counter">Contador inicial</label><input id="otp-counter" className="vault-input" type="number" min="0" step="1" value={counter} onChange={(event) => setCounter(event.target.value)} required/></>}
        </> : <>
          <label className="vault-label" htmlFor="otp-uri">URI de autenticación</label>
          <textarea id="otp-uri" className="vault-input account-uri-input" value={uri} onChange={(event) => setUri(event.target.value)} spellCheck={false} autoComplete="off" placeholder="otpauth://totp/Servicio:usuario?secret=..." required />
          <span className="vault-hint">El URI contiene la semilla en texto claro. No lo compartas ni lo pegues en chats o registros.</span>
        </>}
        {error && <div className="modal-error" role="alert">{error}</div>}
        <div className="modal-notice"><Icon name="shieldCheck" size={17}/><span>GEN2FA no persiste esta semilla en el almacenamiento web ni la devuelve desde Go después de guardarla. El formulario la mantiene transitoriamente en memoria mientras se envía.</span></div>
        <div className="modal-actions"><button type="button" className="button button-secondary" onClick={close} disabled={busy}>Cancelar</button><button type="submit" className="button button-primary" disabled={busy || (kind === 'add' ? !secret.trim() || !accountName.trim() : !uri.trim())}>{busy ? 'Guardando...' : kind === 'add' ? 'Guardar en bóveda' : 'Importar cuenta'}</button></div>
      </form>
    </section>
  </div>
}




function AccountAppearanceDialog({ account, onClose, onSaved }: { account: AccountView; onClose: () => void; onSaved: () => void | Promise<void> }) {
  const [customName, setCustomName] = useState(account.customName || '')
  const [icon, setIcon] = useState<AccountIcon>((account.icon || '') as AccountIcon)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError('')
    setBusy(true)
    try {
      await VaultService.UpdateAccountAppearance(account.id, customName.trim(), icon)
      await onSaved()
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo actualizar el autenticador.')
    } finally {
      setBusy(false)
    }
  }

  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget && !busy) onClose() }}>
    <section className="modal-card vault-modal account-modal appearance-modal" role="dialog" aria-modal="true" aria-labelledby="appearance-dialog-title">
      <button className="modal-close icon-button" onClick={onClose} aria-label="Cerrar" disabled={busy}><Icon name="x" size={19}/></button>
      <div className="modal-icon"><Icon name="edit" size={24}/></div>
      <div className="feature-kicker">PERSONALIZAR AUTENTICADOR</div>
      <h2 id="appearance-dialog-title">Nombre e icono</h2>
      <p className="modal-body">Distingue esta cuenta sin modificar su emisor, usuario ni semilla original.</p>
      <form className="vault-form" onSubmit={submit}>
        <label className="vault-label" htmlFor="account-custom-name">Nombre personalizado</label>
        <input id="account-custom-name" className="vault-input" value={customName} onChange={(event) => setCustomName(event.target.value)} maxLength={128} placeholder={account.issuer || account.account} autoComplete="off" />
        <span className="vault-hint">Déjalo vacío para volver a mostrar el nombre del servicio original.</span>
        <label className="vault-label">Selecciona un icono</label>
        <div className="appearance-icon-grid">
          {accountIconOptions.map((option) => <button key={option.value || 'default'} type="button" className={`appearance-icon-option ${icon === option.value ? 'selected' : ''}`} onClick={() => setIcon(option.value)} aria-pressed={icon === option.value}>
            <span>{option.icon ? <Icon name={option.icon} size={19}/> : <span className="appearance-initial">{(account.issuer || account.account).trim().slice(0, 1).toUpperCase()}</span>}</span><small>{option.label}</small>
          </button>)}
        </div>
        {error && <div className="modal-error" role="alert">{error}</div>}
        <div className="modal-actions"><button type="button" className="button button-secondary" onClick={onClose} disabled={busy}>Cancelar</button><button type="submit" className="button button-primary" disabled={busy}>{busy ? 'Guardando...' : 'Guardar cambios'}</button></div>
      </form>
    </section>
  </div>
}


function GroupDialog({ group, onClose, onSave }: { group: GroupView | null; onClose: () => void; onSave: (group: GroupView | null, name: string, icon: string) => Promise<void> }) {
  const [name, setName] = useState(group?.name || '')
  const [icon, setIcon] = useState<AccountIcon>((group?.icon || '') as AccountIcon)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try { await onSave(group, name.trim(), icon) }
    catch (reason) { setError(reason instanceof Error ? reason.message : 'No se pudo guardar el grupo.') }
    finally { setBusy(false) }
  }
  return <div className="modal-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget && !busy) onClose() }}>
    <section className="modal-card vault-modal account-modal" role="dialog" aria-modal="true" aria-labelledby="group-dialog-title">
      <button className="modal-close icon-button" onClick={onClose} aria-label="Cerrar" disabled={busy}><Icon name="x" size={19}/></button>
      <div className="modal-icon"><Icon name="folder" size={24}/></div>
      <div className="feature-kicker">ORGANIZACIÓN PERSONAL</div>
      <h2 id="group-dialog-title">{group ? 'Editar grupo' : 'Crear grupo'}</h2>
      <p className="modal-body">Los grupos y su asignación se guardan dentro de la bóveda cifrada.</p>
      <form className="vault-form" onSubmit={submit}>
        <label className="vault-label" htmlFor="group-name">Nombre del grupo</label>
        <input id="group-name" className="vault-input" value={name} onChange={event => setName(event.target.value)} maxLength={48} required autoComplete="off" placeholder="Ej. Trabajo, Personal, Servidores"/>
        <label className="vault-label">Icono del grupo</label>
        <div className="appearance-icon-grid">
          {accountIconOptions.map(option => <button key={option.value || 'default'} type="button" className={`appearance-icon-option ${icon === option.value ? 'selected' : ''}`} onClick={() => setIcon(option.value)} aria-pressed={icon === option.value}>
            <span>{option.icon ? <Icon name={option.icon} size={19}/> : <Icon name="folder" size={19}/>}</span><small>{option.label}</small>
          </button>)}
        </div>
        {error && <div className="modal-error" role="alert">{error}</div>}
        <div className="modal-actions"><button type="button" className="button button-secondary" onClick={onClose} disabled={busy}>Cancelar</button><button type="submit" className="button button-primary" disabled={busy || !name.trim()}>{busy ? 'Guardando…' : 'Guardar grupo'}</button></div>
      </form>
    </section>
  </div>
}

function AccountOrganizationDialog({ account, groups, onClose, onSaved }: { account: AccountView; groups: GroupView[]; onClose: () => void; onSaved: () => void | Promise<void> }) {
  const [groupId, setGroupId] = useState(account.groupId || '')
  const [tagsText, setTagsText] = useState(account.tags.join(', '))
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const tags = tagsText.split(',').map(tag => tag.trim()).filter(Boolean)
      await VaultService.UpdateAccountOrganization(account.id, groupId, tags)
      await onSaved()
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo actualizar la organización de la cuenta.')
    } finally { setBusy(false) }
  }
  return <div className="modal-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget && !busy) onClose() }}>
    <section className="modal-card vault-modal account-modal" role="dialog" aria-modal="true" aria-labelledby="account-organization-title">
      <button className="modal-close icon-button" onClick={onClose} aria-label="Cerrar" disabled={busy}><Icon name="x" size={19}/></button>
      <div className="modal-icon"><Icon name="folder" size={24}/></div>
      <div className="feature-kicker">ORGANIZAR AUTENTICADOR</div>
      <h2 id="account-organization-title">Grupo y etiquetas</h2>
      <p className="modal-body">{account.customName || account.issuer || account.account}</p>
      <form className="vault-form" onSubmit={submit}>
        <label className="vault-label" htmlFor="account-group">Grupo</label>
        <select id="account-group" className="vault-input" value={groupId} onChange={event => setGroupId(event.target.value)}>
          <option value="">Sin grupo</option>
          {groups.map(group => <option key={group.id} value={group.id}>{group.name}</option>)}
        </select>
        <label className="vault-label" htmlFor="account-tags">Etiquetas</label>
        <input id="account-tags" className="vault-input" value={tagsText} onChange={event => setTagsText(event.target.value)} maxLength={800} autoComplete="off" placeholder="Ej. producción, crítico, personal"/>
        <span className="vault-hint">Separa las etiquetas con comas. Máximo 16 etiquetas de 48 caracteres cada una. No repitas etiquetas.</span>
        {error && <div className="modal-error" role="alert">{error}</div>}
        <div className="modal-actions"><button type="button" className="button button-secondary" onClick={onClose} disabled={busy}>Cancelar</button><button type="submit" className="button button-primary" disabled={busy}>{busy ? 'Guardando…' : 'Guardar organización'}</button></div>
      </form>
    </section>
  </div>
}

function BulkOrganizationDialog({ count, groups, onClose, onSave }: { count: number; groups: GroupView[]; onClose: () => void; onSave: (groupId: string, tags: string[]) => Promise<void> }) {
  const [groupId, setGroupId] = useState('')
  const [tagsText, setTagsText] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      const tags = tagsText.split(',').map(tag => tag.trim()).filter(Boolean)
      await onSave(groupId, tags)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo organizar la selección.')
    } finally {
      setBusy(false)
    }
  }
  return <div className="modal-backdrop" role="presentation" onMouseDown={event => { if (event.target === event.currentTarget && !busy) onClose() }}>
    <section className="modal-card vault-modal account-modal" role="dialog" aria-modal="true" aria-labelledby="bulk-organization-title">
      <button className="modal-close icon-button" onClick={onClose} aria-label="Cerrar" disabled={busy}><Icon name="x" size={19}/></button>
      <div className="modal-icon"><Icon name="folder" size={24}/></div>
      <div className="feature-kicker">ORGANIZACIÓN MÚLTIPLE</div>
      <h2 id="bulk-organization-title">Organizar {count} cuentas</h2>
      <p className="modal-body">La operación se guardará en una sola transacción cifrada. El grupo y las etiquetas elegidas reemplazarán la organización actual de las cuentas seleccionadas.</p>
      <form className="vault-form" onSubmit={submit}>
        <label className="vault-label" htmlFor="bulk-account-group">Grupo de destino</label>
        <select id="bulk-account-group" className="vault-input" value={groupId} onChange={event => setGroupId(event.target.value)}>
          <option value="">Sin grupo</option>
          {groups.map(group => <option key={group.id} value={group.id}>{group.name}</option>)}
        </select>
        <label className="vault-label" htmlFor="bulk-account-tags">Etiquetas comunes</label>
        <input id="bulk-account-tags" className="vault-input" value={tagsText} onChange={event => setTagsText(event.target.value)} maxLength={800} autoComplete="off" placeholder="Ej. producción, crítico, personal"/>
        <span className="vault-hint">Separa con comas. Máximo 16 etiquetas de 48 caracteres cada una. Si lo dejas vacío, se eliminarán las etiquetas anteriores.</span>
        {error && <div className="modal-error" role="alert">{error}</div>}
        <div className="modal-actions"><button type="button" className="button button-secondary" onClick={onClose} disabled={busy}>Cancelar</button><button type="submit" className="button button-primary" disabled={busy}>{busy ? 'Guardando…' : 'Aplicar a todas'}</button></div>
      </form>
    </section>
  </div>
}

type SecuritySettingsState = {
  autoLockMinutes: number
  clipboardClearSeconds: number
  lockOnFocusLost: boolean
  idleDetectionAvailable: boolean
  warning: string
}

function SecurityCenter({ vaultUnlocked, onChangePassword }: {
  vaultUnlocked: boolean
  onChangePassword: () => void
}) {
  const [settings, setSettings] = useState<SecuritySettingsState>({
    autoLockMinutes: 5,
    clipboardClearSeconds: 30,
    lockOnFocusLost: false,
    idleDetectionAvailable: true,
    warning: '',
  })
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  useEffect(() => {
    let active = true
    SecurityService.GetSettings()
      .then((value) => {
        if (!active) return
        setSettings({
          autoLockMinutes: value.autoLockMinutes,
          clipboardClearSeconds: value.clipboardClearSeconds,
          lockOnFocusLost: value.lockOnFocusLost,
          idleDetectionAvailable: value.idleDetectionAvailable,
          warning: value.warning || '',
        })
      })
      .catch((reason) => {
        if (active) setError(reason instanceof Error ? reason.message : 'No se pudieron cargar las preferencias de seguridad.')
      })
      .finally(() => { if (active) setLoading(false) })
    return () => { active = false }
  }, [])

  const updateSettings = async (patch: Partial<SecuritySettingsState>) => {
    const next = { ...settings, ...patch }
    setSaving(true)
    setError('')
    setNotice('')
    try {
      await SecurityService.UpdateSettings(next)
      setSettings(next)
      setNotice('Preferencias guardadas correctamente.')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudieron guardar las preferencias.')
    } finally {
      setSaving(false)
    }
  }

  return <section className="security-center">
    <div className="security-center-intro content-card">
      <div className="feature-icon"><Icon name="shieldCheck" size={30}/></div>
      <div className="feature-kicker">CENTRO DE SEGURIDAD · GEN2FA 0.11.0</div>
      <h2>Tu bóveda, bajo control.</h2>
      <p>Configura cómo se bloquea la sesión y cuánto tiempo permanece un código OTP en el portapapeles. Las preferencias no contienen semillas ni contraseñas.</p>
      <div className="security-session-status">
        <span className={`status-dot ${vaultUnlocked ? '' : 'status-dot-muted'}`}/>
        <strong>{vaultUnlocked ? 'Bóveda desbloqueada' : 'Bóveda bloqueada'}</strong>
        <span>{vaultUnlocked ? 'Sesión activa en este dispositivo' : 'Desbloquea la bóveda para cambiar su contraseña'}</span>
      </div>
    </div>

    <div className="security-settings-grid">
      <section className="content-card security-setting-card">
        <div className="security-setting-heading">
          <div className="stat-icon blue"><Icon name="clock" size={19}/></div>
          <div><h3>Bloqueo automático</h3><p>Bloquea la bóveda cuando no detecta actividad en la sesión de Windows.</p></div>
        </div>
        <label className="vault-label" htmlFor="security-autolock">Tiempo de inactividad</label>
        <select id="security-autolock" className="vault-input" value={settings.autoLockMinutes} disabled={loading || saving || !settings.idleDetectionAvailable} onChange={(event) => void updateSettings({ autoLockMinutes: Number(event.target.value) })}>
          <option value={0}>Desactivado</option>
          <option value={1}>1 minuto</option>
          <option value={3}>3 minutos</option>
          <option value={5}>5 minutos</option>
          <option value={10}>10 minutos</option>
          <option value={15}>15 minutos</option>
          <option value={30}>30 minutos</option>
        </select>
        <span className="vault-hint">Predeterminado: 5 minutos. La detección utiliza la última entrada de la sesión actual de Windows, incluso si estás trabajando en otra aplicación.</span>
        {!settings.idleDetectionAvailable && <div className="modal-error">La detección nativa de inactividad no está disponible en este sistema.</div>}
      </section>

      <section className="content-card security-setting-card">
        <div className="security-setting-heading">
          <div className="stat-icon violet"><Icon name="copy" size={19}/></div>
          <div><h3>Limpieza del portapapeles</h3><p>Retira el código copiado si todavía pertenece a GEN2FA.</p></div>
        </div>
        <label className="vault-label" htmlFor="security-clipboard">Borrar código después de</label>
        <select id="security-clipboard" className="vault-input" value={settings.clipboardClearSeconds} disabled={loading || saving} onChange={(event) => void updateSettings({ clipboardClearSeconds: Number(event.target.value) })}>
          <option value={10}>10 segundos</option>
          <option value={20}>20 segundos</option>
          <option value={30}>30 segundos</option>
          <option value={45}>45 segundos</option>
          <option value={60}>60 segundos</option>
        </select>
        <span className="vault-hint">Solo se limpia si el contenido sigue siendo el mismo código y la secuencia del portapapeles no ha cambiado.</span>
      </section>

      <section className="content-card security-setting-card security-setting-wide">
        <div className="security-setting-heading">
          <div className="stat-icon green"><Icon name="lock" size={19}/></div>
          <div><h3>Bloqueo al perder el foco</h3><p>Protección adicional cuando cambias a otra ventana.</p></div>
        </div>
        <label className="security-toggle-row">
          <span><strong>Bloquear después de perder el foco</strong><small>La bóveda se bloqueará tras 60 segundos fuera de GEN2FA. Desactivado de forma predeterminada para facilitar copiar y pegar códigos.</small></span>
          <input type="checkbox" checked={settings.lockOnFocusLost} disabled={loading || saving} onChange={(event) => void updateSettings({ lockOnFocusLost: event.target.checked })}/>
        </label>
      </section>
    </div>

    <section className="content-card security-password-card">
      <div className="security-setting-heading">
        <div className="stat-icon amber"><Icon name="key" size={19}/></div>
        <div><h3>Contraseña maestra</h3><p>Cambia la contraseña sin recrear la bóveda ni invalidar tu clave de recuperación.</p></div>
      </div>
      <button className="button button-secondary" disabled={!vaultUnlocked || loading} onClick={onChangePassword}>Cambiar contraseña maestra <Icon name="arrowUpRight" size={15}/></button>
    </section>

    {settings.warning && <div className="modal-error" role="status">{settings.warning}</div>}
    {error && <div className="modal-error" role="alert">{error}</div>}
    {notice && <div className="security-save-notice" role="status"><Icon name="check" size={15}/>{notice}</div>}
    {saving && <div className="vault-hint">Guardando preferencias…</div>}
  </section>
}

function PasswordChangeDialog({ onClose }: { onClose: () => void }) {
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [success, setSuccess] = useState(false)

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError('')
    if (newPassword.length < 12) {
      setError('La nueva contraseña debe tener al menos 12 caracteres.')
      return
    }
    if (newPassword !== confirmPassword) {
      setError('La nueva contraseña y su confirmación no coinciden.')
      return
    }
    if (currentPassword === newPassword) {
      setError('La nueva contraseña debe ser diferente de la actual.')
      return
    }
    setBusy(true)
    try {
      await VaultService.ChangeMasterPassword(currentPassword, newPassword)
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
      setSuccess(true)
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo cambiar la contraseña maestra.')
    } finally {
      setBusy(false)
    }
  }

  const close = () => {
    setCurrentPassword('')
    setNewPassword('')
    setConfirmPassword('')
    onClose()
  }

  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget && !busy) close() }}>
    <section className="modal-card vault-modal" role="dialog" aria-modal="true" aria-labelledby="password-change-title">
      <button className="modal-close icon-button" onClick={close} aria-label="Cerrar" disabled={busy}><Icon name="x" size={19}/></button>
      <div className="modal-icon"><Icon name="key" size={25}/></div>
      <div className="feature-kicker">CENTRO DE SEGURIDAD</div>
      {success ? <>
        <h2 id="password-change-title">Contraseña actualizada</h2>
        <p className="modal-body">La nueva contraseña ya protege la misma clave de datos. Tus cuentas y códigos no se han modificado.</p>
        <div className="modal-notice"><Icon name="shieldCheck" size={17}/><span>Tu clave de recuperación original sigue siendo válida. Consérvala en un lugar seguro.</span></div>
        <div className="modal-actions"><button className="button button-primary" onClick={close}>Cerrar</button></div>
      </> : <>
        <h2 id="password-change-title">Cambiar contraseña maestra</h2>
        <p className="modal-body">La bóveda debe estar desbloqueada. La contraseña nueva debe tener al menos 12 caracteres.</p>
        <form className="vault-form" onSubmit={submit}>
          <label className="vault-label" htmlFor="current-master-password">Contraseña actual</label>
          <input id="current-master-password" className="vault-input" type="password" autoComplete="current-password" value={currentPassword} onChange={(event) => setCurrentPassword(event.target.value)} maxLength={1024} required/>
          <label className="vault-label" htmlFor="new-master-password">Nueva contraseña</label>
          <input id="new-master-password" className="vault-input" type="password" autoComplete="new-password" value={newPassword} onChange={(event) => setNewPassword(event.target.value)} minLength={12} maxLength={1024} required/>
          <label className="vault-label" htmlFor="confirm-new-master-password">Confirmar nueva contraseña</label>
          <input id="confirm-new-master-password" className="vault-input" type="password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} minLength={12} maxLength={1024} required/>
          {error && <div className="modal-error" role="alert">{error}</div>}
          <div className="modal-notice"><Icon name="info" size={17}/><span>La clave de recuperación no cambia. No la pierdas: sigue siendo una vía independiente para abrir la bóveda.</span></div>
          <div className="modal-actions"><button type="button" className="button button-secondary" onClick={close} disabled={busy}>Cancelar</button><button type="submit" className="button button-primary" disabled={busy || !currentPassword || !newPassword || !confirmPassword}>{busy ? 'Actualizando…' : 'Cambiar contraseña'}</button></div>
        </form>
      </>}
    </section>
  </div>
}


function FeaturePage({ page, onAction }: { page: Exclude<PageKey, 'dashboard' | 'authenticators'>; onAction: () => void }) {
  const details: Record<PageKey, { icon: IconName; title: string; body: string; bullets: string[]; action: string }> = {
    vault: { icon: 'vault', title: 'Gestiona tu bóveda cifrada', body: 'Crea la bóveda local con contraseña maestra y una clave de recuperación independiente. Puedes guardar cuentas TOTP/HOTP dentro del contenido cifrado de la bóveda.', bullets: ['Cifrado autenticado AES-256-GCM', 'Derivación de contraseña Argon2id', 'Recuperación independiente y almacenamiento local'], action: 'Abrir configuración de bóveda' },
    backups: { icon: 'archive', title: 'Las copias seguras vienen después de la bóveda', body: 'Primero definiremos un formato de respaldo cifrado, verificable y compatible con futuras versiones.', bullets: ['Exportación cifrada', 'Validación antes de restaurar', 'Protección contra sobrescritura accidental'], action: 'Revisar requisitos' },
    security: { icon: 'shieldCheck', title: 'La seguridad se construye antes de guardar datos', body: 'Esta sección reunirá el estado de protección, bloqueo, recuperación y controles locales de la aplicación.', bullets: ['Contraseña maestra y recuperación', 'Bloqueo por inactividad', 'Protección del portapapeles y registros'], action: 'Revisar preparación' },
    settings: { icon: 'settings', title: 'Preferencias de la aplicación', body: 'Aquí estarán los ajustes visuales y operativos de GEN2FA. En esta versión inicial todavía no hay preferencias persistentes.', bullets: ['Apariencia y densidad visual', 'Comportamiento al iniciar Windows', 'Atajos y tiempo de bloqueo'], action: 'Ver estado de seguridad' },
    dashboard: { icon: 'grid', title: '', body: '', bullets: [], action: '' },
    authenticators: { icon: 'key', title: '', body: '', bullets: [], action: '' },
  }
  const item = details[page]
  return <section className="feature-layout"><div className="feature-main content-card"><div className="feature-icon"><Icon name={item.icon} size={30}/></div><div className="feature-kicker">EN DESARROLLO CONTROLADO</div><h2>{item.title}</h2><p>{item.body}</p><div className="feature-bullets">{item.bullets.map((bullet) => <div key={bullet}><span><Icon name="check" size={13}/></span>{bullet}</div>)}</div><button className="button button-primary" onClick={onAction}>{item.action}<Icon name="arrowUpRight" size={16}/></button></div><aside className="feature-aside content-card"><div className="aside-icon"><Icon name="info" size={19}/></div><h3>Una decisión consciente</h3><p>Las semillas permanecen cifradas dentro de la bóveda; el backend Go realiza las operaciones sensibles y la interfaz solo recibe los datos necesarios para mostrarlos.</p><div className="aside-divider"/><div className="aside-meta"><span>Estado del módulo</span><strong><i/> Preparación</strong></div></aside></section>
}

type VaultStep = 'loading' | 'create' | 'pending' | 'recovery' | 'unlock' | 'recoveryUnlock' | 'unlocked' | 'manage'

function VaultDialog({ status, statusLoaded, onRefresh, onClose, startAtManager, onVaultCatalogChanged }: {
  status: VaultState
  statusLoaded: boolean
  onRefresh: () => Promise<void>
  onClose: () => void
  startAtManager: boolean
  onVaultCatalogChanged: () => Promise<void>
}) {
  const initialStep: VaultStep = startAtManager ? 'manage' : !statusLoaded ? 'loading' : status.unlocked ? 'unlocked' : status.setupPending ? 'pending' : status.vaultExists ? 'unlock' : 'create'
  const [step, setStep] = useState<VaultStep>(initialStep)
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [recoveryCode, setRecoveryCode] = useState('')
  const [savedConfirmed, setSavedConfirmed] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [vaults, setVaults] = useState<NonNullable<Awaited<ReturnType<typeof VaultService.ListVaults>>>>([])
  const [vaultCatalogState, setVaultCatalogState] = useState<'loading' | 'ready' | 'error'>(startAtManager ? 'loading' : 'ready')
  const [vaultCatalogError, setVaultCatalogError] = useState('')
  const [newVaultName, setNewVaultName] = useState('')
  const [renamingVaultID, setRenamingVaultID] = useState('')
  const [renamingVaultName, setRenamingVaultName] = useState('')
  const [selectedVaultIDs, setSelectedVaultIDs] = useState<string[]>([])
  const [deleteConfirmOpen, setDeleteConfirmOpen] = useState(false)
  const [deleteConfirmText, setDeleteConfirmText] = useState('')

  const readyVaultIDs = vaults
    .filter((vault) => vault.status === 'ready')
    .map((vault) => vault.id)

  const selectedReadyVaultIDs = selectedVaultIDs.filter((id) =>
    readyVaultIDs.includes(id)
  )

  const allReadyVaultsSelected =
    readyVaultIDs.length > 0 &&
    readyVaultIDs.every((id) => selectedReadyVaultIDs.includes(id))

  const reloadVaultCatalog = async () => {
    setVaultCatalogState('loading')
    setVaultCatalogError('')

    try {
      const latestVaults = (await VaultService.ListVaults()) ?? []
      const latestReadyIDs = latestVaults
        .filter((vault) => vault.status === 'ready')
        .map((vault) => vault.id)

      setVaults(latestVaults)
      setSelectedVaultIDs((current) => current.filter((id) => latestReadyIDs.includes(id)))
      setVaultCatalogState('ready')
      return true
    } catch (reason) {
      const message = reason instanceof Error
        ? reason.message
        : 'No se pudo consultar el catálogo de bóvedas.'

      setVaultCatalogError(message)
      setVaultCatalogState('error')
      return false
    }
  }

  const retryVaultCatalog = async () => {
    if (busy) return

    setBusy(true)
    try {
      await reloadVaultCatalog()
      await onRefresh()
      await onVaultCatalogChanged()
    } finally {
      setBusy(false)
    }
  }

  useEffect(() => {
    if (step === 'manage') return
    if (!statusLoaded) return

    if (status.unlocked) {
      setStep('unlocked')
      return
    }

    if (status.setupPending) {
      setStep((current) => current === 'recovery' ? current : 'pending')
      return
    }

    if (status.vaultExists) {
      setStep((current) => current === 'loading' || current === 'pending' ? 'unlock' : current)
      return
    }

    setStep((current) => current === 'loading' || current === 'pending' || current === 'unlock' ? 'create' : current)
  }, [step, statusLoaded, status.unlocked, status.vaultExists, status.setupPending])
  const close = async () => {
    if (busy) return

    const refreshPendingStatus = step === 'recovery' || step === 'pending'

    setPassword('')
    setConfirmPassword('')
    setRecoveryCode('')
    setError('')

    // Closing the dialog must never discard a durable pending creation.
    if (refreshPendingStatus) await onRefresh()
    onClose()
  }

  const resumePendingSetup = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError('')
    setBusy(true)

    try {
      const code = await VaultService.ResumePendingSetup(password)
      setRecoveryCode(code)
      setSavedConfirmed(false)
      setStep('recovery')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo reanudar la configuración pendiente.')
    } finally {
      setPassword('')
      setBusy(false)
    }
  }

  const cancelPendingSetup = async () => {
    if (busy) return

    setError('')
    setBusy(true)

    try {
      await VaultService.CancelPendingSetup()
      await onVaultCatalogChanged()
      setPassword('')
      setConfirmPassword('')
      setRecoveryCode('')
      setSavedConfirmed(false)
      await onRefresh()
      const refreshedStatus = await VaultService.GetStatus()
      if (refreshedStatus === null) {
        throw new Error('No se pudo consultar el estado actualizado de la bóveda.')
      }
      setStep(refreshedStatus.vaultExists ? 'unlock' : 'create')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo cancelar la configuracion pendiente.')
    } finally {
      setBusy(false)
    }
  }
  const createVault = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError('')
    if (password.length < 12) { setError('La contraseña debe tener al menos 12 caracteres.'); return }
    if (password !== confirmPassword) { setError('Las contraseñas no coinciden.'); return }
    setBusy(true)
    try {
      const code = await VaultService.CreateVault(password)
      setPassword('')
      setConfirmPassword('')
      setRecoveryCode(code)
      setSavedConfirmed(false)
      setStep('recovery')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo preparar la bóveda.')
    } finally { setPassword(''); setConfirmPassword(''); setBusy(false) }
  }

  const confirmRecovery = async () => {
    if (!savedConfirmed) return
    setError('')
    setBusy(true)
    try {
      await VaultService.ConfirmRecoverySaved()
      setRecoveryCode('')
      await onRefresh()
      await onVaultCatalogChanged()
      setStep('unlock')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo guardar la bóveda.')
    } finally { setBusy(false) }
  }

  const unlockWithPassword = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError('')
    setBusy(true)
    try {
      await VaultService.UnlockWithPassword(password)
      setPassword('')
      await onRefresh()
      setStep('unlocked')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo desbloquear la bóveda.')
    } finally { setPassword(''); setBusy(false) }
  }

  const unlockWithRecovery = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    setError('')
    setBusy(true)
    try {
      await VaultService.UnlockWithRecoveryCode(recoveryCode)
      setRecoveryCode('')
      await onRefresh()
      setStep('unlocked')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo desbloquear la bóveda.')
    } finally { setRecoveryCode(''); setBusy(false) }
  }

  const lockVault = async () => {
    setError('')
    setBusy(true)
    try {
      await SecurityService.LockVault()
      await onRefresh()
      setStep('unlock')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo bloquear la bóveda.')
    } finally { setBusy(false) }
  }

  useEffect(() => {
    if (!startAtManager) return
    let active = true
    setBusy(true)
    setVaultCatalogState('loading')
    setVaultCatalogError('')

    VaultService.ListVaults()
      .then((items) => {
        if (!active) return
        setVaults(items ?? [])
        setVaultCatalogState('ready')
        setVaultCatalogError('')
      })
      .catch((reason: unknown) => {
        if (!active) return
        setVaultCatalogError(reason instanceof Error
          ? reason.message
          : 'No se pudo cargar el catálogo de bóvedas.')
        setVaultCatalogState('error')
      })
      .finally(() => {
        if (active) setBusy(false)
      })

    return () => { active = false }
  }, [startAtManager])
  const deleteSelectedVaults = async () => {
    if (busy || !status.storageReady || vaultCatalogState !== 'ready') return

    const ids = [...selectedReadyVaultIDs]
    if (ids.length === 0 || deleteConfirmText !== 'ELIMINAR') return

    setError('')
    setBusy(true)

    let deleteFailure = ''

    try {
      await VaultService.DeleteVaults(ids)
    } catch (reason) {
      deleteFailure = reason instanceof Error
        ? reason.message
        : 'No se pudieron eliminar las bóvedas seleccionadas.'
    }

    let catalogFailure = ''
    let remainingSelectedCount = ids.length
    let catalogLoaded = false

    try {
      const latestVaults = (await VaultService.ListVaults()) ?? []
      catalogLoaded = true
      setVaults(latestVaults)
      setVaultCatalogState('ready')
      setVaultCatalogError('')

      const remainingIDs = ids.filter((id) =>
        latestVaults.some((vault) => vault.id === id && vault.status === 'ready')
      )

      remainingSelectedCount = remainingIDs.length
      setSelectedVaultIDs(remainingIDs)
    } catch (reason) {
      catalogFailure = reason instanceof Error
        ? reason.message
        : 'No se pudo volver a consultar el catálogo.'
      setVaultCatalogError(catalogFailure)
      setVaultCatalogState('error')
    }

    let statusFailure = ''
    try {
      await onRefresh()
    } catch (reason) {
      statusFailure = reason instanceof Error
        ? reason.message
        : 'No se pudo actualizar el estado de la sesión.'
    }

    try {
      await onVaultCatalogChanged()
    } catch (reason) {
      const detail = reason instanceof Error ? reason.message : 'Error desconocido'
      catalogFailure = catalogFailure
        ? `${catalogFailure}; ${detail}`
        : detail
    }

    if (!deleteFailure || (catalogLoaded && remainingSelectedCount === 0)) {
      setSelectedVaultIDs([])
      setDeleteConfirmOpen(false)
      setDeleteConfirmText('')
      setRenamingVaultID('')
      setRenamingVaultName('')
      setPassword('')
      setConfirmPassword('')
      setRecoveryCode('')
      setSavedConfirmed(false)

      if (deleteFailure) {
        setError(`El backend devolvió un error, pero el catálogo confirma que las bóvedas seleccionadas ya no están registradas. Detalle: ${deleteFailure}`)
      } else if (catalogFailure || statusFailure) {
        const details = [catalogFailure, statusFailure].filter(Boolean).join(' ')
        setError(`Las bóvedas se eliminaron, pero hubo un problema al actualizar la vista. ${details}`)
      }
    } else {
      setDeleteConfirmText('')

      const details = [
        `No se pudo completar la eliminación: ${deleteFailure}`,
        catalogFailure ? `No se pudo actualizar el catálogo: ${catalogFailure}` : '',
        statusFailure ? `No se pudo actualizar la sesión: ${statusFailure}` : '',
        'La operación puede haber quedado registrada para recuperación. No cierres ni sustituyas manualmente los archivos de bóveda.'
      ].filter(Boolean)

      setError(details.join(' '))
    }

    setBusy(false)
  }

  const openVaultManager = async () => {
    setError('')
    setBusy(true)
    setStep('manage')

    try {
      setRenamingVaultID('')
      setSelectedVaultIDs([])
      setDeleteConfirmOpen(false)
      setDeleteConfirmText('')
      await reloadVaultCatalog()
    } finally {
      setBusy(false)
    }
  }

  const selectVault = async (id: string) => {
    if (busy || !status.storageReady || vaultCatalogState !== 'ready') return
    const wasActive = vaults.some((vault) => vault.id === id && vault.active)
    setError('')
    setBusy(true)
    try {
      await VaultService.SelectVault(id)
      setPassword('')
      await onRefresh()
      setVaults((await VaultService.ListVaults()) ?? [])
      await onVaultCatalogChanged()
      setStep(wasActive && status.unlocked ? 'unlocked' : 'unlock')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo cambiar de bóveda.')
    } finally {
      setBusy(false)
    }
  }

  const saveVaultRename = async (id: string) => {
    if (busy) return
    if (!renamingVaultName.trim()) {
      setError('Introduce un nombre para la bóveda.')
      return
    }
    setError('')
    setBusy(true)
    try {
      await VaultService.RenameVault(id, renamingVaultName.trim())
      setVaults((await VaultService.ListVaults()) ?? [])
      await onVaultCatalogChanged()
      setRenamingVaultID('')
      setRenamingVaultName('')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo renombrar la bóveda.')
    } finally {
      setBusy(false)
    }
  }

  const createNamedVault = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    if (deleteConfirmOpen) return
    if (!status.storageReady || vaultCatalogState !== 'ready') {
      setError('No se puede crear una bóveda mientras el almacenamiento o el catálogo no estén verificados.')
      return
    }
    setError('')

    if (!newVaultName.trim()) {
      setError('Introduce un nombre para la bóveda.')
      return
    }
    if (password.length < 12) {
      setError('La contraseña debe tener al menos 12 caracteres.')
      return
    }
    if (password !== confirmPassword) {
      setError('Las contraseñas no coinciden.')
      return
    }

    setBusy(true)
    try {
      if (status.unlocked) {
        await SecurityService.LockVault()
        await onRefresh()
      }

      const code = await VaultService.CreateVaultWithName(newVaultName.trim(), password)
      setRecoveryCode(code)
      setSavedConfirmed(false)
      setNewVaultName('')
      setStep('recovery')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'No se pudo crear la bóveda.')
    } finally {
      setPassword('')
      setConfirmPassword('')
      setBusy(false)
    }
  }
  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (!busy && event.target === event.currentTarget) void close() }}>
    <section className="modal-card vault-modal" role="dialog" aria-modal="true" aria-labelledby="vault-dialog-title">
      <button className="modal-close icon-button" onClick={() => void close()} aria-label="Cerrar" disabled={busy}><Icon name="x" size={19}/></button>
      <div className="vault-brand-lockup"><img className="vault-brand-logo" src="/GEN2FA-icon-1024.png" alt="GEN2FA" draggable={false}/><div className="vault-brand-copy"><span className="vault-brand-name"><strong>GEN</strong><span>2FA</span></span><span className="vault-brand-caption">SECURE AUTHENTICATOR</span></div></div>
      <div className="feature-kicker">BÓVEDA CIFRADA · GEN2FA 0.11.0</div>

      {step === 'manage' && <>
        <h2 id="vault-dialog-title">Administrar bóvedas</h2>
        <p className="modal-body">Cada bóveda mantiene sus autenticadores y credenciales de forma independiente.</p>
        {statusLoaded && !status.storageReady && <div className="modal-error" role="alert">
          No se puede verificar el almacenamiento local. No crees ni elimines bóvedas hasta recuperar el acceso.
          <button className="button button-secondary" type="button" onClick={() => void retryVaultCatalog()} disabled={busy}>
            Reintentar comprobación
          </button>
        </div>}

        {readyVaultIDs.length > 0 && <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 10, margin: '18px 0 10px' }}>
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={allReadyVaultsSelected}
              onChange={(event) => setSelectedVaultIDs(event.target.checked ? readyVaultIDs : [])}
              disabled={busy || deleteConfirmOpen || Boolean(renamingVaultID) || !status.storageReady || vaultCatalogState !== 'ready'}
              style={{ width: 18, height: 18, flex: '0 0 auto' }}
            />
            <span>Seleccionar todas las bóvedas listas ({readyVaultIDs.length})</span>
          </label>
          <button
            className="button button-secondary"
            type="button"
            onClick={() => {
              setError('')
              setDeleteConfirmText('')
              setDeleteConfirmOpen(true)
            }}
            disabled={busy || deleteConfirmOpen || Boolean(renamingVaultID) || !status.storageReady || vaultCatalogState !== 'ready' || selectedReadyVaultIDs.length === 0}
          >
            Eliminar seleccionadas ({selectedReadyVaultIDs.length})
          </button>
        </div>}

        <div style={{ display: 'grid', gap: 10, margin: '18px 0' }}>
          {vaultCatalogState === 'loading' && <p className="vault-hint">Consultando el catálogo de bóvedas...</p>}
          {vaultCatalogState === 'error' && <div className="modal-error" role="alert">
            No se pudo consultar el catálogo. No significa que esté vacío.
            <p>{vaultCatalogError}</p>
            <button className="button button-secondary" type="button" onClick={() => void retryVaultCatalog()} disabled={busy}>
              Reintentar consulta
            </button>
          </div>}
          {vaultCatalogState === 'ready' && vaults.length === 0 && <p className="vault-hint">No hay bóvedas registradas. Puedes crear una nueva.</p>}
          {vaultCatalogState === 'ready' && vaults.map((vault) => <div key={vault.id} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, padding: 12, border: '1px solid var(--border-color, #333)', borderRadius: 10 }}>
            {vault.status === 'ready' && <input
              type="checkbox"
              aria-label={`Seleccionar ${vault.name} para eliminar`}
              checked={selectedVaultIDs.includes(vault.id)}
              onChange={(event) => setSelectedVaultIDs((current) =>
                event.target.checked
                  ? [...new Set([...current, vault.id])]
                  : current.filter((id) => id !== vault.id)
              )}
              disabled={busy || deleteConfirmOpen || Boolean(renamingVaultID) || !status.storageReady || vaultCatalogState !== 'ready'}
              style={{ width: 18, height: 18, flex: '0 0 auto' }}
            />}
            <div style={{ minWidth: 0, flex: 1 }}>
              {renamingVaultID === vault.id ? <>
                <form onSubmit={(event) => { event.preventDefault(); void saveVaultRename(vault.id) }} style={{ display: 'flex', gap: 8 }}>
                  <input className="vault-input" value={renamingVaultName} onChange={(event) => setRenamingVaultName(event.target.value)} maxLength={48} autoFocus />
                  <button className="button button-primary" type="submit" disabled={busy}>Guardar</button>
                  <button className="button button-secondary" type="button" onClick={() => setRenamingVaultID('')} disabled={busy}>Cancelar</button>
                </form>
              </> : <>
                <strong>{vault.name}</strong>
                <div className="vault-hint">
                  {vault.active ? 'Bóveda activa' : 'Bóveda disponible'}
                  {' · '}
                  {vault.status === 'ready' ? 'Lista' : 'Creación pendiente'}
                  {' · '}
                  {vault.id === 'legacy' ? 'Heredada' : 'Independiente'}
                </div>
              </>}
            </div>
            {renamingVaultID !== vault.id && <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', justifyContent: 'flex-end' }}>
              {vault.status === 'ready' && !vault.active && <button className="button button-primary" onClick={() => void selectVault(vault.id)} disabled={busy || deleteConfirmOpen || !status.storageReady || vaultCatalogState !== 'ready'}>Seleccionar</button>}
              {vault.status === 'ready' && <button className="button button-secondary" onClick={() => { setRenamingVaultID(vault.id); setRenamingVaultName(vault.name); setError('') }} disabled={busy || deleteConfirmOpen || !status.storageReady || vaultCatalogState !== 'ready'}>Renombrar</button>}
            </div>}
          </div>)}
        </div>

        {deleteConfirmOpen && <div
          role="alertdialog"
          aria-modal="true"
          aria-labelledby="delete-vault-title"
          style={{ border: '1px solid #b42318', borderRadius: 10, padding: 14, margin: '16px 0' }}
        >
          <h3 id="delete-vault-title">Confirmar eliminación permanente</h3>
          <p className="modal-body">Se eliminarán permanentemente estas bóvedas y sus archivos cifrados:</p>
          <ul style={{ margin: '8px 0 14px', paddingLeft: 22 }}>
            {vaults.filter((vault) => selectedReadyVaultIDs.includes(vault.id)).map((vault) =>
              <li key={vault.id}>{vault.name}</li>
            )}
          </ul>
          <p className="vault-hint">
            La operación no se puede deshacer. Si eliminas la bóveda activa, GEN2FA
            cerrará la sesión y seleccionará otra disponible. Si eliminas todas,
            tendrás que crear una nueva bóveda.
          </p>
          <label className="vault-label" htmlFor="delete-vault-confirmation">
            Escribe exactamente ELIMINAR para continuar
          </label>
          <input
            id="delete-vault-confirmation"
            className="vault-input"
            type="text"
            autoComplete="off"
            maxLength={8}
            value={deleteConfirmText}
            onChange={(event) => setDeleteConfirmText(event.target.value)}
            disabled={busy}
          />
          {error && <div className="modal-error" role="alert">{error}</div>}
          <div className="modal-actions">
            <button
              className="button button-secondary"
              type="button"
              onClick={() => {
                setDeleteConfirmOpen(false)
                setDeleteConfirmText('')
                setError('')
              }}
              disabled={busy}
            >
              Cancelar
            </button>
            <button
              className="button button-primary"
              type="button"
              onClick={() => void deleteSelectedVaults()}
              disabled={busy || !status.storageReady || vaultCatalogState !== 'ready' || deleteConfirmText !== 'ELIMINAR' || selectedReadyVaultIDs.length === 0}
              style={{ backgroundColor: '#b42318', borderColor: '#b42318', color: '#fff' }}
            >
              {busy ? 'Eliminando...' : `Eliminar ${selectedReadyVaultIDs.length} bóveda(s)`}
            </button>
          </div>
        </div>}

        <div className="aside-divider"/>
        <h3>Nueva bóveda independiente</h3>
        <form className="vault-form" onSubmit={createNamedVault}>
          <label className="vault-label" htmlFor="new-vault-name">Nombre de la bóveda</label>
          <input id="new-vault-name" className="vault-input" value={newVaultName} onChange={(event) => setNewVaultName(event.target.value)} maxLength={48} required />
          <label className="vault-label" htmlFor="new-vault-password">Contraseña maestra</label>
          <input id="new-vault-password" className="vault-input" type="password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} minLength={12} maxLength={1024} required />
          <label className="vault-label" htmlFor="new-vault-confirm">Confirmar contraseña</label>
          <input id="new-vault-confirm" className="vault-input" type="password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} minLength={12} maxLength={1024} required />
          {error && <div className="modal-error" role="alert">{error}</div>}
          <div className="modal-actions">
            <button className="button button-secondary" type="button" onClick={() => { setPassword(''); setConfirmPassword(''); setStep(status.unlocked ? 'unlocked' : status.vaultExists ? 'unlock' : 'create') }} disabled={busy}>Volver</button>
            <button className="button button-primary" type="submit" disabled={busy || deleteConfirmOpen || !status.storageReady || vaultCatalogState !== 'ready'}>{busy ? 'Creando...' : 'Crear bóveda'}</button>
          </div>
        </form>
      </>}
      {step === 'loading' && <><h2 id="vault-dialog-title">Comprobando almacenamiento</h2><p className="modal-body">Consultando el estado local de la bóveda...</p></>}

      {step === 'create' && <>
        <h2 id="vault-dialog-title">Crear tu bóveda segura</h2>
        <p className="modal-body">La bóveda se cifrará localmente. La contraseña maestra no se guarda y la clave de recuperación se mostrará una sola vez.</p>
        {!status.storageReady && <div className="modal-error">No se pudo comprobar el directorio de almacenamiento. No continúes hasta resolverlo.</div>}
        <form className="vault-form" onSubmit={createVault}>
          <label className="vault-label" htmlFor="master-password">Contraseña maestra</label>
          <input id="master-password" className="vault-input" type="password" autoComplete="new-password" value={password} onChange={(event) => setPassword(event.target.value)} minLength={12} maxLength={1024} required />
          <span className="vault-hint">Mínimo 12 caracteres. Usa una contraseña única y robusta.</span>
          <label className="vault-label" htmlFor="confirm-master-password">Confirmar contraseña</label>
          <input id="confirm-master-password" className="vault-input" type="password" autoComplete="new-password" value={confirmPassword} onChange={(event) => setConfirmPassword(event.target.value)} minLength={12} maxLength={1024} required />
          {error && <div className="modal-error" role="alert">{error}</div>}
          <div className="modal-notice"><Icon name="info" size={17}/><span>Si pierdes la contraseña y la clave de recuperación, no será posible recuperar la bóveda.</span></div>
          <div className="modal-actions"><button className="button button-primary" type="submit" disabled={busy || !status.storageReady}>{busy ? 'Preparando...' : 'Crear bóveda'}</button></div>
        </form>
      </>}

      {step === 'pending' && <>
        <h2 id="vault-dialog-title">Reanudar configuración pendiente</h2>
        <p className="modal-body">Hay una creación de bóveda sin terminar. Introduce la contraseña maestra utilizada al iniciarla para recuperar y volver a mostrar la misma clave de recuperación.</p>
        <form className="vault-form" onSubmit={resumePendingSetup}>
          <label className="vault-label" htmlFor="pending-master-password">Contraseña maestra</label>
          <input id="pending-master-password" className="vault-input" type="password" autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} maxLength={1024} required />
          {error && <div className="modal-error" role="alert">{error}</div>}
          <div className="modal-notice"><Icon name="info" size={17}/><span>La contraseña solo se utiliza para recuperar la clave de esta operación. GEN2FA no la guarda.</span></div>
          <div className="modal-actions">
            <button className="button button-primary" type="submit" disabled={busy || !password}>{busy ? 'Recuperando...' : 'Reanudar creación'}</button>
            <button className="button button-secondary" type="button" onClick={() => void cancelPendingSetup()} disabled={busy}>{busy ? 'Procesando...' : 'Cancelar creación'}</button>
          </div>
        </form>
      </>}
      {step === 'recovery' && <>
        <h2 id="vault-dialog-title">Guarda tu clave de recuperación</h2>
        <p className="modal-body">Esta clave permite recuperar la bóveda si olvidas la contraseña. GEN2FA no la almacena en texto legible. Si cierras antes de confirmar, puedes volver a mostrarla reanudando la creación con tu contraseña maestra.</p>
        <div className="recovery-code-box"><code>{recoveryCode}</code></div>
        <p className="vault-hint">Anótala o guárdala en un gestor seguro distinto. No la almacenes junto al archivo de la bóveda.</p>
        <label className="vault-check"><input type="checkbox" checked={savedConfirmed} onChange={(event) => setSavedConfirmed(event.target.checked)}/><span>He guardado la clave de recuperación en un lugar seguro.</span></label>
        {error && <div className="modal-error" role="alert">{error}</div>}
        <div className="modal-notice"><Icon name="info" size={17}/><span>Al confirmar, el archivo cifrado se guardará en el perfil de Windows. Una vez confirmada la bóveda, la clave no podrá volver a mostrarse desde la aplicación.</span></div>
        <div className="modal-actions">
          <button className="button button-secondary" onClick={() => void cancelPendingSetup()} disabled={busy}>Cancelar creación</button>
          <button className="button button-primary" onClick={() => void confirmRecovery()} disabled={busy || !savedConfirmed}>{busy ? 'Guardando...' : 'Confirmar y guardar boveda'}</button>
        </div>
      </>}

      {step === 'unlock' && <>
        <h2 id="vault-dialog-title">Desbloquear tu bóveda</h2>
        <p className="modal-body">La bóveda existe en este dispositivo y permanece cifrada hasta que introduzcas tu credencial.</p>
        <form className="vault-form" onSubmit={unlockWithPassword}>
          <label className="vault-label" htmlFor="unlock-password">Contraseña maestra</label>
          <input id="unlock-password" className="vault-input" type="password" autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} required />
          {error && <div className="modal-error" role="alert">{error}</div>}
          <div className="modal-actions"><button className="button button-primary" type="submit" disabled={busy || !password}>{busy ? 'Desbloqueando...' : 'Desbloquear'}</button></div>
        </form>
        <button className="vault-text-action" onClick={() => { setError(''); setStep('recoveryUnlock') }}>Usar clave de recuperación</button>
        <button className="vault-text-action" onClick={() => void openVaultManager()} disabled={busy}>Administrar bóvedas</button>
      </>}

      {step === 'recoveryUnlock' && <>
        <h2 id="vault-dialog-title">Recuperar acceso</h2>
        <p className="modal-body">Introduce la clave de recuperación que guardaste al crear la bóveda.</p>
        <form className="vault-form" onSubmit={unlockWithRecovery}>
          <label className="vault-label" htmlFor="recovery-unlock-code">Clave de recuperación</label>
          <input id="recovery-unlock-code" className="vault-input recovery-input" type="text" autoComplete="off" spellCheck={false} value={recoveryCode} onChange={(event) => setRecoveryCode(event.target.value)} required />
          {error && <div className="modal-error" role="alert">{error}</div>}
          <div className="modal-actions"><button className="button button-primary" type="submit" disabled={busy || !recoveryCode.trim()}>{busy ? 'Verificando...' : 'Recuperar bóveda'}</button></div>
        </form>
        <button className="vault-text-action" onClick={() => { setError(''); setRecoveryCode(''); setStep('unlock') }}>Volver a contraseña</button>
      </>}

      {step === 'unlocked' && <>
        <h2 id="vault-dialog-title">Bóveda desbloqueada</h2>
        <p className="modal-body">La bóveda está desbloqueada. Ya puedes añadir y gestionar autenticadores; las semillas permanecen dentro del backend y del archivo cifrado.</p>
        <div className="modal-notice"><Icon name="shieldCheck" size={17}/><span>Las operaciones criptográficas y el contenido descifrado permanecen en el backend. Al cerrar la aplicación, la sesión se bloquea.</span></div>
        <button className="vault-text-action" onClick={() => void openVaultManager()} disabled={busy}>Administrar bóvedas</button>
        {error && <div className="modal-error" role="alert">{error}</div>}
        <div className="modal-actions"><button className="button button-secondary" onClick={() => void close()}>Cerrar</button><button className="button button-primary" onClick={() => void lockVault()} disabled={busy}>{busy ? 'Bloqueando...' : 'Bloquear bóveda'}</button></div>
      </>}
    </section>
  </div>
}

function Dialog({ kind, onClose }: { kind: 'backup'; onClose: () => void }) {
  const content: Record<'backup', { eyebrow: string; title: string; body: string; detail: string; icon: IconName }> = {
    backup: { eyebrow: 'COPIAS DE SEGURIDAD', title: 'Respaldo cifrado', body: 'La creación de copias se activará después de definir el formato de la bóveda.', detail: 'No se ha creado ningún archivo ni se ha exportado información. Las futuras copias estarán cifradas y tendrán validación antes de restaurarse.', icon: 'archive' },
  }
  const item = content[kind]
  return <div className="modal-backdrop" role="presentation" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose() }}><section className="modal-card" role="dialog" aria-modal="true" aria-labelledby="dialog-title"><button className="modal-close icon-button" onClick={onClose} aria-label="Cerrar"><Icon name="x" size={19}/></button><div className="modal-icon"><Icon name={item.icon} size={25}/></div><div className="feature-kicker">{item.eyebrow}</div><h2 id="dialog-title">{item.title}</h2><p className="modal-body">{item.body}</p><div className="modal-notice"><Icon name="info" size={17}/><span>{item.detail}</span></div><div className="modal-actions"><button className="button button-primary" onClick={onClose}>Entendido</button></div></section></div>
}

export default App
