// The pure rules of a certificate module's page (docs/modules.md, section 8): the rows of the list and their filters, the
// guards of the monitor editor, and what a handover or "Accept this certificate" writes to a record.
// Import-free apart from relative .ts files, so scripts/check-console-logic.mts can run it with node.
import type { ModuleSettings } from './modules.ts'

// ---- what the API sends ------------------------------------------------------------------------------------------------------

export type CertOnline = { host: string; port?: number; server_name?: string; connect?: string }
export type CertMonitor = { record: string; files?: string[]; online?: CertOnline[] }

export type CertSource = {
  kind: 'file' | 'online'
  target: string
  address?: string
  error?: string
  skipped?: boolean
  cert?: number
  trusted?: boolean
  name_ok?: boolean
}
export type CertCheck = {
  record: string
  state: string
  notes?: string[]
  problem?: boolean
  since: string
  values?: Record<string, string>
  changed?: string[]
  cert?: number
  other?: string
  sources: CertSource[]
}
export type CertInfo = {
  names: string[]
  more_names?: number
  subject: string
  issuer: string
  not_before: string
  not_after: string
  serial: string
  fingerprint: string
  self_signed?: boolean
}
export type CertFound = { path: string; error?: string; cert?: number; suggest?: string[] }
/** GET /api/modules/{name}/checks; null before the first check. */
export type CertsDetail = {
  version: string
  finished: string
  certs: CertInfo[]
  checks: CertCheck[]
  found?: CertFound[]
  allow?: string[]
  seen: string
}

/** A ledger record as GET /api/c/{collection} returns it. */
export type CertRecord = { id: string; hash: string; data: Record<string, unknown> }

/** The limits of modsettings/certs.go. */
export const CERT_LIMITS = { monitors: 200, perKind: 50, total: 500, path: 500 } as const

/** The fields of a record the module can write, in the order a change lists them. */
export const CERT_FIELDS = ['expires', 'not_before', 'serial', 'fingerprint', 'issuer'] as const

const str = (v: unknown) => (typeof v === 'string' ? v.trim() : '')
const isRevoked = (r: CertRecord) => {
  const v = r.data.revoked
  return v !== undefined && v !== null && v !== '' && v !== false
}
/** A record kept by hand: no source, or "manual". */
export const isManual = (r: CertRecord) => ['', 'manual'].includes(str(r.data.source))
export const recordName = (r: CertRecord) => str(r.data.name) || r.id

// ---- host names and addresses ------------------------------------------------------------------------------------------------

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/
const isIPv6 = (s: string) => {
  if (!s.includes(':') || /[^0-9a-fA-F:.]/.test(s)) return false
  try {
    new URL(`http://[${s}]/`)
    return true
  } catch {
    return false
  }
}
export const isIP = (s: string) => IPV4_RE.test(s) || isIPv6(s)

/** One spelling of a DNS name or IP address, for comparisons. */
export function canonName(s: string): string {
  const v = s.trim()
  if (isIPv6(v)) return new URL(`http://[${v}]/`).hostname.slice(1, -1)
  return v.toLowerCase().replace(/\.$/, '')
}

const LABEL_RE = /^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/

/** A host name or an IP address, with no scheme, port, path or "*" (as the server accepts it). */
export function isHostName(s: string): boolean {
  if (isIP(s)) return true
  const v = s.replace(/\.$/, '')
  if (!v || v.length > 253) return false
  const labels = v.split('.')
  return labels.every((l) => LABEL_RE.test(l)) && !/^\d*$/.test(labels[labels.length - 1])
}

/** A name a CDN could stand in front of: not an IP address and not a local name. */
export const isPublicName = (host: string) => !isIP(host) && /\./.test(host.replace(/\.$/, '')) && !/\.(local|localhost|internal|lan|home\.arpa)\.?$/i.test(host)

const sortedNames = (list: string[]) => [...new Set(list.map(canonName).filter((n) => n && n !== 'tbd'))].sort()

/** The parts of a subject such as "C=US, O=Example, Inc., CN=Example R1" (as cmd/rackbook-certs reads it). */
export function parseDN(s: string): Record<string, string> {
  const pairs: [string, string][] = []
  for (const part of s.replaceAll('\\,', '\0').split(',')) {
    const m = /^\s*([A-Za-z]+|[0-9.]+)\s*=(.*)$/s.exec(part)
    if (m) pairs.push([m[1].toUpperCase(), m[2]])
    else if (pairs.length) pairs[pairs.length - 1][1] += ',' + part
  }
  const out: Record<string, string> = {}
  for (const [k, v] of pairs) if (!(k in out)) out[k] = v.replaceAll('\0', ',').trim().replace(/^"+|"+$/g, '')
  return out
}

/** The names a record lists: its san; without one, the CN of its subject, or a subject that is itself a host name or IP. */
export function recordNames(data: Record<string, unknown>): string[] {
  if (Array.isArray(data.san) && data.san.length) return sortedNames(data.san.map(str))
  const s = str(data.subject)
  if (s.includes('=')) return sortedNames([parseDN(s).CN ?? ''])
  return isIP(s) || /^(\*\.)?([A-Za-z0-9_-]+\.)+[A-Za-z0-9_-]+\.?$/.test(s) ? sortedNames([s]) : []
}

const sameList = (a: string[], b: string[]) => a.length === b.length && a.every((x, i) => x === b[i])

/** The names of a certificate as a record would list them. */
export const certNames = (c: CertInfo): string[] => (c.names.length ? sortedNames(c.names) : sortedNames([parseDN(c.subject).CN ?? '']))

/** Other records, not revoked, with the same names: the person may have picked the wrong one. */
export function lookAlikes(record: CertRecord, records: CertRecord[], cert?: CertInfo): CertRecord[] {
  const wanted = [recordNames(record.data), cert ? certNames(cert) : []].filter((n) => n.length)
  return records.filter((r) => r.id !== record.id && !isRevoked(r) && wanted.some((n) => sameList(n, recordNames(r.data))))
}

// ---- the settings ------------------------------------------------------------------------------------------------------------

export const monitorsOf = (settings: ModuleSettings): CertMonitor[] => (Array.isArray(settings.certificates) ? (settings.certificates as CertMonitor[]) : [])

const withList = (settings: ModuleSettings, list: CertMonitor[]): ModuleSettings => ({ ...settings, certificates: list })

/** The settings with the monitor added, or put where the monitor of `replaces` (default: the same record) was. */
export function upsertMonitor(settings: ModuleSettings, monitor: CertMonitor, replaces = monitor.record): ModuleSettings {
  const list = monitorsOf(settings)
  const at = list.findIndex((m) => m.record === replaces)
  return withList(settings, at < 0 ? [...list, monitor] : list.map((m, i) => (i === at ? monitor : m)))
}

export const removeMonitor = (settings: ModuleSettings, record: string) => withList(settings, monitorsOf(settings).filter((m) => m.record !== record))

/** Whether the file can go: a monitor keeps at least one source (else the monitor itself has to be removed). */
export const canRemoveFile = (m: CertMonitor, path: string) => (m.files ?? []).some((f) => f !== path) || !!m.online?.length

export function removeFile(settings: ModuleSettings, record: string, path: string): ModuleSettings {
  const m = monitorsOf(settings).find((x) => x.record === record)
  if (!m || !canRemoveFile(m, path)) return settings
  const files = (m.files ?? []).filter((f) => f !== path)
  const next: CertMonitor = { ...m, files }
  if (!files.length) delete next.files
  return upsertMonitor(settings, next)
}

// ---- the monitor editor ------------------------------------------------------------------------------------------------------

/** `key` and `open` are the editor's own: a stable id of the row, and whether its advanced fields show. */
export type OnlineDraft = { host: string; port: string; serverName: string; connect: string; key?: number; open?: boolean }
export type MonitorDraft = { record: string; files: string[]; online: OnlineDraft[] }

let rows = 0
export const emptyOnline = (host = '', connect = ''): OnlineDraft => ({ host, port: '', serverName: '', connect, key: ++rows, open: !!connect })

export const draftOf = (m?: CertMonitor, record = ''): MonitorDraft => ({
  record: m?.record ?? record,
  files: [...(m?.files ?? [])],
  online: (m?.online ?? []).map((o) => ({ ...emptyOnline(o.host, o.connect ?? ''), port: o.port ? String(o.port) : '', serverName: o.server_name ?? '', open: !!(o.port || o.server_name || o.connect) })),
})

/** The monitor to save: trimmed, empty rows and values left out, port 443 as "not set" (as the server stores it). */
export function monitorOf(d: MonitorDraft): CertMonitor {
  const out: CertMonitor = { record: d.record.trim() }
  const files = d.files.map((f) => f.trim()).filter(Boolean)
  if (files.length) out.files = files
  const online = d.online
    .filter((o) => o.host.trim() || o.port.trim() || o.serverName.trim() || o.connect.trim())
    .map((o) => {
      const e: CertOnline = { host: o.host.trim() }
      const port = Number(o.port.trim() || 0)
      if (port && port !== 443) e.port = port
      if (o.serverName.trim()) e.server_name = o.serverName.trim()
      if (o.connect.trim()) e.connect = o.connect.trim()
      return e
    })
  if (online.length) out.online = online
  return out
}

/** What is checked: where to connect, the port and the name asked for. */
const addressKey = (o: CertOnline) => `${canonName(o.connect || o.host)}|${o.port === 443 ? 0 : (o.port ?? 0)}|${canonName(o.server_name || o.host)}`

export const isCleanPath = (f: string) =>
  f.startsWith('/') && f !== '/' && f.length <= CERT_LIMITS.path && !/\p{Cc}|\u2028|\u2029/u.test(f) && f.slice(1).split('/').every((p) => p !== '' && p !== '.' && p !== '..')

/** A file pattern of the host's list: "*", "?" and "[...]" match within one directory level. */
export function matchesPattern(path: string, pattern: string): boolean {
  let re = ''
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i]
    if (c === '*') re += '[^/]*'
    else if (c === '?') re += '[^/]'
    else if (c === '[' && pattern.indexOf(']', i + 2) > 0) {
      const end = pattern.indexOf(']', i + 2)
      re += pattern.slice(i, end + 1)
      i = end
    } else re += (c === '\\' ? (pattern[++i] ?? '') : c).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  }
  try {
    return new RegExp(`^${re}$`).test(path)
  } catch {
    return false
  }
}

/** Whether the host lets the module read the file. An empty list (no check yet) says nothing. */
export const fileAllowed = (path: string, allow: string[] | undefined) => !allow?.length || allow.some((p) => matchesPattern(path, p))

/** Keys of t.modules.certs.formErrors. */
export type FormErrorCode =
  | 'noRecord' | 'recordTaken' | 'needSource' | 'path' | 'fileTaken' | 'host' | 'port' | 'addressTaken' | 'tooManyMonitors' | 'tooManySources' | 'tooManyTotal'
/** `part` is the input of an online row that is wrong. */
export type FormError = { code: FormErrorCode; field: 'record' | 'sources' | 'files' | 'online'; index?: number; value?: string; part?: 'host' | 'port' | 'serverName' | 'connect' }

/**
 * What stops the draft from being saved. `editing` is the record of the monitor being edited, whose own sources do not count as
 * taken. A file the host does not allow is no error (see fileAllowed): the check says so.
 */
export function draftErrors(d: MonitorDraft, monitors: CertMonitor[], editing?: string): FormError[] {
  const out: FormError[] = []
  const others = monitors.filter((m) => m.record !== editing)
  const m = monitorOf(d)
  if (!m.record) out.push({ code: 'noRecord', field: 'record' })
  else if (others.some((x) => x.record === m.record)) out.push({ code: 'recordTaken', field: 'record', value: m.record })
  if (editing === undefined && monitors.length >= CERT_LIMITS.monitors) out.push({ code: 'tooManyMonitors', field: 'record' })
  if (!m.files && !m.online) out.push({ code: 'needSource', field: 'sources' })

  const files = new Set(others.flatMap((x) => x.files ?? []))
  const before = files.size
  d.files.forEach((raw, index) => {
    const f = raw.trim()
    if (!f) return
    if (!isCleanPath(f)) out.push({ code: 'path', field: 'files', index, value: f })
    else if (files.has(f)) out.push({ code: 'fileTaken', field: 'files', index, value: f })
    files.add(f)
  })
  const addresses = new Set(others.flatMap((x) => (x.online ?? []).map(addressKey)))
  const beforeAddresses = addresses.size
  d.online.forEach((o, index) => {
    if (!o.host.trim() && !o.port.trim() && !o.serverName.trim() && !o.connect.trim()) return
    const part = (['host', 'serverName', 'connect'] as const).find((p) => (p === 'host' || o[p].trim()) && !isHostName(o[p].trim()))
    const port = o.port.trim()
    if (part) out.push({ code: 'host', field: 'online', index, value: o[part].trim(), part })
    else if (port && (!/^\d{1,5}$/.test(port) || Number(port) > 65535)) out.push({ code: 'port', field: 'online', index, value: port, part: 'port' })
    else {
      const key = addressKey(monitorOf({ record: '', files: [], online: [o] }).online![0])
      if (addresses.has(key)) out.push({ code: 'addressTaken', field: 'online', index, value: o.host.trim(), part: 'host' })
      addresses.add(key)
    }
  })
  if ((m.files?.length ?? 0) > CERT_LIMITS.perKind || (m.online?.length ?? 0) > CERT_LIMITS.perKind) out.push({ code: 'tooManySources', field: 'sources' })
  // only what this draft adds can push the totals over
  if ((files.size > CERT_LIMITS.total && files.size > before) || (addresses.size > CERT_LIMITS.total && addresses.size > beforeAddresses)) out.push({ code: 'tooManyTotal', field: 'sources' })
  return out
}

/** The records the editor offers: not revoked, and not monitored (the one being edited stays). */
export function recordChoices(records: CertRecord[], monitors: CertMonitor[], editing?: string): CertRecord[] {
  const taken = new Set(monitors.map((m) => m.record))
  return records.filter((r) => r.id === editing || (!taken.has(r.id) && !isRevoked(r)))
}

/** The name of the site a certificate file serves: its first name without a wildcard. */
export const siteName = (c: CertInfo | undefined) => c?.names.find((n) => !n.includes('*') && isHostName(n))

/** "Also check on this server": the draft with a check of `host` on the module's own machine (unchanged when it is there already). */
export function alsoHere(d: MonitorDraft, host: string): MonitorDraft {
  const has = d.online.some((o) => canonName(o.host) === canonName(host) && o.connect === '127.0.0.1')
  return has ? d : { ...d, online: [...d.online, emptyOnline(host, '127.0.0.1')] }
}

// ---- the list ----------------------------------------------------------------------------------------------------------------

/** The notes and states come from modsettings/certsreport.go. A record kept by hand has two states of its own. */
export type CertTone = 'ok' | 'warn' | 'bad' | 'muted'
const BAD_STATES = ['read_failed', 'not_served', 'untrusted', 'write_refused']

export function stateKey(check: CertCheck | undefined): string {
  if (!check) return 'never'
  if (check.state === 'manual') return check.problem ? 'manual_differs' : 'manual_equal'
  return check.state
}

export function stateTone(key: string): CertTone {
  if (key === 'ok' || key === 'updated') return 'ok'
  if (key === 'manual_equal' || key === 'revoked' || key === 'never') return 'muted'
  return BAD_STATES.includes(key) ? 'bad' : 'warn'
}

/** The words of a state (t.modules.certs.states); a state of a newer module shows as it is. `other` is for "duplicate". */
export const stateText = (states: Record<string, string>, key: string, other = '') => (states[key] ?? key).replace('{other}', () => other)

export type CertRow = {
  /** the record id */
  id: string
  label: string
  monitor: CertMonitor
  record?: CertRecord
  /** none before the first check of this monitor */
  check?: CertCheck
  /** the certificate the check chose; else the first one served, else the first file's */
  cert?: CertInfo
  stateKey: string
  /** the record was handed over, or the certificate accepted, after the check: the next one will say so */
  waiting: boolean
  /** the record already holds what "Accept this certificate" would write */
  accepted: boolean
  /** an address served the certificate with a chain that does not verify */
  untrusted: boolean
  /** an address served the certificate under a name it does not cover */
  nameUncovered: boolean
  /** the check chose no certificate, and the sources show different ones */
  mixed: boolean
  tone: CertTone
  ledgerExpires: string
  foundExpires: string
  since?: string
  needsAttention: boolean
  toHandOver: boolean
  fileOnly: boolean
  ok: boolean
  /** the module keeps the record */
  managed: boolean
  search: string
}

/** The certificate a row stands for: the chosen one, else the earliest served, else the earliest of the files. */
export function certOf(check: CertCheck | undefined, certs: CertInfo[]): CertInfo | undefined {
  if (!check) return undefined
  if (check.cert !== undefined) return certs[check.cert]
  const of = (kind: string) =>
    check.sources.filter((s) => s.kind === kind && s.cert !== undefined && certs[s.cert]).map((s) => certs[s.cert!]).sort((a, b) => a.not_after.localeCompare(b.not_after))[0]
  return of('online') ?? of('file')
}

/** States that compare names, and were decided against them. */
const NAMES_STATES = ['names_differ', 'no_names']

/** The record's names, self-signed flag and issuer say what the certificate says. */
function holds(data: Record<string, unknown>, cert: CertInfo, key: string, records: CertRecord[]): boolean {
  if (!!data.self_signed !== !!cert.self_signed) return false
  if (!cert.more_names && !(recordNames(data).length && sameList(certNames(cert), recordNames(data)))) return false
  if (key !== 'issuer_differs') return true
  const issuer = issuerRecord(cert, records)
  return !!issuer && str(data.issuer) === recordName(issuer)
}

export type RowInput = { settings: ModuleSettings; detail: CertsDetail | null; records: CertRecord[]; module: string }

/** One row for each monitor of the settings, problems first, then those to hand over, then by expiry. */
export function certRows({ settings, detail, records, module }: RowInput): CertRow[] {
  const byId = new Map(records.map((r) => [r.id, r]))
  const checks = new Map((detail?.checks ?? []).map((c) => [c.record, c]))
  const rows = monitorsOf(settings).map((monitor): CertRow => {
    const record = byId.get(monitor.record)
    const check = checks.get(monitor.record)
    const cert = certOf(check, detail?.certs ?? [])
    const key = stateKey(check)
    const label = record ? recordName(record) : monitor.record
    const names = [...new Set([...(cert?.names ?? []), ...(record ? recordNames(record.data) : [])])]
    const online = monitor.online ?? []
    const sources = check?.sources ?? []
    const certAt = (i: number | undefined) => (i === undefined ? undefined : detail?.certs[i])
    const served = sources.filter((s) => s.kind === 'online' && !!cert && certAt(s.cert)?.fingerprint === cert.fingerprint)
    const mixed = !!check && check.cert === undefined && new Set(sources.map((s) => certAt(s.cert)?.fingerprint).filter(Boolean)).size > 1
    const managed = str(record?.data.source) === module
    // names the report cut short cannot be compared: the check's own verdict stands
    const namesUnknown = !!cert?.more_names && NAMES_STATES.includes(key)
    const accepted = !!record && !!cert && !mixed && managed && sameValue('fingerprint', record.data.fingerprint, cert.fingerprint) && holds(record.data, cert, key, records)
    const waiting = (check?.state === 'manual' && !!record && !isManual(record) && managed) || (accepted && ACCEPTABLE.includes(key) && !namesUnknown)
    return {
      id: monitor.record,
      label,
      monitor,
      record,
      check,
      cert,
      stateKey: key,
      waiting,
      accepted,
      untrusted: served.some((s) => s.trusted === false),
      nameUncovered: served.some((s) => s.name_ok === false),
      mixed,
      tone: waiting ? 'muted' : stateTone(key),
      ledgerExpires: str(record?.data.expires),
      foundExpires: check?.values?.expires ?? cert?.not_after.slice(0, 10) ?? '',
      since: check?.since,
      needsAttention: !!check?.problem && !waiting,
      // a record handed over after the check is no longer waiting
      toHandOver: check?.state === 'manual' && !!record && isManual(record),
      fileOnly: !online.length || !!check?.notes?.includes('file_only'),
      ok: !!check && !check.problem && !waiting,
      managed,
      search: [label, monitor.record, ...names, ...(monitor.files ?? []), ...online.flatMap((o) => [o.host, o.server_name, o.connect])].filter(Boolean).join('\n').toLowerCase(),
    }
  })
  const rank = (r: CertRow) => (r.needsAttention ? 0 : r.toHandOver ? 1 : 2)
  const when = (r: CertRow) => r.foundExpires || r.ledgerExpires || '9999'
  return rows.sort((a, b) => rank(a) - rank(b) || when(a).localeCompare(when(b)) || a.id.localeCompare(b.id))
}

export const CERT_FILTERS = ['all', 'problem', 'manual', 'fileOnly', 'ok'] as const
export type CertFilter = (typeof CERT_FILTERS)[number]

/** The filter an address asks for (?filter=); anything else is "all". */
export const parseCertFilter = (v: string | null | undefined): CertFilter => (CERT_FILTERS as readonly string[]).includes(v ?? '') ? (v as CertFilter) : 'all'

const IN_FILTER: Record<CertFilter, (r: CertRow) => boolean> = {
  all: () => true,
  problem: (r) => r.needsAttention,
  manual: (r) => r.toHandOver,
  fileOnly: (r) => r.fileOnly,
  ok: (r) => r.ok,
}

/** Every word of the search is in the record, a name, a path or an address. */
export function matchesText(haystack: string, query: string): boolean {
  return query.toLowerCase().split(/\s+/).filter(Boolean).every((w) => haystack.includes(w))
}

export const filterCertRows = (rows: CertRow[], filter: CertFilter, query: string) => rows.filter((r) => IN_FILTER[filter](r) && matchesText(r.search, query))

/** How many rows each filter shows with this search. */
export function certCounts(rows: CertRow[], query = ''): Record<CertFilter, number> {
  const found = rows.filter((r) => matchesText(r.search, query))
  return Object.fromEntries(CERT_FILTERS.map((f) => [f, found.filter(IN_FILTER[f]).length])) as Record<CertFilter, number>
}

/** The results come from other settings than the ones saved now: handover waits for the next check. */
export const resultsOutdated = (detail: CertsDetail | null, version: string) => !!detail && detail.version !== version

/** The files and addresses of a row that could not be read. */
export const failedSources = (check: CertCheck | undefined) => (check?.sources ?? []).filter((s) => !!s.error && !s.skipped)

/** The files of a row the check did not find. */
export const missingFiles = (check: CertCheck | undefined) => (check?.sources ?? []).filter((s) => s.kind === 'file' && s.error === 'file_missing').map((s) => s.target)

/** Records the module keeps but no longer checks. */
export function orphanRecords(records: CertRecord[], settings: ModuleSettings, module: string): CertRecord[] {
  const monitored = new Set(monitorsOf(settings).map((m) => m.record))
  return records.filter((r) => str(r.data.source) === module && !isRevoked(r) && !monitored.has(r.id))
}

export type FoundRow = CertFound & { info?: CertInfo; search: string }

/** The certificate files on the module's host that no monitor reads. */
export function unmonitoredFound(detail: CertsDetail | null, settings: ModuleSettings): FoundRow[] {
  const used = new Set(monitorsOf(settings).flatMap((m) => m.files ?? []))
  return (detail?.found ?? [])
    .filter((f) => !used.has(f.path))
    .map((f) => {
      const info = f.cert === undefined ? undefined : detail!.certs[f.cert]
      return { ...f, info, search: [f.path, ...(info?.names ?? []), ...(f.suggest ?? [])].join('\n').toLowerCase() }
    })
}

// ---- handover and "Accept this certificate" ----------------------------------------------------------------------------------

/** States a person can settle by writing the certificate's values to the record. */
const ACCEPTABLE = ['new_self_signed', 'names_differ', 'no_names', 'self_signed_differs', 'issuer_differs']
export const canAccept = (row: CertRow) => !!row.record && !!row.cert && !row.accepted && ACCEPTABLE.includes(row.stateKey)

/** The one CA record with the C, O and CN of the certificate's issuer (as the module matches it). */
export function issuerRecord(cert: CertInfo, records: CertRecord[]): CertRecord | undefined {
  const want = parseDN(cert.issuer)
  if (!want.O && !want.CN) return undefined
  const found = records.filter((r) => {
    if (str(r.data.kind) !== 'ca' || isRevoked(r)) return false
    const dn = parseDN(str(r.data.subject))
    return ['C', 'O', 'CN'].every((k) => (dn[k] ?? '') === (want[k] ?? ''))
  })
  return found.length === 1 ? found[0] : undefined
}

export type FieldChange = { field: string; from: unknown; to: unknown }

export type ApplyInput = {
  row: CertRow
  records: CertRecord[]
  /** the module's name and the fields it may write (ModuleView) */
  module: { name: string; fields: string[] }
  /** the properties of the collection's schema: nothing else is written */
  properties: string[]
  /** also write the certificate's names to san */
  writeNames?: boolean
}

export type ApplyPlan = {
  record: CertRecord
  cert?: CertInfo
  /** the record to save, with `record.hash` */
  data: Record<string, unknown>
  changes: FieldChange[]
  /** no certificate was read; the sources show different ones; an address served it untrusted; or its issuer has no CA record yet */
  blocked?: 'no_certificate' | 'mixed' | 'untrusted' | 'issuer_missing'
  /** the names differ: offer the box to write them */
  namesDiffer: boolean
  /** false when the certificate has more names than the report carries, or the collection has no san */
  canWriteNames: boolean
  lookAlikes: CertRecord[]
  /** checked online only, by a public name with no connect address: a person confirms that no CDN is in front */
  confirmNoCdn: boolean
}

const serialNumber = (s: string) => (/^[0-9a-f]+$/i.test(s) ? BigInt('0x' + s) : undefined)

function sameValue(field: string, have: unknown, want: unknown): boolean {
  if (field === 'serial') {
    const a = serialNumber(str(have))
    return a !== undefined && a === serialNumber(String(want))
  }
  if (field === 'fingerprint') return str(have).toLowerCase() === String(want).toLowerCase()
  return JSON.stringify(have) === JSON.stringify(want)
}

export const needsCdnConfirm = (m: CertMonitor) => !m.files?.length && !!m.online?.some((o) => !o.connect && isPublicName(o.host))

/** What handing the record over, or accepting its certificate, writes. null for a row without a record. */
export function applyPlan({ row, records, module, properties, writeNames }: ApplyInput): ApplyPlan | null {
  const { record, cert } = row
  if (!record) return null
  const issuer = cert && !cert.self_signed && str(record.data.kind) !== 'ca' ? issuerRecord(cert, records) : undefined
  // the module's own values when it compared them, else the certificate's
  const values: Record<string, string> = row.check?.values ?? (cert
    ? {
        expires: cert.not_after.slice(0, 10),
        not_before: cert.not_before.slice(0, 10),
        serial: cert.serial,
        fingerprint: cert.fingerprint,
        ...(issuer ? { issuer: recordName(issuer) } : {}),
      }
    : {})
  const data: Record<string, unknown> = { ...record.data }
  const changes: FieldChange[] = []
  const set = (field: string, to: unknown) => {
    if (!properties.includes(field) || sameValue(field, record.data[field], to)) return
    data[field] = to
    changes.push({ field, from: record.data[field], to })
  }
  for (const f of CERT_FIELDS) {
    // a serial the report cut short is left alone
    if (values[f] !== undefined && module.fields.includes(f) && !values[f].endsWith('…')) set(f, values[f])
  }
  if (cert && !!record.data.self_signed !== !!cert.self_signed) set('self_signed', !!cert.self_signed)
  const names = cert ? certNames(cert) : []
  // a list the report cut short cannot be compared: the module's verdict stands
  const namesDiffer = !!cert && (cert.more_names ? NAMES_STATES.includes(row.stateKey) : !sameList(names, recordNames(record.data)))
  const canWriteNames = namesDiffer && !cert!.more_names && names.length > 0 && properties.includes('san')
  if (writeNames && canWriteNames) set('san', names)
  set('source', module.name)
  return {
    record,
    cert,
    data,
    changes,
    blocked: !cert ? 'no_certificate' : row.mixed ? 'mixed' : row.untrusted ? 'untrusted' : row.stateKey === 'issuer_differs' && !issuer ? 'issuer_missing' : undefined,
    namesDiffer,
    canWriteNames,
    lookAlikes: lookAlikes(record, records, cert),
    confirmNoCdn: needsCdnConfirm(row.monitor),
  }
}

/**
 * The rows "Hand over all that match" takes: kept by hand and matching, with no record that looks alike, and confirmed by a file or
 * on the server itself. None while the results are outdated.
 */
export function handoverCandidates(rows: CertRow[], records: CertRecord[], outdated: boolean): CertRow[] {
  if (outdated) return []
  return rows.filter(
    (r) => r.toHandOver && !!r.record && !!r.cert && !r.untrusted && !needsCdnConfirm(r.monitor) && !lookAlikes(r.record, records, r.cert).length && (!!r.monitor.files?.length || !!r.monitor.online?.some((o) => o.connect)),
  )
}

/** The query of a new record form filled from a certificate (lib/prefill.ts reads it). */
export function newRecordQuery(cert: CertInfo, properties: string[], records: CertRecord[] = []): string {
  const q = new URLSearchParams()
  const set = (k: string, ...v: string[]) => {
    if (properties.includes(k)) for (const x of v) if (x && !x.endsWith('…')) q.append(k, x)
  }
  set('subject', parseDN(cert.subject).CN ?? cert.names[0] ?? '')
  if (!cert.more_names) set('san', ...cert.names)
  if (cert.self_signed) set('self_signed', 'true')
  else {
    const issuer = issuerRecord(cert, records)
    if (issuer) set('issuer', recordName(issuer))
  }
  set('expires', cert.not_after.slice(0, 10))
  set('not_before', cert.not_before.slice(0, 10))
  set('serial', cert.serial)
  set('fingerprint', cert.fingerprint)
  return q.toString()
}

/** The query of a new CA record for the certificate's issuer. */
export function newCaQuery(cert: CertInfo, properties: string[]): string {
  const q = new URLSearchParams()
  const set = (k: string, v: string) => {
    if (v && properties.includes(k)) q.append(k, v)
  }
  set('kind', 'ca')
  set('name', parseDN(cert.issuer).CN ?? '')
  set('subject', cert.issuer)
  return q.toString()
}

/** The module's page, showing one record. */
export const certCheckHref = (module: string, record: string) => `/modules/${encodeURIComponent(module)}?q=${encodeURIComponent(record)}`
