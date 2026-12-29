// Dev-only mock of a certs module (docs/modules.md, section 8), for the demo of dev/mock.ts and for check-console-logic.
// MOCK_CERTS=<n> adds a module "certs" with its records to the credentials collection: one monitored certificate for every state,
// note and source error, then as many ordinary ones as it takes to reach n (at most 200). MOCK_CERTS_SHOW=never,outdated,stale,
// paused,empty changes what the module page starts with. "Check now" is answered after a few seconds by a pretended check, so a
// handover or an accepted certificate shows. MOCK_WRITE_MODE=pr makes saving the settings answer with a pull request.
import { createHash } from 'node:crypto'
import type { CertCheck, CertFound, CertInfo, CertMonitor, CertOnline, CertsDetail, CertSource } from '../src/lib/certMonitors.ts'

type Data = Record<string, any>

export const CERT_MODULE = 'certs'
export const CERT_MODULE_FIELDS = ['expires', 'not_before', 'serial', 'fingerprint', 'issuer']

const i18n = (zh: string, tw: string, en: string) => ({ title: zh, 'x-rackbook-i18n': { 'zh-TW': { title: tw }, 'en-US': { title: en } } })
/** What the credentials schema of the demo needs for certificates. */
export const CERT_SCHEMA_PROPERTIES = {
  subject: { type: 'string', ...i18n('主体', '主體', 'Subject') },
  san: { type: 'array', items: { type: 'string' }, ...i18n('域名', '網域名稱', 'Names') },
  issuer: { type: 'string', ...i18n('签发者', '簽發者', 'Issuer') },
  self_signed: { type: 'boolean', ...i18n('自签名', '自簽', 'Self-signed') },
  not_before: { type: 'string', ...i18n('生效日', '生效日', 'Valid from') },
  serial: { type: 'string', ...i18n('序列号', '序號', 'Serial number') },
  fingerprint: { type: 'string', ...i18n('指纹', '指紋', 'Fingerprint') },
  notes: { type: 'string', ...i18n('备注', '備註', 'Notes') },
}

const DAY = 86_400_000
const RUN_MS = 4000
const PROBLEM_FREE = ['ok', 'updated', 'revoked']
const hex = (s: string) => createHash('sha256').update(s).digest('hex').toUpperCase()
const day = (n: number) => new Date(Date.now() + n * DAY).toISOString().slice(0, 10)
const iso = (date: string) => `${date}T00:00:00Z`

const ISSUER = 'CN=Example R3,O=Example Trust,C=US'
const CA_RECORD = 'example-r3'

function certificate(seed: string, names: string[], days: number, more: Partial<CertInfo> = {}): CertInfo {
  const h = hex(seed)
  return {
    names,
    subject: `CN=${names[0] ?? seed}`,
    issuer: more.self_signed ? `CN=${names[0] ?? seed}` : ISSUER,
    not_before: iso(day(days - 90)),
    not_after: iso(day(days)),
    serial: '0' + hex(h).slice(0, 31),
    fingerprint: 'sha256:' + h.match(/../g)!.join(':'),
    ...more,
  }
}

const valuesOf = (c: CertInfo): Record<string, string> => ({
  expires: c.not_after.slice(0, 10),
  not_before: c.not_before.slice(0, 10),
  serial: c.serial,
  fingerprint: c.fingerprint,
  ...(c.issuer === ISSUER ? { issuer: CA_RECORD } : {}),
})

const recordFor = (name: string, cert: CertInfo, more: Data = {}): Data => ({
  name,
  kind: 'certificate',
  purpose: `HTTPS ${cert.names[0] ?? name}`,
  ...(cert.names.length ? { subject: cert.names[0], san: [...cert.names] } : {}),
  ...(cert.self_signed ? { self_signed: true } : {}),
  ...valuesOf(cert),
  ...more,
})

type Source = { at: string | CertOnline; error?: string; cert?: CertInfo; skipped?: boolean; address?: string; trusted?: boolean; nameOk?: boolean }
type Scenario = {
  record: string
  /** none: the ledger has no such record */
  data?: Data
  sources: Source[]
  state: string
  notes?: string[]
  /** the certificate the check chose */
  cert?: CertInfo
  problem?: boolean
  other?: string
  sinceDays?: number
}

export function createCertsMock(count: number, show: ReadonlySet<string>, rows: () => Data[], writeModePR = false) {
  const records: Data[] = [
    { name: CA_RECORD, kind: 'ca', purpose: 'Public CA', subject: 'C=US, O=Example Trust, CN=Example R3', expires: day(900) },
    { name: 'example-g2', kind: 'ca', purpose: 'Public CA', subject: 'C=US, O=Example Trust Two, CN=Example G2', expires: day(2000) },
  ]
  const scenarios: Scenario[] = []
  const onHost = (name: string): CertOnline => ({ host: name, connect: '127.0.0.1' })
  const path = (name: string, n = '') => `/srv/certs/${name}${n}/fullchain.pem`
  type Options = { manual?: boolean; ledger?: Data | null; served?: CertInfo; filed?: CertInfo }
  /** A monitor of one site with a file and a check on the server itself; returns its certificate. */
  function site(record: string, state: string, days: number, o: Options & Partial<Omit<Scenario, 'record'>> = {}) {
    const host = `${record.replace(/^cert-/, '')}.example.org`
    const cert = o.cert ?? certificate(record, [host], days)
    const data = o.ledger === null ? undefined : recordFor(record, cert, { source: o.manual ? 'manual' : CERT_MODULE, ...o.ledger })
    if (data) records.push(data)
    scenarios.push({
      record,
      data,
      state,
      cert,
      sources: o.sources ?? [
        { at: path(record), cert: o.filed ?? cert },
        { at: onHost(host), cert: o.served ?? cert, address: '127.0.0.1', trusted: true, nameOk: true },
      ],
      notes: o.notes,
      problem: o.problem ?? (!PROBLEM_FREE.includes(state) && state !== 'manual'),
      other: o.other,
      sinceDays: o.sinceDays,
    })
    return cert
  }
  /** What the ledger still holds from the certificate before this one. */
  const before = (record: string, expires: number): Data => ({ ...valuesOf(certificate(record + '-previous', [], expires)) })

  site('cert-www', 'ok', 61)
  site('cert-api', 'updated', 88, { sinceDays: 0 })
  // kept by hand: matching, differing, and one only a person can confirm
  site('cert-shop', 'manual', 47, { manual: true })
  site('cert-blog', 'manual', 52, { manual: true, sources: [{ at: onHost('blog.example.org'), cert: certificate('cert-blog', ['blog.example.org'], 52), address: '127.0.0.1', trusted: true, nameOk: true }] })
  site('cert-docs', 'manual', 80, { manual: true, ledger: before('cert-docs', 9), problem: true })
  site('cert-cdn', 'manual', 40, { manual: true, sources: [{ at: { host: 'cdn.example.org' }, cert: certificate('cert-cdn', ['cdn.example.org'], 40), address: '203.0.113.20', trusted: true, nameOk: true }] })
  const wildcard = certificate('cert-wildcard', ['*.apps.example.org', 'apps.example.org'], 33)
  site('cert-wildcard', 'manual', 33, { manual: true, cert: wildcard, sources: [{ at: path('cert-wildcard'), cert: wildcard }], notes: ['file_only'] })
  records.push(recordFor('cert-wildcard-old', certificate('cert-wildcard-old', ['*.apps.example.org', 'apps.example.org'], 4), { source: 'manual' }))

  // notes
  const fileOnly = certificate('cert-radius', ['radius.example.org'], 120)
  site('cert-radius', 'ok', 120, { cert: fileOnly, sources: [{ at: path('cert-radius'), cert: fileOnly }, { at: path('cert-radius', '-backup'), cert: certificate('cert-radius-old', ['radius.example.org'], 130) }], notes: ['file_only', 'files_differ'] })
  const lb = certificate('cert-lb', ['lb.example.org'], 66)
  site('cert-lb', 'ok', 66, {
    cert: lb,
    notes: ['addresses_differ'],
    sources: [
      { at: { host: 'lb.example.org', connect: '198.51.100.11' }, cert: lb, address: '198.51.100.11', trusted: true, nameOk: true },
      { at: { host: 'lb.example.org', connect: '198.51.100.12', port: 8443 }, cert: certificate('cert-lb-2', ['lb.example.org'], 75), address: '198.51.100.12', trusted: true, nameOk: true },
      { at: { host: 'lb.example.org', connect: '2001:db8::12' }, skipped: true, address: '2001:db8::12' },
    ],
  })
  site('cert-intranet', 'ok', 200, { cert: certificate('cert-intranet', ['intranet.example.org'], 200, { issuer: 'CN=Example Unlisted CA,O=Example Trust,C=US' }), notes: ['issuer_record_missing'] })

  // every error of a file and of an address
  const failing = (record: string, errors: string[], at: (i: number) => string | CertOnline, sinceDays: number) =>
    site(record, 'read_failed', 58, { sinceDays, sources: errors.map((error, i) => ({ at: at(i), error })) })
  failing('cert-mail', ['file_missing'], () => path('cert-mail', '-removed'), 3)
  scenarios[scenarios.length - 1].sources.unshift({ at: path('cert-mail'), cert: certificate('cert-mail', ['mail.example.org'], 58) })
  failing('cert-exports', ['not_allowed', 'not_collected', 'not_regular', 'too_large', 'has_other_content', 'no_certificate', 'parse_failed'], (i) => path('cert-exports', `-${i + 1}`), 2)
  failing('cert-gateway', ['dns', 'refused', 'timeout', 'not_tls', 'address_not_allowed', 'not_finished', 'other'], (i) => ({ host: `gw${i + 1}.example.org`, port: 8443 }), 1)

  const renewed = certificate('cert-vpn', ['vpn.example.org'], 85)
  const older = certificate('cert-vpn-served', ['vpn.example.org'], 6)
  site('cert-vpn', 'not_served', 6, { cert: older, filed: renewed, served: older, ledger: { ...valuesOf(renewed) }, sinceDays: 2 })
  site('cert-static', 'other_certificate', 70, { served: certificate('cert-static-cdn', ['static.example.org'], 110), sinceDays: 5 })
  const untrusted = certificate('cert-staging', ['staging.example.org'], 45)
  site('cert-staging', 'untrusted', 45, { ledger: before('cert-staging', 12), sources: [{ at: { host: 'staging.example.org' }, cert: untrusted, address: '203.0.113.30', trusted: false, nameOk: false }], cert: untrusted })

  // accepting is refused: an address serves the certificate untrusted, and the sources hold different ones
  const portal = certificate('cert-portal', ['portal.example.org', 'sso.example.org'], 90)
  site('cert-portal', 'names_differ', 90, { cert: portal, ledger: { ...before('cert-portal', 13), subject: 'portal.example.org', san: ['portal.example.org'] }, sources: [{ at: { host: 'portal.example.org' }, cert: portal, address: '203.0.113.31', trusted: false, nameOk: false }] })
  const share = certificate('cert-share', ['share.example.org', 'files.example.org'], 88)
  const shareOld = certificate('cert-share-served', ['share.example.org'], 9)
  site('cert-share', 'names_differ', 9, { cert: share, ledger: { ...valuesOf(shareOld), subject: 'share.example.org', san: ['share.example.org'] }, sources: [{ at: path('cert-share'), cert: share }, { at: onHost('share.example.org'), cert: shareOld, address: '127.0.0.1', trusted: true, nameOk: true }] })

  // what a person can accept
  const relay = certificate('cert-relay', ['192.0.2.40'], 365, { self_signed: true })
  site('cert-relay', 'new_self_signed', 365, { cert: relay, ledger: before('cert-relay', 20), sources: [{ at: { host: '192.0.2.40' }, cert: relay, address: '192.0.2.40', nameOk: true }] })
  const two = certificate('cert-git', ['git.example.org', 'registry.example.org'], 75)
  site('cert-git', 'names_differ', 75, { cert: two, ledger: { ...before('cert-git', 15), subject: 'git.example.org', san: ['git.example.org'] } })
  site('cert-firewall', 'no_names', 150, { ledger: { ...before('cert-firewall', 30), subject: 'tbd', san: [] } })
  site('cert-ldap', 'self_signed_differs', 140, { cert: certificate('cert-ldap', ['ldap.example.org'], 140, { self_signed: true }), ledger: { ...before('cert-ldap', 25), self_signed: false } })
  site('cert-crm', 'issuer_differs', 89, { cert: certificate('cert-crm', ['crm.example.org'], 89, { issuer: 'CN=Other CA G2,O=Other Authority,C=US' }), ledger: { ...before('cert-crm', 11), issuer: CA_RECORD } })
  site('cert-wiki', 'issuer_differs', 89, { cert: certificate('cert-wiki', ['wiki.example.org'], 89, { issuer: 'CN=Example G2,O=Example Trust Two,C=US' }), ledger: { ...before('cert-wiki', 11), issuer: CA_RECORD } })

  const copy = certificate('cert-status', ['status.example.org'], 64)
  records.push(recordFor('cert-status-copy', copy, { source: 'manual' }))
  site('cert-status', 'duplicate', 64, { cert: copy, other: 'cert-status-copy', ledger: before('cert-status', 5) })
  site('cert-next', 'not_yet_valid', 120, { cert: certificate('cert-next', ['next.example.org'], 120, { not_before: iso(day(3)) }), ledger: before('cert-next', 14) })
  site('cert-removed', 'record_missing', 60, { ledger: null })
  site('cert-retired', 'revoked', 2, { ledger: { revoked: day(-20) } })
  site('cert-directory', 'other_source', 90, { ledger: { source: 'entra' } })
  site('cert-locked', 'write_refused', 83, { ledger: before('cert-locked', 8), sinceDays: 1 })

  // no longer checked, without a monitor, and files without a record
  records.push(recordFor('cert-forgotten', certificate('cert-forgotten', ['forgotten.example.org'], 19), { source: CERT_MODULE }))
  const spare = certificate('cert-spare', ['spare.example.org'], 55)
  records.push(recordFor('cert-spare', spare, { source: 'manual' }))
  const loose: { path: string; cert?: CertInfo; error?: string; suggest?: string[] }[] = [
    { path: path('spare'), cert: spare, suggest: ['cert-spare'] },
    { path: path('unknown'), cert: certificate('unknown', ['unknown.example.org', 'www.unknown.example.org'], 44) },
    { path: path('broken'), error: 'has_other_content' },
  ]

  // MOCK_CERTS: ordinary sites up to that many, most up to date, some by hand, a few failing
  for (let i = 1; scenarios.length < Math.min(count, 200); i++) {
    const record = `cert-site-${String(i).padStart(3, '0')}`
    const days = 20 + ((i * 7) % 340)
    if (i % 17 === 0) failing(record, ['timeout'], () => ({ host: `site-${String(i).padStart(3, '0')}.example.org` }), i % 5)
    else if (i % 11 === 0) site(record, 'manual', days, { manual: true })
    else site(record, 'ok', days)
  }

  // ---- the settings and the results ----------------------------------------------------------------------------------------
  const monitorOf = (s: Scenario): CertMonitor => {
    const files = s.sources.flatMap((x) => (typeof x.at === 'string' ? [x.at] : []))
    const online = s.sources.flatMap((x) => (typeof x.at === 'string' ? [] : [x.at]))
    return { record: s.record, ...(files.length ? { files } : {}), ...(online.length ? { online } : {}) }
  }
  let settings: Data = {
    sync_at: ['03:00'],
    ...(show.has('paused') ? { paused: true } : {}),
    ...(show.has('empty') ? {} : { certificates: scenarios.map(monitorOf) }),
  }
  const versionOf = (s: Data) => createHash('sha256').update(JSON.stringify(s)).digest('hex').slice(0, 16)
  const target = (o: CertOnline) => `${o.host}:${o.port ?? 443}`

  /** Collects each certificate of a report once. */
  function certList() {
    const certs: CertInfo[] = []
    const add = (c?: CertInfo) => {
      if (!c) return undefined
      const i = certs.findIndex((x) => x.fingerprint === c.fingerprint)
      return i >= 0 ? i : certs.push(c) - 1
    }
    return { certs, add }
  }

  const differing = (data: Data | undefined, values: Record<string, string>) =>
    data ? Object.keys(values).filter((k) => String(data[k] ?? '').toLowerCase() !== values[k].toLowerCase()) : []

  /** A check as the report carries it; `known` are the sources it has results for. */
  function checkOf(s: Scenario, monitor: CertMonitor, data: Data | undefined, list: ReturnType<typeof certList>): CertCheck {
    const known = new Map(s.sources.map((x) => [typeof x.at === 'string' ? x.at : JSON.stringify(x.at), x]))
    const source = (kind: 'file' | 'online', key: string, to: string): CertSource => {
      const x: Source = known.get(key) ?? { at: to, cert: s.cert, ...(kind === 'online' ? { address: '127.0.0.1', trusted: true, nameOk: true } : {}) }
      return {
        kind,
        target: to,
        ...(x.address ? { address: x.address } : {}),
        ...(x.error ? { error: x.error } : {}),
        ...(x.skipped ? { skipped: true } : {}),
        ...(x.cert ? { cert: list.add(x.cert) } : {}),
        ...(x.trusted === undefined ? {} : { trusted: x.trusted }),
        ...(x.nameOk === undefined ? {} : { name_ok: x.nameOk }),
      }
    }
    // the states that end before a certificate is chosen carry neither values nor a certificate
    const chosen = ['ok', 'updated', 'manual', 'not_served', 'other_certificate', 'new_self_signed', 'not_yet_valid', 'duplicate', 'write_refused'].includes(s.state) ? s.cert : undefined
    const values = chosen ? valuesOf(chosen) : undefined
    return {
      record: s.record,
      state: s.state,
      ...(s.notes ? { notes: s.notes } : {}),
      ...(s.problem ? { problem: true } : {}),
      since: new Date(Date.now() - (s.sinceDays ?? (s.problem ? 4 : 30)) * DAY).toISOString(),
      ...(values ? { values, changed: differing(data, values), cert: list.add(chosen) } : {}),
      ...(s.other ? { other: s.other } : {}),
      sources: [...(monitor.files ?? []).map((f) => source('file', f, f)), ...(monitor.online ?? []).map((o) => source('online', JSON.stringify(o), target(o)))],
    }
  }

  const monitors = (): CertMonitor[] => settings.certificates ?? []
  const byRecord = new Map(scenarios.map((s) => [s.record, s]))

  function report(checks: CertCheck[], list: ReturnType<typeof certList>, version: string, at: number): CertsDetail {
    const found: CertFound[] = [
      ...loose.map((f) => ({ path: f.path, ...(f.error ? { error: f.error } : {}), ...(f.cert ? { cert: list.add(f.cert) } : {}), ...(f.suggest ? { suggest: f.suggest } : {}) })),
      // the monitored files are found too, so that removing a monitor lists its file again
      ...scenarios.flatMap((s) => s.sources.flatMap((x) => (typeof x.at === 'string' && x.cert && !x.error ? [{ path: x.at, cert: list.add(x.cert), suggest: [s.record] }] : []))),
    ]
    const time = new Date(at).toISOString()
    return { version, finished: time, seen: time, certs: list.certs, checks, found, allow: ['/srv/certs/*/fullchain.pem'] }
  }

  let lastRun = Date.now() - (show.has('stale') ? 3 * DAY : 3 * 3600_000)
  let detail: CertsDetail | null = null
  if (!show.has('never')) {
    const list = certList()
    const checks = monitors().map((m) => checkOf(byRecord.get(m.record)!, m, byRecord.get(m.record)!.data, list))
    detail = report(checks, list, versionOf(settings), lastRun)
  }
  if (show.has('outdated')) {
    records.push(recordFor('cert-added', certificate('cert-added', ['added.example.org'], 90), { source: 'manual' }))
    settings = { ...settings, certificates: [...monitors(), { record: 'cert-added', online: [onHost('added.example.org')] }] }
  }

  // ---- a pretended check -----------------------------------------------------------------------------------------------------
  let requested: { id: string; at: number } | null = null

  function run() {
    const list = certList()
    const previous = new Map((detail?.checks ?? []).map((c) => [c.record, c]))
    const checks = monitors().map((m) => {
      const data = rows().find((r) => r.name === m.record)
      const s: Scenario = byRecord.get(m.record) ?? { record: m.record, sources: [], state: 'ok', cert: certificate(m.record, data?.san ?? [String(data?.subject ?? m.record)], 60) }
      const source = String(data?.source ?? '')
      const manual = source === '' || source === 'manual'
      const sources = checkOf(s, m, data, certList()).sources
      const matches = !!data && !!s.cert && data.fingerprint === s.cert.fingerprint
      let state = s.state
      if (!data) state = 'record_missing'
      else if (data.revoked) state = 'revoked'
      else if (!manual && source !== CERT_MODULE) state = 'other_source'
      else if (sources.some((x) => x.error)) state = 'read_failed'
      // a problem stays until the record shows the certificate
      else if (matches) state = manual ? 'manual' : 'ok'
      else if (['ok', 'updated', 'manual', 'read_failed', 'record_missing', 'revoked', 'other_source'].includes(state)) {
        state = manual ? 'manual' : 'updated'
        if (!manual) Object.assign(data, valuesOf(s.cert!))
      }
      const values = data && s.cert ? valuesOf(s.cert) : {}
      const problem = state === 'manual' ? differing(data, values).length > 0 : !PROBLEM_FREE.includes(state)
      const next = checkOf({ ...s, state, problem, other: state === 'duplicate' ? s.other : undefined, notes: m.online ? s.notes?.filter((n) => n !== 'file_only') : ['file_only'] }, m, data, list)
      const old = previous.get(m.record)
      next.since = old?.state === state ? old.since : new Date().toISOString()
      return next
    })
    lastRun = Date.now()
    detail = report(checks, list, versionOf(settings), lastRun)
  }

  function finishRun() {
    if (requested && !settings.paused && Date.now() - requested.at >= RUN_MS) {
      requested = null
      run()
    }
  }

  return {
    records,
    /** The entry of GET /api/modules. */
    view() {
      finishRun()
      const checks = detail?.checks ?? []
      const counts = { created: 0, updated: checks.filter((c) => c.state === 'updated').length, revoked: 0, sent: 0, checked: checks.length, problems: checks.filter((c) => c.problem).length }
      const at = new Date(lastRun).toISOString()
      const failed = show.has('stale')
      const last = show.has('never') && !detail ? null : { started: at, finished: at, status: failed ? 'failed' : 'ok', counts, ...(failed ? { error: 'the module could not reach Rackbook' } : {}) }
      return {
        name: CERT_MODULE, type: 'certs', token: 'certs-sync', tokenStatus: 'active', readOnly: false, collection: 'credentials', fields: CERT_MODULE_FIELDS, directPush: true,
        settings, version: versionOf(settings), paused: !!settings.paused, status: last ? last.status : 'never', lastRun: last, lastOk: last ? at : null, runs: last ? [last] : [],
        runRequest: requested ? { id: requested.id, requested: new Date(requested.at).toISOString(), by: 'editor@example.com' } : null,
        schedule: { times: settings.sync_at ?? ['03:00'], timezone: settings.timezone ?? 'UTC', default: !settings.sync_at },
        nextRun: settings.paused ? null : new Date(Date.now() + DAY / 2).toISOString(), due: false,
        keys: ['paused', 'sync_at', 'timezone', 'certificates'], problems: counts.problems, toHandOver: checks.filter((c) => c.state === 'manual').length,
        stale: failed && !settings.paused,
      }
    },
    checks(): CertsDetail | null {
      finishRun()
      return detail
    },
    save(body: { version?: string; settings?: Data }): { status: number; body: unknown } {
      if (body.version !== versionOf(settings)) return { status: 409, body: { error: 'conflict', message: 'the settings changed', current: { settings, version: versionOf(settings) } } }
      const next = body.settings ?? {}
      const changed = versionOf(next) !== versionOf(settings)
      if (writeModePR) return { status: 200, body: { name: CERT_MODULE, changed, pullRequest: changed } }
      settings = structuredClone(next)
      return { status: 200, body: { name: CERT_MODULE, changed, commit: changed ? versionOf(next).slice(0, 7) : undefined, settings, version: versionOf(settings) } }
    },
    requestRun(): { status: number; body: unknown } {
      if (settings.paused) return { status: 409, body: { error: 'paused', message: 'the module is paused; resume it first' } }
      requested = { id: String(Date.now()), at: Date.now() }
      return { status: 200, body: { runRequest: { id: requested.id, requested: new Date(requested.at).toISOString() } } }
    },
    /** Answers the waiting request at once (checks). */
    runNow: run,
  }
}
