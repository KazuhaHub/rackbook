// What the home page says needs attention. Imports only relative .ts files so scripts/check-console-logic.mts can test it.
import { isBadResult } from './applyState.ts'
import type { Cert, Hub, HostList, HubState, InfraHost } from './infra.ts'
import type { ModuleView } from './modules.ts'
import type { CheckResult, ExpiringResult } from './types.ts'

export type SourceKey = 'hosts' | 'certs' | 'check' | 'expiry' | 'modules'
export type Source<T> = { state: 'loading' } | { state: 'error' } | { state: 'ok'; data: T }

/** A source left out is one the person may not see: it is neither asked nor mentioned. */
export type Sources = {
  hosts?: Source<HostList>
  certs?: Source<{ hub: Hub; certs: Cert[] }>
  check: Source<CheckResult>
  expiry?: Source<ExpiringResult>
  modules?: Source<(Pick<ModuleView, 'name' | 'status'> & Partial<Pick<ModuleView, 'problems' | 'toHandOver' | 'stale'>>)[]>
}

export type AttentionKind = 'hub' | 'repo' | 'hostsFailed' | 'certs' | 'certChecks' | 'check' | 'expired' | 'modules' | 'modulesStale' | 'noReport' | 'silent' | 'behind' | 'certHandover' | 'expiring'
export type AttentionItem = {
  kind: AttentionKind
  level: 'bad' | 'warn'
  href: string
  count: number
  names: string[]
  hub?: { state: HubState; ageSeconds: number }
  error?: string
}

export type Attention = { items: AttentionItem[]; pending: SourceKey[]; failed: SourceKey[]; checked: SourceKey[]; allClear: boolean }

/** A report this much older than the hub's status file means the host has gone silent. */
const SILENT_MS = 24 * 3600_000

/** Data older than this, a few polls, says nothing about now. */
export const MAX_AGE_MS = 3 * 60_000

type Polled<D> = { data?: D; isError: boolean; fetchStatus: string }

/** A query as a source. A failed or paused request and old data must not produce the all-clear. */
export function sourceOf<D>(q: Polled<D> & { dataUpdatedAt: number }, now: number): Source<D> {
  if (q.isError) return { state: 'error' }
  if (q.data === undefined || q.fetchStatus === 'paused' || now - q.dataUpdatedAt > MAX_AGE_MS) return { state: 'loading' }
  return { state: 'ok', data: q.data }
}

/** The host list when what it says about the hosts is current: a failed refetch keeps the last data around. */
export function currentHosts(q: Polled<HostList>): HostList | undefined {
  return q.isError || q.fetchStatus === 'paused' || q.data?.hub.state !== 'ok' ? undefined : q.data
}

export type HostCondition = 'failed' | 'noReport' | 'silent' | 'behind'

/** The one thing to say about a host, the same on the home page and in the /infra filter. */
export function hostCondition(h: Pick<InfraHost, 'managed' | 'report' | 'behind' | 'commitUnknown'>, hubTime: string | undefined): HostCondition | null {
  const r = h.report
  if (!r) return h.managed ? 'noReport' : null
  if (isBadResult(r.result)) return 'failed'
  if (Date.parse(hubTime ?? '') - Date.parse(r.receivedAt || r.time) > SILENT_MS) return 'silent'
  // an applied commit that is not in the clone does not show the host is behind
  return h.behind && !h.commitUnknown ? 'behind' : null
}

const data = <T>(s: Source<T> | undefined) => (s?.state === 'ok' ? s.data : undefined)

/** The page of the one module concerned, else the list. */
const moduleHref = (mods: { name: string }[], filter?: string) =>
  mods.length === 1 ? `/modules/${encodeURIComponent(mods[0].name)}${filter ? `?filter=${filter}` : ''}` : '/modules'

export function attention(sources: Sources): Attention {
  const bad: AttentionItem[] = []
  const warn: AttentionItem[] = []
  const add = (to: AttentionItem[], kind: AttentionKind, href: string, names: string[], count = names.length, more?: Partial<AttentionItem>) => {
    if (count > 0) to.push({ kind, level: to === bad ? 'bad' : 'warn', href, count, names, ...more })
  }

  const hosts = data(sources.hosts)
  const certs = data(sources.certs)
  // without a status file there is no hub to be out of date: hosts and certificates are then not asked
  const unconfigured = (k: SourceKey) => (k === 'hosts' && !!hosts?.hub.unconfigured) || (k === 'certs' && !!certs?.hub.unconfigured)
  const hub = [hosts?.hub, certs?.hub].find((h) => h && h.state !== 'ok' && !h.unconfigured)
  if (hub) add(bad, 'hub', '/infra', [], 1, { hub: { state: hub.state, ageSeconds: hub.ageSeconds } })
  if (hosts?.repo.error) add(bad, 'repo', '/infra', [], 1, { error: hosts.repo.error })

  // nothing about hosts or certificates is derived from a hub whose data is not current
  if (hosts && !hub && !hosts.hub.unconfigured) {
    const by: Record<HostCondition, string[]> = { failed: [], noReport: [], silent: [], behind: [] }
    for (const h of hosts.hosts) {
      const c = hostCondition(h, hosts.hub.time)
      if (c) by[c].push(h.name)
    }
    add(bad, 'hostsFailed', '/infra?status=failed', by.failed)
    add(warn, 'noReport', '/infra?status=noReport', by.noReport)
    add(warn, 'silent', '/infra', by.silent)
    add(warn, 'behind', '/infra?status=behind', by.behind)
  }
  if (certs && !hub) {
    const now = Date.parse(certs.hub.time ?? '')
    add(bad, 'certs', '/infra/certs', certs.certs.filter((c) => c.failing || Date.parse(c.notAfter ?? '') < now).map((c) => c.name))
  }

  const check = data(sources.check)
  if (check && !check.ok) add(bad, 'check', '/check', [], Math.max(check.errors.length, 1))
  const expiry = data(sources.expiry)
  if (expiry) {
    const labels = (status: string) => expiry.items.filter((i) => i.status === status).map((i) => i.label || i.id)
    add(bad, 'expired', '/expiring', labels('expired'))
    add(warn, 'expiring', '/expiring', labels('expiring'))
  }
  const mods = data(sources.modules) ?? []
  add(bad, 'modules', '/modules', mods.filter((m) => m.status === 'failed').map((m) => m.name))
  add(bad, 'modulesStale', moduleHref(mods.filter((m) => m.stale)), mods.filter((m) => m.stale).map((m) => m.name))
  // certificate modules: the count is of certificates, the names are of the modules; the link opens the list already filtered
  const certCount = (to: AttentionItem[], kind: AttentionKind, key: 'problems' | 'toHandOver', filter: string) => {
    const some = mods.filter((m) => (m[key] ?? 0) > 0)
    add(to, kind, moduleHref(some, filter), some.map((m) => m.name), some.reduce((n, m) => n + (m[key] ?? 0), 0))
  }
  certCount(bad, 'certChecks', 'problems', 'problem')
  certCount(warn, 'certHandover', 'toHandOver', 'manual')

  const order: AttentionKind[] = ['hub', 'repo', 'hostsFailed', 'certs', 'certChecks', 'check', 'expired', 'modules', 'modulesStale', 'noReport', 'silent', 'behind', 'certHandover', 'expiring']
  const items = [...bad, ...warn].sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind))

  const asked = (['hosts', 'certs', 'check', 'expiry', 'modules'] as const).filter((k) => sources[k] && !unconfigured(k))
  const at = (state: Source<unknown>['state']) => asked.filter((k) => sources[k]!.state === state)
  const pending = at('loading')
  const failed = at('error')
  return { items, pending, failed, checked: at('ok'), allClear: !items.length && !pending.length && !failed.length }
}
