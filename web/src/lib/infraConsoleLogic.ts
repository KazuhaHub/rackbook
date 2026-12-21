// The parts of the remote console that need no browser: the types, the rules for arguments, the event-stream parser and the words for refusals.
// Kept apart from infraConsole.ts so that scripts/check-console-logic.mts can load it.

/** The console of one machine (GET /api/infra/hosts/{name}/console). */
export type ConsoleState = 'listening' | 'not_listening' | 'hub_unavailable'
/** One entry of the catalog the server offers. */
export type ConsoleCatalogEntry = { name: string; cancellable?: boolean }
export type ConsoleInfo = {
  state: ConsoleState
  /** the sign-in is recent enough to run an action */
  fresh: boolean
  freshUntil?: string
  signedInAt?: string
  maxAgeSeconds: number
  /** how a fresh sign-in is renewed: sso, passkey or local, and where (internal/auth/reauth.go) */
  method?: string
  signin?: string
  /** why it cannot be renewed (no_second_factor: a local account must add an authenticator first) */
  reason?: string
  actions?: (ConsoleCatalogEntry | string)[]
}

/** The body of POST /api/infra/hosts/{name}/console/run. */
export type RunBody = { action: string; args?: Record<string, unknown>; confirm?: boolean }

export type PackageRow = { name: string; current?: string; candidate?: string; origin?: string }
export type DoneError = { code: string; message?: string; reason?: string }
export type DoneEvent = {
  type: 'done'
  ok: boolean
  exit?: number
  tookMs?: number
  truncated?: boolean
  result?: Record<string, unknown>
  error?: DoneError
}
/** What the stream carries: see docs/api.md. "wait" only keeps the connection alive. */
export type ConsoleEvent =
  | { type: 'started'; ref?: string; session?: string }
  | { type: 'output'; data: string }
  | { type: 'wait' }
  | DoneEvent
  | { type: 'lost'; truncated?: boolean }
  | { type: 'ended'; reason?: string; truncated?: boolean }
// ---- the actions ---------------------------------------------------------------------------

export type ActionGroup = { id: 'service' | 'logs' | 'packages' | 'power'; actions: string[] }
export const ACTION_GROUPS: ActionGroup[] = [
  { id: 'service', actions: ['unit.status', 'unit.restart'] },
  { id: 'logs', actions: ['journal.tail'] },
  { id: 'packages', actions: ['apt.update', 'apt.upgradable', 'apt.upgrade', 'packages.repair'] },
  { id: 'power', actions: ['system.reboot'] },
]

/** What the page knows about each action (the agent's list in docs/fleet/console.md). */
export const ACTION_INFO: Record<string, { cancellable: boolean; confirm: boolean; changesMachine: boolean }> = {
  'unit.status': { cancellable: true, confirm: false, changesMachine: false },
  'unit.restart': { cancellable: true, confirm: false, changesMachine: true },
  'journal.tail': { cancellable: true, confirm: false, changesMachine: false },
  'apt.update': { cancellable: true, confirm: false, changesMachine: false },
  'apt.upgradable': { cancellable: true, confirm: false, changesMachine: false },
  'apt.upgrade': { cancellable: false, confirm: true, changesMachine: true },
  'packages.repair': { cancellable: false, confirm: true, changesMachine: true },
  'system.reboot': { cancellable: false, confirm: true, changesMachine: true },
}

/** The catalog names the server offers; undefined when it did not send a list (everything is then allowed). */
export function offeredActions(info: ConsoleInfo | undefined): Set<string> | undefined {
  if (!info?.actions || info.actions.length === 0) return undefined
  return new Set(info.actions.map((a) => (typeof a === 'string' ? a : a.name)))
}

/** Can this action be stopped once it runs? The server's catalog wins over the built-in list. */
export function isCancellable(info: ConsoleInfo | undefined, action: string): boolean {
  const entry = info?.actions?.find((a) => typeof a !== 'string' && a.name === action) as ConsoleCatalogEntry | undefined
  if (entry && typeof entry.cancellable === 'boolean') return entry.cancellable
  return ACTION_INFO[action]?.cancellable ?? false
}

// ---- arguments (the rules of docs/fleet/console.md) ------------------------------------------

export const PRIORITIES = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']
export const UNIT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,199}\.(service|socket|timer|mount|target|path)$/
export const DEFAULT_LINES = 200
export const MAX_LINES = 1000

export type ArgError = 'unit_required' | 'unit_invalid' | 'service_only' | 'lines_invalid' | null

/** A unit name; `serviceOnly` for a restart, `optional` for the log filter. */
export function unitError(unit: string, opts: { serviceOnly?: boolean; optional?: boolean } = {}): ArgError {
  const u = unit.trim()
  if (u === '') return opts.optional ? null : 'unit_required'
  if (!UNIT_PATTERN.test(u)) return 'unit_invalid'
  if (opts.serviceOnly && !u.endsWith('.service')) return 'service_only'
  return null
}

/** The number of log lines: empty means the default (200), otherwise a whole number from 1 to 1000. */
export function linesError(lines: string): ArgError {
  const s = lines.trim()
  if (s === '') return null
  if (!/^[0-9]{1,5}$/.test(s)) return 'lines_invalid'
  const n = Number(s)
  return n >= 1 && n <= MAX_LINES ? null : 'lines_invalid'
}

/** A priority is a name from the list, a digit 0 to 7, or empty (any). */
export function priorityOk(p: string): boolean {
  return p === '' || PRIORITIES.includes(p) || /^[0-7]$/.test(p)
}

/** The arguments of a journal.tail request: only what was filled in. */
export function journalArgs(form: { lines: string; unit: string; priority: string }): Record<string, unknown> {
  const args: Record<string, unknown> = {}
  if (form.lines.trim() !== '') args.lines = Number(form.lines.trim())
  if (form.unit.trim() !== '') args.unit = form.unit.trim()
  if (form.priority !== '') args.priority = form.priority
  return args
}

// ---- the event stream -------------------------------------------------------------------------

/**
 * A parser for the body of a text/event-stream answer: events are `data: <json>` lines ended by an empty line.
 * Feed it text as it arrives; it returns the events completed by that text. A comment line (":...") and a field other than
 * "data" are ignored; several data lines of one event are joined with a newline; a payload that is not a JSON object with a
 * string "type" is dropped.
 */
export class SSEParser {
  private buf = ''
  private data: string[] = []

  push(chunk: string): ConsoleEvent[] {
    // a "\r" at the very end waits for the next chunk, which may start with the "\n" of the same line end
    this.buf += chunk
    const out: ConsoleEvent[] = []
    for (;;) {
      const m = /\r\n|\n|\r/.exec(this.buf)
      if (!m || (m[0] === '\r' && m.index === this.buf.length - 1)) break
      const line = this.buf.slice(0, m.index)
      this.buf = this.buf.slice(m.index + m[0].length)
      if (line === '') {
        const ev = this.dispatch()
        if (ev) out.push(ev)
      } else if (line.startsWith(':')) {
        continue
      } else {
        const i = line.indexOf(':')
        const field = i < 0 ? line : line.slice(0, i)
        if (field !== 'data') continue
        let value = i < 0 ? '' : line.slice(i + 1)
        if (value.startsWith(' ')) value = value.slice(1)
        this.data.push(value)
      }
    }
    return out
  }

  /** The stream ended: an event that was not followed by an empty line is still complete. */
  end(): ConsoleEvent[] {
    const out: ConsoleEvent[] = []
    if (this.buf !== '') {
      out.push(...this.push('\n'))
    }
    const ev = this.dispatch()
    if (ev) out.push(ev)
    return out
  }

  private dispatch(): ConsoleEvent | null {
    if (this.data.length === 0) return null
    const raw = this.data.join('\n')
    this.data = []
    try {
      const v = JSON.parse(raw)
      if (v && typeof v === 'object' && !Array.isArray(v) && typeof v.type === 'string') return v as ConsoleEvent
    } catch {
      // not JSON: dropped
    }
    return null
  }
}

/** The events that end a stream. */
export const isTerminal = (e: ConsoleEvent) => e.type === 'done' || e.type === 'lost' || e.type === 'ended'

// ---- what a refusal or a failure means -----------------------------------------------------------

/** What the two functions below read of an ApiError (the class itself needs the browser). */
export type ErrorLike = { code: string; message: string; body?: any; unreachable: boolean }

/** The refusal reasons the server adds to a `refused` answer of the agent. */
export const REFUSED_REASONS = ['config_run', 'cooldown', 'console_busy', 'ending'] as const
const FAILURE_CODES = ['refused', 'denied', 'busy', 'timeout', 'failed', 'not_found', 'bad_request', 'internal']

/** The key of the sentence for an action that ended with an error: a refusal is told by its reason. */
export function failureKey(err: DoneError | undefined): string {
  if (!err) return 'failed'
  if (err.code === 'refused' && err.reason && (REFUSED_REASONS as readonly string[]).includes(err.reason)) return err.reason
  return FAILURE_CODES.includes(err.code) ? err.code : 'other'
}

/** The key of the sentence for a JSON error before the stream began. */
export function errorKey(e: ErrorLike): string {
  const reason = typeof e.body?.reason === 'string' ? e.body.reason : ''
  switch (e.code) {
    case 'fresh_signin_required':
    case 'fresh_signin_unavailable':
    case 'not_listening':
    case 'busy':
    case 'read_only':
    case 'audit_unavailable':
    case 'confirm_required':
    case 'bad_request':
    case 'not_found':
    case 'forbidden':
    case 'agent_refused':
    case 'too_many':
      return e.code
    case 'hub_unavailable':
      return 'hub_unavailable'
    case 'host_key':
      return reason === 'missing' || reason === 'not_in_sops_rule' || reason === 'not_this_host' ? `host_key_${reason}` : 'host_key'
    default:
      return e.unreachable ? 'unreachable' : 'other'
  }
}

/** The small detail line under a sentence: the reason code or the agent's own words. */
export function errorDetail(e: ErrorLike): string {
  const parts: string[] = []
  const b = e.body ?? {}
  for (const k of ['reason', 'detail']) if (typeof b[k] === 'string' && b[k] !== '') parts.push(b[k])
  if (e.message && e.code !== 'unreachable') parts.push(e.message)
  return [...new Set(parts)].join(' · ')
}

// ---- results ---------------------------------------------------------------------------------

/** The upgradable packages of an apt.upgradable result: a defensive read of {packages, total, more}. */
export function readPackages(result: Record<string, unknown> | undefined): { rows: PackageRow[]; total?: number; more: boolean } | null {
  if (!result || !Array.isArray(result.packages)) return null
  const rows: PackageRow[] = []
  for (const p of result.packages) {
    if (p && typeof p === 'object' && typeof (p as any).name === 'string') {
      const o = p as Record<string, unknown>
      rows.push({
        name: o.name as string,
        current: typeof o.current === 'string' ? o.current : '',
        candidate: typeof o.candidate === 'string' ? o.candidate : '',
        origin: typeof o.origin === 'string' ? o.origin : '',
      })
    }
  }
  return { rows, total: typeof result.total === 'number' ? result.total : undefined, more: result.more === true }
}

/** Appends output, keeping at most `max` characters (the end of it); `cut` says the start was dropped. */
export function appendOutput(cur: { text: string; cut: boolean }, add: string, max: number): { text: string; cut: boolean } {
  const text = cur.text + add
  return text.length > max ? { text: text.slice(text.length - max), cut: true } : { text, cut: cur.cut }
}

/** "0.4", "12" or "95": seconds, for a time taken in milliseconds. */
export function secondsText(ms: number): string {
  const s = ms / 1000
  return s < 10 ? s.toFixed(1) : String(Math.round(s))
}

/** Where a person signs in again for a fresh sign-in, coming back to this page. */
export function freshSignInUrl(returnTo: string): string {
  return `/auth/oidc/start?fresh=1&return=${encodeURIComponent(returnTo)}`
}

/** Is the sign-in still fresh now? The server says so at the last poll, and `freshUntil` may have passed since. */
export function stillFresh(info: Pick<ConsoleInfo, 'fresh' | 'freshUntil'>, now: number): boolean {
  if (!info.fresh) return false
  if (!info.freshUntil) return true
  const until = Date.parse(info.freshUntil)
  return Number.isNaN(until) || until > now
}
