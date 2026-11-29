import { bound, type Bounds, type SecretIntent, type SignInSettings } from '@/lib/signinApi'

/** Seconds of a duration such as 90m, 24h, 7d or 1h30m (the server's syntax), or undefined. */
export function parseDuration(s: string): number | undefined {
  const m = /^\s*(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?\s*$/.exec(s)
  if (!m || !s.trim()) return undefined
  const n = (x: string | undefined) => (x ? Number(x) : 0)
  return n(m[1]) * 86400 + n(m[2]) * 3600 + n(m[3]) * 60 + n(m[4])
}

/** A duration as the settings are written: whole days, hours or minutes where they are. */
export function formatDuration(sec: number): string {
  if (sec % 86400 === 0) return `${sec / 86400}d`
  if (sec % 3600 === 0) return `${sec / 3600}h`
  if (sec % 60 === 0) return `${sec / 60}m`
  return `${sec}s`
}

export type FieldKey = string

/** What is wrong with the draft, by key ("throttle.max"); empty when it can be previewed. */
export type Problems = Record<FieldKey, 'range' | 'duration' | 'required' | 'siteKey' | 'issuerUrl' | 'pair'>

const DURATIONS = ['local.invite_ttl', 'local.reset_ttl', 'local.reauth_window', 'throttle.window', 'lock.duration']
const NUMBERS = ['local.password_min_length', 'captcha.threshold', 'throttle.max', 'nist_cap', 'twofa_limits.totp_per_day', 'twofa_limits.passkey_path_per_hour']

export function valueAt(s: SignInSettings, key: string): unknown {
  return key.split('.').reduce<any>((o, p) => o?.[p], s)
}

export function setAt(s: SignInSettings, key: string, v: unknown): SignInSettings {
  const next = structuredClone(s) as any
  const parts = key.split('.')
  let o = next
  for (const p of parts.slice(0, -1)) o = o[p]
  o[parts[parts.length - 1]] = v
  return next
}

export function validate(s: SignInSettings, bounds: Bounds | undefined): Problems {
  const out: Problems = {}
  for (const k of NUMBERS) {
    const v = valueAt(s, k)
    const b = bound(bounds, k)
    if (typeof v !== 'number' || !Number.isInteger(v) || (b && (v < b.min || v > b.max))) out[k] = 'range'
  }
  for (const k of DURATIONS) {
    const sec = parseDuration(String(valueAt(s, k)))
    const b = bound(bounds, k)
    if (sec === undefined) out[k] = 'duration'
    else if (b && (sec < b.min || sec > b.max)) out[k] = 'range'
  }
  const c = s.captcha
  if (c.site_key && !/^[A-Za-z0-9_-]{1,128}$/.test(c.site_key)) out['captcha.site_key'] = 'siteKey'
  if (c.enabled && c.provider !== 'image' && !c.site_key) out['captcha.site_key'] = 'required'
  const o = s.oidc
  if (o.issuer || o.client_id) {
    if (!o.issuer) out['oidc.issuer'] = 'pair'
    else if (!/^https:\/\/[^/\s]+/i.test(o.issuer)) out['oidc.issuer'] = 'issuerUrl'
    if (!o.client_id) out['oidc.client_id'] = 'pair'
  }
  return out
}

export function sameSettings(a: SignInSettings, b: SignInSettings): boolean {
  return JSON.stringify(a) === JSON.stringify(b)
}

export const noSecrets = (): SecretIntent => ({ set: {}, clear: [] })

export const secretsEmpty = (s: SecretIntent) => Object.keys(s.set).length === 0 && s.clear.length === 0

/** Lines of a textarea or comma list as a list: trimmed, empty ones dropped. */
export function splitList(v: string): string[] {
  return v
    .split(/[\n,\s]+/)
    .map((x) => x.trim())
    .filter(Boolean)
}

// The unsaved settings survive the round trip to the identity provider (a test sign-in) in sessionStorage. Only settings go
// there: never a secret.
const DRAFT_KEY = 'rb.signin.draft'

export function keepDraft(version: string, settings: SignInSettings) {
  try {
    sessionStorage.setItem(DRAFT_KEY, JSON.stringify({ version, settings }))
  } catch {
    // storage may be unavailable; the draft is then simply lost
  }
}

/** The kept draft when it was made from this version of the settings. It stays until dropDraft (React may ask twice). */
export function takeDraft(version: string): SignInSettings | null {
  try {
    const raw = sessionStorage.getItem(DRAFT_KEY)
    if (!raw) return null
    const d = JSON.parse(raw) as { version?: string; settings?: SignInSettings }
    return d.version === version && d.settings ? d.settings : null
  } catch {
    return null
  }
}

export function dropDraft() {
  try {
    sessionStorage.removeItem(DRAFT_KEY)
  } catch {
    // nothing to remove
  }
}
