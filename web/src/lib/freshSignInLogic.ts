// The fresh sign-in, as the web client meets it (internal/auth/reauth.go). One check on the server, 12 hours (once a working day), for everything that can
// make someone root or act as root; each sign-in method renews it its own way, and the server's answer says which. No imports from the
// app (a node script checks this file).

export type FreshMethod = 'sso' | 'passkey' | 'local'

/** What a refusal (403 fresh_signin_required) or the infra write state says about renewing the sign-in. */
export type FreshNeed = {
  method: FreshMethod
  /** sso, local: the page to go to (its `return` is replaced); passkey: the base of POST <base>/begin and <base>/finish */
  signin: string
  maxAgeSeconds: number
}

const METHODS: readonly string[] = ['sso', 'passkey', 'local']

/** The paths a body may send the browser to: only these three, never another site. */
const PREFIX: Record<FreshMethod, string> = { sso: '/auth/oidc/start', passkey: '/auth/passkey/fresh', local: '/auth/local/reauth' }

/** The need in an answer body, or null when it has none (a body with no method, an unknown one, a path of another place). */
export function freshNeed(body: unknown): FreshNeed | null {
  const b = body as { method?: unknown; signin?: unknown; maxAgeSeconds?: unknown } | null | undefined
  if (!b || typeof b.method !== 'string' || !METHODS.includes(b.method) || typeof b.signin !== 'string') return null
  const method = b.method as FreshMethod
  if (b.signin !== PREFIX[method] && !b.signin.startsWith(PREFIX[method] + '?')) return null
  return { method, signin: b.signin, maxAgeSeconds: typeof b.maxAgeSeconds === 'number' && b.maxAgeSeconds > 0 ? b.maxAgeSeconds : 43200 }
}

/** The need in either refusal: fresh_signin_required, or reauth_required (its `reauth` is the page to go to). */
export function renewNeed(body: unknown): FreshNeed | null {
  const b = body as { error?: unknown; reauth?: unknown } | null | undefined
  if (b?.error === 'fresh_signin_required') return freshNeed(b)
  if (b?.error !== 'reauth_required') return null
  return freshNeed({ method: 'sso', signin: b.reauth }) ?? freshNeed({ method: 'local', signin: b.reauth })
}

/** Requests whose page shows the renewal next to the button pressed. */
export function showsOwnRenewal(path: string): boolean {
  return /^\/(infra|admin)(\/|$)/.test(path)
}

/** A page of this site that is safe to come back to. */
export function safeReturnPath(p: string): string {
  return p.startsWith('/') && !p.startsWith('//') && !p.startsWith('/\\') && !p.startsWith('/auth/') ? p : '/'
}

/** Where a person from single sign-on or a local account goes to renew the sign-in, coming back to returnTo. */
export function freshUrl(need: FreshNeed, returnTo: string): string {
  const u = new URL(need.signin, 'http://x')
  u.searchParams.set('return', safeReturnPath(returnTo))
  return u.pathname + u.search
}

/** The window as a count and a unit that read naturally: hours when it is a whole number of hours (43200 -> 12 hours), else minutes (5400 -> 90 minutes), at least one. */
export function freshWindow(need: Pick<FreshNeed, 'maxAgeSeconds'>): { count: number; unit: 'hour' | 'minute' } {
  if (need.maxAgeSeconds >= 3600 && need.maxAgeSeconds % 3600 === 0) return { count: need.maxAgeSeconds / 3600, unit: 'hour' }
  return { count: Math.max(1, Math.round(need.maxAgeSeconds / 60)), unit: 'minute' }
}

/** Does this method renew in place (a prompt of the browser, then the request is tried again), or by going to another page? */
export function renewsInPlace(need: FreshNeed): boolean {
  return need.method === 'passkey'
}
