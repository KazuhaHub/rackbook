import { t } from '@/i18n'
import { loginUrl } from './loginurl'
import type { CheckError, LedgerRecord } from './types'
import { issueText } from './issues'
import { freshNeed, renewsInPlace } from './freshSignInLogic.ts'

export class ApiError extends Error {
  statusCode: number
  code: string
  errors: CheckError[]
  current?: LedgerRecord | null
  requestId?: string
  /** the whole error body: references of a refused delete, the plan of a refused type change */
  body?: any
  constructor(
    statusCode: number,
    code: string,
    message: string,
    extra: { errors?: CheckError[]; current?: LedgerRecord | null; requestId?: string; body?: any } = {},
  ) {
    super(message)
    this.name = 'ApiError'
    this.statusCode = statusCode
    this.code = code
    this.errors = extra.errors ?? []
    this.current = extra.current
    this.requestId = extra.requestId
    this.body = extra.body
  }
  /** The server is not there (or a proxy in front of it says so). */
  get unreachable() {
    if (this.code === 'config_error' || this.code === 'history_rewritten' || this.code === 'repo_dirty' || this.code === 'repo_diverged') return false
    return this.statusCode === 0 || [502, 503, 504].includes(this.statusCode)
  }
}

export const API_BASE = '/api'

/** Lets an editor keep its unsaved changes before the page leaves to sign in again. */
const keepUnsaved = async () => (await import('./freshSignIn')).runBeforeRenew(false)

export async function apiFetch<T>(path: string, init: RequestInit = {}, retried = false): Promise<T> {
  let res: Response
  try {
    res = await fetch(API_BASE + path, {
      ...init,
      headers: {
        Accept: 'application/json',
        ...(init.method && init.method !== 'GET' ? { 'Content-Type': 'application/json' } : {}),
        ...init.headers,
      },
    })
  } catch {
    throw new ApiError(0, 'unreachable', t.errors.network)
  }
  const text = await res.text()
  let body: any = null
  if (text) {
    try {
      body = JSON.parse(text)
    } catch {
      // A dev proxy or the SPA fallback answers with HTML when the API is down.
      throw new ApiError(res.ok ? 0 : res.status, 'bad_response', t.errors.network)
    }
  }
  if (!res.ok) {
    // Not logged in (or no longer): go to the login page and come back here.
    if (!window.location.pathname.startsWith('/auth/')) {
      if (res.status === 401 && body?.error === 'login_required') {
        await keepUnsaved()
        window.location.assign(loginUrl({ error: body.reason === 'expired' ? 'expired' : undefined }))
      } else if (res.status === 403 && body?.error === 'no_role') {
        window.location.assign(loginUrl({ error: 'no_role', returnTo: '/' }))
      } else if (res.status === 403 && body?.error === 'reauth_required' && typeof body.reauth === 'string' && (body.reauth.startsWith('/auth/local/reauth') || body.reauth.startsWith('/auth/oidc/start'))) {
        // a local account must confirm its password and second factor again, a person from single sign-on signs in at the provider again; the page comes back to this one
        await keepUnsaved()
        window.location.assign(body.reauth)
      }
    }
    // A change that needs a fresh sign-in (internal/auth/reauth.go): a passkey is asked for in place and the request is tried once more;
    // single sign-on and a local account get a banner that renews it in a new tab. The infra pages show their own notice instead.
    const need = res.status === 403 && body?.error === 'fresh_signin_required' ? freshNeed(body) : null
    if (need && renewsInPlace(need) && !retried) {
      const { confirmWithPasskey } = await import('./freshSignIn')
      const renewed = await confirmWithPasskey(need).catch(() => false)
      if (renewed) return apiFetch<T>(path, init, true)
    } else if (need && !renewsInPlace(need) && !path.startsWith('/infra')) {
      // not by leaving the page: what was typed in an editor would be lost. A banner offers the renewal in a new tab.
      const { announceFresh } = await import('./freshSignIn')
      announceFresh(need)
    }
    // A refused secret is shown like a validation error, on the field it was found in.
    const findings: CheckError[] | undefined =
      (body?.error === 'secret_detected' || body?.error === 'secret_suspected') && Array.isArray(body.findings)
        ? body.findings.map((f: any) => ({
            collection: f.collection,
            id: f.id,
            path: f.path,
            rule: 'secret',
            message: t.errors.secret(f.rule, f.excerpt),
          }))
        : undefined
    throw new ApiError(res.status, body?.error ?? 'error', body?.message ?? t.errors.generic, {
      errors: findings ?? body?.errors,
      requestId: body?.request_id ?? body?.requestId ?? res.headers.get('X-Request-Id') ?? undefined,
      current: body?.current,
      body,
    })
  }
  return body as T
}

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.code === 'creator_role_from_claims') return t.errors.tokenCreatorClaims
    if (e.code === 'fresh_signin_required') return t.errors.freshRequired
    if (e.code === 'fresh_signin_unavailable') return e.body?.reason === 'no_second_factor' ? t.errors.freshNoSecondFactor : t.errors.freshUnavailable
    if (e.statusCode === 403) return t.errors.readOnly
    if (e.code === 'history_rewritten') return t.errors.historyRewritten
    if (e.code === 'config_error') return t.errors.configError
    if (e.unreachable) return t.errors.network
    if (e.code === 'referenced') return e.message
    if (e.statusCode === 409) {
      return e.current === null ? t.errors.conflictDeleted : t.errors.conflictChanged
    }
    if (e.code === 'refused') return e.message
    if (e.statusCode === 422) {
      const lines = e.errors.map((x) => issueText(x)).join(t.common.clauseSep)
      return lines ? `${t.errors.summaryTitle}${t.common.colon}${lines}` : t.errors.summaryTitle
    }
    if (e.statusCode >= 500) return t.errors.server(e.message, e.requestId)
    return e.message
  }
  return e instanceof Error ? e.message : t.errors.generic
}
