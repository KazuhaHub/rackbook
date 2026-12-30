import { useQuery } from '@tanstack/react-query'
import { apiFetch } from '@/lib/api'

export { bound } from '@/lib/signinDraft'

/** The non-secret sign-in settings, shaped like auth.* in rackbook.yml (docs/design-local-accounts.md, 9.2). */
export type SignInSettings = {
  login: { mode: string; sso_only: boolean }
  local: { passwordless: string; password_min_length: number; invite_ttl: string; reset_ttl: string; reauth_window: string }
  captcha: { enabled: boolean; provider: string; site_key: string; login: boolean; links: boolean; trigger: string; threshold: number }
  throttle: { max: number; window: string }
  lock: { enabled: boolean; duration: string; scope: string }
  nist_cap: number
  twofa_limits: { totp_per_day: number; passkey_path_per_hour: number }
  oidc: {
    issuer: string
    client_id: string
    scopes: string[]
    identity_claim: string
    identity: string
    name_claim: string
    label: string
    allowed_tenants: string[]
  }
  /** admins_direct: auth.mcp.direct_push has the switch's entry, {roles: [admin], collections: ["*"]} */
  mcp: { admins_direct: boolean }
}

export type SecretName = 'captcha_secret' | 'oidc_client_secret'

/** Where a secret in use comes from: the deployment's environment, the console (secrets.enc) or nowhere. */
export type SecretView = { source: 'env' | 'console' | 'none'; editable: boolean; bound: boolean; /** CAPTCHA only: the token providers that have a stored secret (names, never values) */ providers?: string[] }

export type BannerCode = 'sso_only_without_local_admin' | 'oidc_secret_binding' | 'oidc_pin_mismatch' | 'captcha_outage' | 'audit_unavailable'

export type Banner = { code: string; kind: string }

export type TrustedIssuer = { issuer: string; alias: string; kind: string; audience: string; introspection: boolean }

/** The bounds of the numeric settings by key; durations are in seconds. Go sends Min and Max capitalised. */
export type Bounds = Record<string, { Min?: number; Max?: number; min?: number; max?: number }>

/** An entry of auth.mcp.direct_push written by hand. */
export type DirectPush = { users: string[]; roles: string[]; collections: string[] }

export type SignInView = {
  version: string
  loads: boolean
  problem?: string
  file: string
  settings: SignInSettings
  defaults: SignInSettings
  bounds: Bounds
  writeMode: 'push' | 'pr'
  readOnly: boolean
  authMode: string
  auditAvailable: boolean
  trustedIssuers: TrustedIssuer[]
  /** enabled: /mcp accepts OAuth access tokens; otherDirectPush: the direct-commit rules the switch leaves alone */
  mcp: { enabled: boolean; otherDirectPush: DirectPush[] }
  /** the identity-claim warning as a code and parameters, worded by the console (null = none) */
  oidcWarning: { code: string; params: { claim: string } } | null
  local: { available: boolean; adminExists: boolean }
  secrets: { available: boolean; captcha?: SecretView; oidc?: SecretView }
  has_captcha_secret: boolean
  has_oidc_client_secret: boolean
  sso: { configured: boolean; active: boolean; problem?: string; source?: string }
  pins: { pinned: boolean; issuer?: boolean; clientId?: boolean; identityClaim?: boolean; allowedTenants?: boolean; identityClaimValue?: string; allowedTenantsValue?: string[]; issuerValue?: string; clientIdValue?: string }
  banners: Banner[]
}

export type SecretIntent = { set: Partial<Record<SecretName, string>>; clear: SecretName[] }

export type Change = { path: string; area: string; from: string; to: string }
export type Note = { code: string; message: string }
export type FieldError = { field: string; message: string; code?: string; params?: Record<string, unknown> }
export type Refusal = { code: string; message: string; field?: string; fields?: FieldError[] }

export type SignInPreview = {
  version: string
  changed: boolean
  file: string
  diff: string
  subject: string
  changes: Change[]
  areas: string[]
  notes: Note[]
  secrets: { name: SecretName; action: 'set' | 'clear' }[]
  repoints: boolean
  fingerprint: string
  /** the caller has passed a test sign-in with these settings and the client secret this save would leave in force */
  tested: boolean
  pullRequest: boolean
  readOnly: boolean
  refusal?: Refusal
}

export type SignInSaved = {
  changed: boolean
  pullRequest: boolean
  pullRequestUrl?: string
  commit?: string
  subject: string
  file: string
  secrets: { name: SecretName; action: 'set' | 'clear' }[]
  version: string
  settings: SignInSettings
}

export type Trial = {
  id: string
  state: 'pending' | 'ok' | 'failed'
  reason?: string
  identity?: string
  name?: string
  role?: string
  admin: boolean
  fingerprint: string
  expires: string
}

export const signinKey = ['rb', 'admin-signin'] as const
export const bannersKey = ['rb', 'admin-signin-banners'] as const

export function useSignIn(enabled: boolean) {
  return useQuery({ queryKey: signinKey, queryFn: () => apiFetch<SignInView>('/admin/signin'), enabled })
}

/** Only what an administrator must know now; quiet on failure (no error noise in the layout). */
export function useSignInBanners(enabled: boolean) {
  return useQuery({
    queryKey: bannersKey,
    queryFn: () => apiFetch<{ banners: Banner[] }>('/admin/signin/banners'),
    enabled,
    refetchInterval: 60_000,
    retry: false,
  })
}

function body(version: string, settings: SignInSettings, secrets: SecretIntent, message?: string) {
  const s: { set?: Record<string, string>; clear?: string[] } = {}
  if (Object.keys(secrets.set).length) s.set = secrets.set as Record<string, string>
  if (secrets.clear.length) s.clear = secrets.clear
  return JSON.stringify({ version, settings, ...(Object.keys(s).length ? { secrets: s } : {}), ...(message ? { message } : {}) })
}

export const previewSignIn = (version: string, settings: SignInSettings, secrets: SecretIntent) =>
  apiFetch<SignInPreview>('/admin/signin/preview', { method: 'POST', body: body(version, settings, secrets) })

export const saveSignIn = (version: string, settings: SignInSettings, secrets: SecretIntent, message: string) =>
  apiFetch<SignInSaved>('/admin/signin', { method: 'POST', body: body(version, settings, secrets, message) })

export const startTrial = (settings: SignInSettings, secret: string) =>
  apiFetch<{ id: string; url: string; fingerprint: string; expires: string }>('/admin/signin/sso/test', {
    method: 'POST',
    body: JSON.stringify({ settings: { oidc: settings.oidc }, ...(secret ? { secret } : {}) }),
  })

export const getTrial = (id: string) => apiFetch<Trial>(`/admin/signin/sso/test/${encodeURIComponent(id)}`)
