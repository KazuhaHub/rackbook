// The local accounts' endpoints (docs/api.md): My account (/api/account/local) and Users (/api/admin/accounts). Nothing here holds a
// secret: the only link there ever is comes back once, in the answer of the operation that made it.
import { useQuery } from '@tanstack/react-query'
import { t } from '@/i18n'
import { ApiError, apiFetch } from '@/lib/api'

export type Seen = { time: string; addr?: string }
export type Revocations = { tokens: string[]; grants: string[]; all?: boolean }

export type MyPasskey = { id: string; name: string; added: string; backupEligible: boolean }

export type Mine = {
  username: string
  name?: string
  state: string
  created: string
  hasPassword: boolean
  totp?: string
  passkeys: MyPasskey[]
  maxPasskeys: number
  minLength: number
  lastLogin?: Seen
  lastSecondFactorFailure?: Seen
  session: { issued: string; authAt: string; factor: string; recent: boolean; windowSeconds: number }
  warnings: string[]
  notices: { time: string; kind: string; by?: string }[]
  tokens: string[]
  grants: string[]
  revocations: Revocations
  /** signing out everywhere from this network would leave only a passkey or an administrator's Unlock */
  signOutLocksOut: boolean
}

export const mineKey = ['rb', 'account-local'] as const

export function useMine(enabled: boolean) {
  return useQuery({ queryKey: mineKey, queryFn: () => apiFetch<Mine>('/account/local'), enabled })
}

const post = (path: string, body?: unknown, method = 'POST') => apiFetch<any>(path, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })

export const changePassword = (password: string) => post('/account/local/password', { password })
export const beginTOTP = () => post('/account/local/totp/begin', {}) as Promise<{ enrol: string; secret: string; uri: string }>
export const finishTOTP = (enrol: string, code: string) => post('/account/local/totp/finish', { enrol, code })
export const removeTOTP = () => post('/account/local/totp', undefined, 'DELETE')
export const beginPasskey = () => post('/account/local/passkeys/begin', {}) as Promise<{ ceremony: string; options: { publicKey: Record<string, any> } }>
export const finishPasskey = (ceremony: string, credential: unknown, name: string) => post('/account/local/passkeys/finish', { ceremony, credential, name })
export const renamePasskey = (id: string, name: string) => post(`/account/local/passkeys/${encodeURIComponent(id)}`, { name }, 'PUT')
export const removePasskey = (id: string) => post(`/account/local/passkeys/${encodeURIComponent(id)}`, undefined, 'DELETE')
export const endSessions = (revoke: boolean) =>
  post('/account/local/sessions/end', { revoke }) as Promise<{ ok: boolean; revoked?: { tokens: number; grants: number; pending: boolean } }>
export const noticesSeen = (upTo: string) => post('/account/local/notices/seen', { upTo })

// ---- Users

export type Pending = { kind: 'invite' | 'reset'; scope?: string; expires: string; expired: boolean; issued: boolean; held: boolean; heldUntil?: string; by?: string }

export type Row = {
  username: string
  name?: string
  state: string
  role: string
  roleEntry: boolean
  created: string
  createdBy?: string
  lastLogin?: Seen
  hasPassword: boolean
  totp: boolean
  passkeys: number
  locked: boolean
  lockedUntil?: string
  totpLocked: boolean
  pending?: Pending
  revocations: Revocations
  notices: number
  self: boolean
}

export type AccountsView = {
  available: boolean
  accounts: Row[]
  evidence: string[]
  sso: boolean
  ssoOnly: boolean
  canAssignRole: boolean
  inviteTtl: number
  resetTtl: number
  minLength: number
  revoker: boolean
  auditUp: boolean
  readOnly: boolean
  self?: string
}

export type Link = { username: string; kind: 'invite' | 'reset'; scope?: string; url: string; expires: string }
export type RevokedOutcome = { tokens: number; grants: number; pending: boolean }
export type OpResult = { ok: boolean; link?: Link; revoked?: RevokedOutcome; account?: Row; role?: { role: string; assigned: boolean; error?: string } }

export const accountsKey = ['rb', 'admin-accounts'] as const

export function useAccounts(enabled: boolean) {
  return useQuery({ queryKey: accountsKey, queryFn: () => apiFetch<AccountsView>('/admin/accounts'), enabled })
}

export const inviteAccount = (username: string, name: string, role: string) =>
  post('/admin/accounts', { username, name, ...(role ? { role } : {}) }) as Promise<OpResult>

export type Action = 'reset' | 'unlock' | 'disable' | 'enable' | 'remove' | 'end-sessions' | 'revocations' | 'role'
export const accountAction = (username: string, action: Action, body: Record<string, unknown> = {}) =>
  post(`/admin/accounts/${encodeURIComponent(username)}/${action}`, body) as Promise<OpResult>

/**
 * The words for a failed request, by the code the server answered. The server's own sentence is never shown: a code without words
 * falls back to the general words for the kind of failure.
 */
export function accountError(e: unknown): string {
  const E = t.accounts.errors
  if (e instanceof ApiError) {
    if (E[e.code]) return E[e.code]
    if (e.unreachable) return t.errors.network
    if (e.statusCode >= 500) return E.internal
    if (e.statusCode === 403) return E.forbidden
    if (e.statusCode === 409) return E.conflict
    return E.bad_request
  }
  return E.internal
}
