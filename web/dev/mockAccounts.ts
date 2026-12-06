// Dev-only mock of My account and the Users administration of local accounts (docs/api.md, /api/account/local and /api/admin/accounts), kept
// in memory.
//
// The page is /admin/users/local (Users → Local accounts) and, for a local account, /account. The signed-in person is a local administrator
// ("alice") when MOCK_ACCOUNT_KIND=local, or on any page whose address has ?as=local (the check of the languages uses that, since the mock
// has one user for everything else). MOCK_ACCOUNTS is a comma-separated list of scenarios; without any it is a deployment with local accounts
// in every state.
//
//   unavailable     no state key: local accounts are not available          audit-down   the audit log cannot be written (changes are refused)
//   evidence        files were set aside as evidence at start                sso-only     sso_only is in force
//   reauth          the first change answers 403 reauth_required             no-roles     rackbook.yml has no auth.roles block: a role cannot be saved
//   warnings        My account shows every warning and a notice              one-factor   My account has the authenticator as its only second factor
//   revocations     bob has revocations pending; the first retry fails       refuse       every change of Users is refused, cycling through the refusals
//   role-fails      an invite's role cannot be saved (the invite stands)     no-revoker   the server cannot revoke tokens now (retry is refused)
//
// Passwords: "password1234" is refused as common, "abcabcabcabc" as weak, a short one as too short. A code of 000000 is wrong. A link made
// here is shown once and is not kept anywhere.
import { createHash, randomBytes } from 'node:crypto'

type Json = Record<string, any>
export type MockResult = { status: number; body: unknown }

const flags = new Set((process.env.MOCK_ACCOUNTS ?? '').split(',').map((s) => s.trim()).filter(Boolean))
const has = (f: string) => flags.has(f)
const ago = (ms: number) => new Date(Date.now() - ms).toISOString()
const ahead = (ms: number) => new Date(Date.now() + ms).toISOString()
const H = 3600_000
const D = 24 * H

const REFUSALS: [number, string][] = [
  [409, 'last_local_admin'],
  [409, 'not_yourself'],
  [409, 'revocations_pending'],
  [409, 'bad_state'],
  [503, 'audit_unavailable'],
  [404, 'no_such_account'],
  [409, 'username_used'],
]

export function createAccountsMock() {
  const none = { tokens: [] as string[], grants: [] as string[] }
  const accounts: Json[] = [
    { username: 'alice', name: 'Alice Admin', state: 'active', role: 'admin', roleEntry: true, created: ago(60 * D), createdBy: 'cli:ops', lastLogin: { time: ago(5 * 60_000), addr: '203.0.113.7' }, hasPassword: true, totp: true, passkeys: has('one-factor') ? 0 : 1, locked: false, totpLocked: false, revocations: { ...none }, notices: 0, self: true },
    { username: 'bob', name: 'Bob Builder', state: 'active', role: 'editor', roleEntry: true, created: ago(30 * D), createdBy: 'local:alice', lastLogin: { time: ago(3 * H), addr: '198.51.100.20' }, hasPassword: true, totp: true, passkeys: 0, locked: false, totpLocked: false, revocations: has('revocations') ? { tokens: ['ci-bot'], grants: [], all: true } : { ...none }, notices: 0, self: false },
    { username: 'carol', name: 'Carol Careful', state: 'restricted', role: 'viewer', roleEntry: false, created: ago(20 * D), createdBy: 'local:alice', lastLogin: { time: ago(2 * D), addr: '192.0.2.44' }, hasPassword: true, totp: true, passkeys: 2, locked: true, lockedUntil: ahead(25 * 60_000), totpLocked: true, revocations: { ...none }, notices: 1, self: false },
    { username: 'dana', name: 'Dana Newcomer', state: 'invited', role: 'viewer', roleEntry: true, created: ago(H), createdBy: 'local:alice', hasPassword: false, totp: false, passkeys: 0, locked: false, totpLocked: false, pending: { kind: 'invite', expires: ahead(71 * H), expired: false, issued: true, held: true, heldUntil: ahead(20 * 60_000), by: 'local:alice' }, revocations: { ...none }, notices: 0, self: false },
    { username: 'erin', name: 'Erin Forgot', state: 'reset_pending', role: 'editor', roleEntry: true, created: ago(90 * D), createdBy: 'cli:ops', lastLogin: { time: ago(9 * D), addr: '203.0.113.99' }, hasPassword: false, totp: true, passkeys: 0, locked: false, totpLocked: false, pending: { kind: 'reset', scope: 'password', expires: ago(2 * H), expired: true, issued: true, held: false, by: 'local:alice' }, revocations: { ...none }, notices: 0, self: false },
    { username: 'frank', name: '', state: 'disabled', role: 'viewer', roleEntry: false, created: ago(200 * D), createdBy: 'cli:ops', lastLogin: { time: ago(40 * D), addr: '203.0.113.5' }, hasPassword: true, totp: false, passkeys: 1, locked: false, totpLocked: false, revocations: { tokens: ['deploy'], grants: ['grant-4f2a'] }, notices: 0, self: false },
    { username: 'gina', name: 'Gina NoRole', state: 'active', role: '', roleEntry: false, created: ago(D), createdBy: 'local:alice', lastLogin: { time: ago(D), addr: '198.51.100.8' }, hasPassword: true, totp: true, passkeys: 0, locked: false, totpLocked: false, revocations: { ...none }, notices: 0, self: false },
    { username: 'hank', name: 'Hank Gone', state: 'removed', role: '', roleEntry: false, created: ago(300 * D), createdBy: 'cli:ops', hasPassword: false, totp: false, passkeys: 0, locked: false, totpLocked: false, revocations: { ...none }, notices: 0, self: false },
    { username: 'ivan', name: 'Ivan Keys', state: 'passkey_only', role: 'viewer', roleEntry: false, created: ago(10 * D), createdBy: 'local:alice', lastLogin: { time: ago(6 * H), addr: '203.0.113.60' }, hasPassword: true, totp: true, passkeys: 3, locked: false, totpLocked: false, revocations: { ...none }, notices: 0, self: false },
    { username: 'jules', name: 'Jules Pending', state: 'reset_pending', role: 'viewer', roleEntry: true, created: ago(5 * D), createdBy: 'local:alice', hasPassword: false, totp: false, passkeys: 0, locked: false, totpLocked: false, pending: { kind: 'reset', scope: 'all', expires: ahead(23 * H), expired: false, issued: false, held: false, by: 'cli:ops' }, revocations: { ...none }, notices: 0, self: false },
  ]
  let reauthLeft = has('reauth') ? 1 : 0
  let refuseAt = 0
  let retryFails = has('revocations') ? 1 : 0

  const row = (u: string) => accounts.find((a) => a.username === u)
  const link = (username: string, kind: 'invite' | 'reset', scope?: string) => ({
    username, kind, ...(scope ? { scope } : {}), url: `https://ledger.example.com/auth/local/setup#${randomBytes(32).toString('base64url')}`, expires: ahead(kind === 'invite' ? 72 * H : 24 * H),
  })

  // ---- My account (alice)
  const me = {
    passkeys: has('one-factor') ? [] : [{ id: 'cGsx', name: 'MacBook Pro', added: ago(3 * D), backupEligible: true }],
    totp: ago(40 * D) as string | undefined,
    notices: has('warnings') ? [{ time: ago(2 * H), kind: 'reset:password', by: 'local:root' }, { time: ago(H), kind: 'unlocked', by: 'cli' }] : ([] as Json[]),
    tokens: ['ci-bot', 'deploy'],
    grants: ['grant-9c1'],
    pending: has('revocations') ? { tokens: ['ci-bot'], grants: [] as string[], all: true } : { tokens: [] as string[], grants: [] as string[] },
  }
  const mine = () => ({
    username: 'alice', name: 'Alice Admin', state: has('warnings') ? 'restricted' : 'active', created: ago(60 * D), hasPassword: true,
    ...(me.totp ? { totp: me.totp } : {}), passkeys: me.passkeys, maxPasskeys: 10, minLength: 12,
    lastLogin: { time: ago(2 * H), addr: '203.0.113.7' },
    ...(has('warnings') ? { lastSecondFactorFailure: { time: ago(H), addr: '192.0.2.77' } } : {}),
    session: { issued: ago(50 * 60_000), authAt: ago(4 * 60_000), factor: 'totp', recent: true, windowSeconds: 600 },
    warnings: [
      ...(has('warnings') ? ['second_factor_failed', 'restricted'] : []),
      ...((me.totp ? 1 : 0) + me.passkeys.length <= 1 ? ['one_factor'] : []),
    ],
    signOutLocksOut: has('warnings') && me.passkeys.length === 0,
    notices: me.notices, tokens: me.tokens, grants: me.grants, revocations: me.pending,
  })

  const needsReauth = (): MockResult | null => {
    if (reauthLeft > 0) {
      reauthLeft--
      return { status: 403, body: { error: 'reauth_required', message: 'confirm', reauth: '/auth/local/reauth?return=%2Faccount' } }
    }
    return null
  }
  const fail = (status: number, error: string, extra: Json = {}): MockResult => ({ status, body: { error, message: error, ...extra } })
  const ok = (body: unknown = { ok: true }, status = 200): MockResult => ({ status, body })
  const factors = () => (me.totp ? 1 : 0) + me.passkeys.length

  function passwordRules(pw: string): MockResult | null {
    if (pw.length < 12) return { status: 422, body: { error: 'password_rules', message: 'short', rule: 'too_short', min: 12 } }
    if (pw === 'password1234') return { status: 422, body: { error: 'password_rules', message: 'common', rule: 'common', min: 12 } }
    if (pw === 'abcabcabcabc') return { status: 422, body: { error: 'password_rules', message: 'weak', rule: 'weak', min: 12 } }
    return null
  }

  /** /api/account/local/... */
  function mineApi(method: string, rest: string[], body: Json): MockResult {
    const [a, b] = rest
    if (!a && method === 'GET') return ok(mine())
    if (a === 'notices' && b === 'seen') {
      me.notices = []
      return ok()
    }
    const re = needsReauth()
    if (re) return re
    if (has('audit-down')) return fail(503, 'audit_unavailable')
    if (a === 'password') return passwordRules(String(body.password ?? '')) ?? ok()
    if (a === 'totp' && b === 'begin') return ok({ enrol: 'demo-enrol', secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', uri: 'otpauth://totp/Rackbook:alice?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Rackbook' })
    if (a === 'totp' && b === 'finish') {
      if (String(body.code) === '000000') return fail(422, 'bad_code')
      me.totp = new Date().toISOString()
      return ok()
    }
    if (a === 'totp' && method === 'DELETE') {
      if (factors() <= 1) return fail(409, 'last_factor')
      me.totp = undefined
      return ok()
    }
    if (a === 'passkeys' && b === 'begin') {
      if (me.passkeys.length >= 10) return fail(409, 'too_many_passkeys')
      return ok({ ceremony: 'demo-ceremony', options: { publicKey: { challenge: 'AAAA', rp: { name: 'Rackbook', id: 'localhost' }, user: { id: 'AAAA', name: 'alice', displayName: 'Alice' }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 60000 } } })
    }
    if (a === 'passkeys' && b === 'finish') {
      me.passkeys.push({ id: randomBytes(6).toString('base64url'), name: String(body.name || 'Passkey'), added: new Date().toISOString(), backupEligible: false })
      return ok()
    }
    if (a === 'passkeys' && b && method === 'PUT') {
      const k = me.passkeys.find((x) => x.id === b)
      if (!k) return fail(404, 'no_such_factor')
      k.name = String(body.name)
      return ok()
    }
    if (a === 'passkeys' && b && method === 'DELETE') {
      if (!me.passkeys.some((x) => x.id === b)) return fail(404, 'no_such_factor')
      if (factors() <= 1) return fail(409, 'last_factor')
      me.passkeys = me.passkeys.filter((x) => x.id !== b)
      return ok()
    }
    if (a === 'sessions' && b === 'end') return ok({ ok: true, ...(body.revoke ? { revoked: { tokens: me.tokens.length, grants: me.grants.length, pending: false } } : {}) })
    return fail(404, 'not_found')
  }

  const view = () => ({
    available: !has('unavailable'),
    accounts: has('unavailable') ? [] : accounts,
    evidence: has('evidence') ? ['accounts.enc.next.evidence-2026-11-30T10-00-00Z', 'accounts.enc.pending.evidence-2026-11-30T10-00-01Z'] : [],
    sso: true, ssoOnly: has('sso-only'), canAssignRole: !has('no-roles'), inviteTtl: 72 * 3600, resetTtl: 24 * 3600, minLength: 12,
    revoker: !has('no-revoker'), auditUp: !has('audit-down'), readOnly: false, self: 'alice',
  })

  /** /api/admin/accounts[/...] */
  function adminApi(method: string, rest: string[], body: Json): MockResult {
    if (!rest.length && method === 'GET') return ok(view())
    if (has('unavailable')) return fail(404, 'local_unavailable')
    const re = needsReauth()
    if (re) return re
    if (has('audit-down')) return fail(503, 'audit_unavailable')
    if (has('refuse')) {
      const [status, code] = REFUSALS[refuseAt++ % REFUSALS.length]
      return fail(status, code)
    }
    if (!rest.length && method === 'POST') {
      const username = String(body.username ?? '')
      if (!/^[a-z][a-z0-9._-]{0,31}$/.test(username)) return fail(400, 'bad_username')
      if (row(username)) return fail(409, 'username_used')
      const wantRole = String(body.role ?? '')
      const assigned = wantRole !== '' && !has('role-fails') && !has('no-roles')
      accounts.push({ username, name: String(body.name ?? ''), state: 'invited', role: assigned ? wantRole : '', roleEntry: assigned, created: new Date().toISOString(), createdBy: 'local:alice', hasPassword: false, totp: false, passkeys: 0, locked: false, totpLocked: false, pending: { kind: 'invite', expires: ahead(72 * H), expired: false, issued: true, held: false, by: 'local:alice' }, revocations: { ...none }, notices: 0, self: false })
      return ok({ ok: true, link: link(username, 'invite'), account: row(username), ...(wantRole ? { role: { role: wantRole, assigned, ...(assigned ? {} : { error: has('role-fails') ? 'write_failed' : 'read_only' }) } } : {}) }, 201)
    }
    const [username, action] = rest
    const a = row(username)
    if (!a) return fail(404, 'no_such_account')
    if (action === 'role') {
      if (a.roleEntry) return fail(409, 'has_role')
      a.role = String(body.role)
      a.roleEntry = true
      return ok({ ok: true, role: a.role })
    }
    if (action === 'revocations') {
      if (has('no-revoker')) return fail(409, 'no_revoker')
      if (retryFails > 0) {
        retryFails--
        return fail(503, 'revocations_failed', { account: a, revoked: { tokens: 0, grants: 0, pending: true } })
      }
      const n = { tokens: a.revocations.tokens.length || 1, grants: a.revocations.grants.length }
      a.revocations = { ...none }
      return ok({ ok: true, revoked: { ...n, pending: false }, account: a })
    }
    const revoke = () => {
      a.revocations = { tokens: ['ci-bot'], grants: [], all: true }
      return { tokens: 1, grants: 0, pending: has('no-revoker') }
    }
    switch (action) {
      case 'reset': {
        if (a.state === 'removed' || a.state === 'disabled') return fail(409, 'bad_state')
        const scope = String(body.scope)
        a.state = a.state === 'invited' ? 'invited' : 'reset_pending'
        a.pending = { kind: a.state === 'invited' ? 'invite' : 'reset', scope, expires: ahead(24 * H), expired: false, issued: true, held: false, by: 'local:alice' }
        const revoked = revoke()
        return ok({ ok: true, link: link(username, a.state === 'invited' ? 'invite' : 'reset', scope), revoked, account: a })
      }
      case 'disable': {
        if (a.state === 'disabled' || a.state === 'removed') return fail(409, 'bad_state')
        a.state = 'disabled'
        return ok({ ok: true, revoked: revoke(), account: a })
      }
      case 'enable': {
        if (a.state !== 'disabled') return fail(409, 'bad_state')
        if (a.revocations.all || a.revocations.tokens.length || a.revocations.grants.length) return fail(409, 'revocations_pending', { account: a })
        a.state = 'active'
        return ok({ ok: true, account: a })
      }
      case 'remove':
        a.state = 'removed'
        a.pending = undefined
        a.hasPassword = false
        a.totp = false
        a.passkeys = 0
        return ok({ ok: true, revoked: revoke(), account: a })
      case 'unlock':
        a.locked = false
        a.totpLocked = false
        a.lockedUntil = undefined
        if (a.state === 'restricted' || a.state === 'passkey_only') a.state = 'active'
        return ok({ ok: true, account: a })
      case 'end-sessions':
        return ok({ ok: true, account: a })
    }
    return fail(404, 'not_found')
  }

  return {
    mine: mineApi,
    admin: adminApi,
    /** a stable id of the scenario, for the DOM check's log */
    fingerprint: createHash('sha1').update([...flags].sort().join(',')).digest('hex').slice(0, 8),
  }
}

/** The page asked as a local account: the environment says so, or the address of the page does (?as=local). */
export function asLocal(referer: string | undefined): boolean {
  if (process.env.MOCK_ACCOUNT_KIND === 'local') return true
  try {
    return !!referer && new URL(referer).searchParams.get('as') === 'local'
  } catch {
    return false
  }
}
