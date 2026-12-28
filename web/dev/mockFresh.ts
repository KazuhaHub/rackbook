// The fresh sign-in of the demo (MOCK_FRESH, see the header of dev/mock.ts): what the server answers for a change that needs one, in the
// shape of internal/auth/reauth.go. The sign-in is stale from the start; renewing it (the sso link, the local password page) makes it
// fresh for 12 hours. Creating a token and the test sign-in ask sso and local for the short window of a recent sign-in instead
// (reauth_required, internal/auth/reauth.go), stale from the start too. For a passkey the in-place prompt is answered with an error, so that its failure line shows without an
// authenticator.
export type FreshKind = 'sso' | 'passkey' | 'local' | 'unavailable' | 'nofactor'

const KINDS: readonly string[] = ['sso', 'passkey', 'local', 'unavailable', 'nofactor']
export const FRESH_SECONDS = 43200

const SIGNIN: Record<string, string> = {
  sso: '/auth/oidc/start?fresh=1&return=/',
  passkey: '/auth/passkey/fresh',
  local: '/auth/local/reauth?return=%2F',
}
const MESSAGE: Record<string, string> = {
  sso: "sign in again at your organisation's provider, then try again",
  passkey: 'confirm with your passkey, then try again',
  local: 'confirm it is you with your password and second factor, then try again',
}

export function createFreshMock(flag: string | undefined) {
  const kind = KINDS.includes(flag ?? '') ? (flag as FreshKind) : undefined
  let freshAt = 0
  let recentAt = 0
  const renewable = kind === 'sso' || kind === 'passkey' || kind === 'local'
  const isFresh = () => !kind || (renewable && Date.now() - freshAt < FRESH_SECONDS * 1000)

  /** The 403 body of a change that needs a fresh sign-in, or null when this one has it. */
  function refusal(): Record<string, unknown> | null {
    if (!kind || isFresh()) return null
    if (!renewable) {
      return {
        error: 'fresh_signin_unavailable',
        message: kind === 'nofactor' ? 'this local account has no second factor: add an authenticator or a passkey first, then sign in again' : 'only a person who signs in on the console can do this',
        ...(kind === 'nofactor' ? { reason: 'no_second_factor' } : {}),
      }
    }
    return { error: 'fresh_signin_required', message: MESSAGE[kind], method: kind, signin: SIGNIN[kind], maxAgeSeconds: FRESH_SECONDS, ...(freshAt ? { signedInAt: new Date(freshAt).toISOString() } : {}) }
  }

  /** The 403 body of an action that needs a recent sign-in (parts: the path after /api, split), or null. A passkey session is never asked. */
  function recentRefusal(method: string, parts: string[]): Record<string, unknown> | null {
    const [head, a, b, c] = parts
    const needs = method === 'POST' && head === 'admin' && ((a === 'tokens' && !b) || (a === 'signin' && b === 'sso' && c === 'test'))
    if (!needs || (kind !== 'sso' && kind !== 'local') || Date.now() - recentAt < 600_000) return null
    return { error: 'reauth_required', message: MESSAGE[kind], reauth: kind === 'sso' ? '/auth/oidc/start?return=/' : SIGNIN.local }
  }

  /** What GET /api/infra/write and the console's state say about it. */
  function state() {
    const ok = isFresh()
    const r = refusal()
    return {
      fresh: ok,
      maxAgeSeconds: FRESH_SECONDS,
      ...(ok ? { signedInAt: new Date(freshAt || Date.now() - 60_000).toISOString(), freshUntil: new Date((freshAt || Date.now()) + FRESH_SECONDS * 1000).toISOString() } : {}),
      ...(!ok && r && r.error === 'fresh_signin_required' ? { method: r.method, signin: r.signin } : {}),
      ...(!ok && r && r.reason ? { reason: r.reason } : {}),
    }
  }

  /** The routes the server gates with auth.RequireFreshSignIn (parts: the path after /api, split). */
  function gated(method: string, parts: string[]): boolean {
    if (!kind || method === 'GET') return false
    const [head, a, b, c, d] = parts
    if (head === 'infra') {
      if ((a === 'groups' || a === 'ssh-keys') && !b) return true
      if (a === 'hosts' && ((c === 'vars' && !d) || (c === 'features' && !!d) || (c === 'secrets' && ['reveal', 'set', 'unset', 'reencrypt'].includes(String(d))))) return true
      return a === 'commits' && c === 'revert'
    }
    if (head === 'admin') return (a === 'roles' && !b) || (a === 'signin' && !b) || a === 'accounts' || a === 'accept-remote'
    // adding a passkey to one's own account: a person from single sign-on (/api/account/passkeys) or a local account
    if (head === 'account' && a === 'passkeys') return b === 'begin' || b === 'finish'
    return head === 'account' && a === 'local' && b === 'passkeys' && (c === 'begin' || c === 'finish')
  }

  return {
    kind,
    refusal,
    state,
    gated,
    recentRefusal,
    isFresh,
    /** Any sign-in at the provider or on the local page makes it recent. */
    signedIn() {
      recentAt = Date.now()
    },
    /** The person signed in again for the fresh sign-in (the sso link with fresh=1, the local password page). */
    renew() {
      recentAt = Date.now()
      if (renewable && kind !== 'passkey') freshAt = Date.now()
    },
  }
}

export const freshMock = createFreshMock(process.env.MOCK_FRESH)
