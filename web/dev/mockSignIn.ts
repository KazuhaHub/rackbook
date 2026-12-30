// Dev-only mock of the Sign-in & security API (docs/api.md, /api/admin/signin), kept in memory.
//
// MOCK_SIGNIN is a comma-separated list of scenarios; with MOCK_LOGIN=1 and MOCK_ROLE=admin (the default role) the page is at
// /admin/signin. Without any it is a deployment with local accounts, a local administrator, the SSO client secret stored in
// the console and no CAPTCHA secret.
//
//   secrets-unset       neither secret is set            secrets-set     both secrets are set in the console
//   env-captcha         the CAPTCHA secret is the deployment's (RACKBOOK_CAPTCHA_SECRET), not editable
//   env-oidc            the SSO client secret is the deployment's; with `pinned` this is the production shape
//   env-secrets         both of the above
//   pinned              the issuer and client id are pinned by the deployment (RACKBOOK_OIDC_ISSUER / _CLIENT_ID)
//   no-state-key        no state key: no local accounts, secrets cannot be stored here
//   problem-binding     banner: the stored SSO client secret belongs to another provider (SSO is off)
//   problem-pin         banner: auth.oidc differs from the pins (SSO is off)
//   problem-sso-only    banner: sso_only is on but no local administrator exists
//   outage              banner: the CAPTCHA provider cannot be reached
//   conflict            the first save is a version conflict (somebody else saved first); so is a message with "conflict"
//   pr                  a save opens a pull request (so does MOCK_WRITE_MODE=pr)
//   refuse              every preview and save is refused, cycling through the refusal codes
//   degraded            rackbook.yml does not load (409 config_degraded)
//   audit-down          the audit log cannot be written (banner; saves are refused with 503)
//   audit-after         a save is committed but its audit event cannot be written (503, committed)
//   reauth              the first save answers 403 reauth_required (the demo re-authentication page, demo-password-1 / 123456)
//   mcp-on              the switch "commit admins' MCP changes directly" (Security tab) starts on; without it, off
//   mcp-others          rackbook.yml also has direct-commit rules written by hand (the warning under the switch)
//   mcp-off             no OAuth issuer for MCP: the switch is disabled (with `pr`, the switch says it has no effect)
//   no-local-admin      there is no local administrator: sso_only and local_only are refused, a provider change needs a test
//   readonly            the ledger is read-only
//   test-fail           the test sign-in fails (idp_error)   test-pending  it stays pending for a few polls
//   test-nonadmin       the test signs in somebody who would not be an administrator
//
// Saving updates the in-memory settings and bumps the version. A secret value is stored nowhere and echoed nowhere: only has_*
// follows Change and Clear.
import { createHash } from 'node:crypto'

type Settings = Record<string, any>

const flags = new Set((process.env.MOCK_SIGNIN ?? '').split(',').map((s) => s.trim()).filter(Boolean))
const has = (f: string) => flags.has(f)

const REFUSALS: [string, string, string?][] = [
  ['sso_only_no_local_admin', 'sso_only cannot be turned on without a local administrator', 'login.sso_only'],
  ['no_local_admin', 'there is no local administrator to sign in with', 'login.mode'],
  ['captcha_secret_required', 'a turnstile CAPTCHA cannot be enabled without its secret', 'captcha_secret'],
  ['oidc_secret_required', 'enter the client secret again in the same save', 'oidc_client_secret'],
  ['pinned_by_deployment', 'the issuer is pinned by the deployment', 'oidc.issuer'],
  ['sso_test_required', 'these single sign-on settings must be tested first', 'oidc.issuer'],
  ['pr_mode_repoint', 'the identity provider cannot be changed through a pull request', 'oidc.issuer'],
  ['secret_detected', 'a value looks like a secret', undefined],
  ['secrets_unavailable', 'secrets cannot be stored without the state key', 'captcha_secret'],
  ['mcp_disabled', 'no OAuth issuer is configured for MCP', 'mcp.admins_direct'],
]

const DEFAULTS: Settings = {
  login: { mode: 'dual', sso_only: false },
  local: { passwordless: 'off', password_min_length: 12, invite_ttl: '72h', reset_ttl: '24h', reauth_window: '10m' },
  captcha: { enabled: false, provider: 'image', site_key: '', login: true, links: true, trigger: 'after_failures', threshold: 3 },
  throttle: { max: 10, window: '15m' },
  lock: { enabled: false, duration: '30m', scope: 'ip_account' },
  nist_cap: 100,
  twofa_limits: { totp_per_day: 10, passkey_path_per_hour: 10 },
  oidc: {
    issuer: 'https://login.example.com/',
    client_id: 'rackbook-console',
    scopes: ['openid', 'profile', 'email'],
    identity_claim: 'preferred_username',
    identity: 'claim',
    name_claim: 'name',
    label: '',
    allowed_tenants: [],
  },
  mcp: { admins_direct: false },
}

const BOUNDS: Record<string, { Min: number; Max: number }> = {
  'local.password_min_length': { Min: 12, Max: 64 },
  'local.invite_ttl': { Min: 3600, Max: 14 * 86400 },
  'local.reset_ttl': { Min: 3600, Max: 7 * 86400 },
  'local.reauth_window': { Min: 60, Max: 3600 },
  'captcha.threshold': { Min: 1, Max: 100 },
  'throttle.max': { Min: 1, Max: 1000 },
  'throttle.window': { Min: 60, Max: 86400 },
  'lock.duration': { Min: 60, Max: 7 * 86400 },
  nist_cap: { Min: 10, Max: 100 },
  'twofa_limits.totp_per_day': { Min: 3, Max: 20 },
  'twofa_limits.passkey_path_per_hour': { Min: 3, Max: 20 },
}

const AREAS: Record<string, string> = { login: 'security', local: 'security', throttle: 'security', nist_cap: 'security', twofa_limits: 'security', captcha: 'captcha', lock: 'lockout', oidc: 'sso', mcp: 'mcp' }

function flatten(o: Settings, prefix = '', out: Record<string, unknown> = {}) {
  for (const [k, v] of Object.entries(o)) {
    if (v && typeof v === 'object' && !Array.isArray(v)) flatten(v, prefix + k + '.', out)
    else out[prefix + k] = v
  }
  return out
}

const show = (v: unknown) => (Array.isArray(v) ? v.join(',') : String(v))

export type MockResult = { status: number; body: unknown }

/** One mock of the page's API. `user` is the signed-in administrator. */
export function createSignInMock(user: { id: string; name: string }, writeModePR: boolean) {
  let settings: Settings = structuredClone(DEFAULTS)
  if (has('problem-sso-only')) settings.login.sso_only = true
  if (has('mcp-on')) settings.mcp.admins_direct = true
  const mcp = {
    enabled: !has('mcp-off'),
    otherDirectPush: has('mcp-others')
      ? [
          { users: ['oauth:rackbook:alice@example.com'], roles: [], collections: ['todo'] },
          { users: [], roles: ['admin', 'editor'], collections: ['devices', 'addresses'] },
        ]
      : [],
  }
  let counter = 1
  let conflictLeft = has('conflict') ? 1 : 0
  let reauthLeft = has('reauth') ? 1 : 0
  let refuseAt = 0
  const secrets = { captcha: has('secrets-set') || has('env-captcha') || has('env-secrets'), oidc: !has('secrets-unset') || has('env-oidc') }
  const envCaptcha = has('env-captcha') || has('env-secrets')
  const envOIDC = has('env-oidc') || has('env-secrets')
  const stateKey = !has('no-state-key')
  const localAdmin = stateKey && !has('no-local-admin')
  const pinned = has('pinned') || envOIDC
  const pr = has('pr') || writeModePR
  const passed = new Set<string>() // fingerprints a test sign-in vouched for
  const trials = new Map<string, { polls: number; fingerprint: string; scenario: string }>()

  const version = () => createHash('sha1').update(JSON.stringify(settings) + counter).digest('hex').slice(0, 16)
  const fingerprint = (s: Settings) => createHash('sha1').update(JSON.stringify({ ...s.oidc, label: '' })).digest('hex').slice(0, 24)
  const merge = (base: Settings, over: any): Settings => {
    const out = structuredClone(base)
    for (const [k, v] of Object.entries(over ?? {})) {
      if (v && typeof v === 'object' && !Array.isArray(v) && out[k] && typeof out[k] === 'object') out[k] = merge(out[k], v)
      else out[k] = v
    }
    return out
  }

  const banners = () => {
    const b: { code: string; kind: string }[] = []
    if (has('problem-sso-only')) b.push({ code: 'sso_only_without_local_admin', kind: 'settings_problem' })
    if (has('problem-binding')) b.push({ code: 'oidc_secret_binding', kind: 'settings_problem' })
    if (has('problem-pin')) b.push({ code: 'oidc_pin_mismatch', kind: 'settings_problem' })
    if (has('outage')) b.push({ code: 'captcha_outage', kind: 'outage' })
    if (has('audit-down')) b.push({ code: 'audit_unavailable', kind: 'audit' })
    return b
  }

  const secretView = (set: boolean, env: boolean) => ({ source: env ? 'env' : set ? 'console' : 'none', editable: stateKey && !env, bound: !has('problem-binding') })

  const view = () => ({
    version: version(),
    loads: !has('degraded'),
    ...(has('degraded') ? { problem: 'rackbook.yml: yaml: line 12: did not find expected key' } : {}),
    file: 'rackbook.yml',
    settings,
    defaults: DEFAULTS,
    bounds: BOUNDS,
    writeMode: pr ? 'pr' : 'push',
    readOnly: has('readonly'),
    authMode: 'oidc',
    auditAvailable: !has('audit-down'),
    trustedIssuers: [{ issuer: 'https://mcphub.example.com/', alias: 'mcphub', kind: 'mcphub', audience: 'https://ledger.example.com/mcp', introspection: false }],
    oidcWarning: settings.oidc.issuer && settings.oidc.identity === 'claim' && settings.oidc.identity_claim === 'preferred_username' && settings.oidc.allowed_tenants.length === 0
      ? { code: 'identity_claim', params: { claim: 'preferred_username' }, message: 'English text for other clients, never shown by the console' }
      : null,
    local: { available: stateKey, adminExists: localAdmin },
    secrets: { available: stateKey, captcha: { ...secretView(secrets.captcha, envCaptcha), providers: secrets.captcha ? [settings.captcha.provider !== 'image' ? settings.captcha.provider : 'turnstile'] : [] }, oidc: secretView(secrets.oidc, envOIDC) },
    has_captcha_secret: secrets.captcha,
    has_oidc_client_secret: secrets.oidc,
    sso: {
      configured: !!settings.oidc.issuer,
      active: !!settings.oidc.issuer && secrets.oidc && !has('problem-binding') && !has('problem-pin'),
      problem: has('problem-binding') ? 'oidc_secret_binding' : has('problem-pin') ? 'oidc_pin_mismatch' : !secrets.oidc && settings.oidc.issuer ? 'oidc_secret_missing' : '',
      source: envOIDC ? 'env' : secrets.oidc ? 'console' : '',
    },
    pins: pinned
      ? { pinned: true, issuer: true, clientId: true, issuerValue: DEFAULTS.oidc.issuer, clientIdValue: DEFAULTS.oidc.client_id }
      : { pinned: false },
    mcp,
    banners: banners(),
  })

  type Plan = { changes: { path: string; area: string; from: string; to: string }[]; next: Settings; refusal?: { code: string; message: string; field?: string; fields?: unknown[] }; notes: { code: string; message: string }[]; secretActions: { name: string; action: string }[]; diff: string }

  function plan(body: any): Plan {
    const next = merge(settings, body.settings)
    const a = flatten(settings)
    const b = flatten(next)
    const changes = Object.keys(b)
      .filter((k) => show(a[k]) !== show(b[k]))
      .map((k) => ({ path: k, area: AREAS[k.split('.')[0]] ?? 'security', from: show(a[k]), to: show(b[k]) }))
    const set = (body.secrets?.set ?? {}) as Record<string, string>
    const clear = (body.secrets?.clear ?? []) as string[]
    const secretActions = [
      ...Object.entries(set).filter(([, v]) => String(v).trim() !== '').map(([name]) => ({ name, action: 'set' })),
      ...clear.map((name) => ({ name, action: 'clear' })),
    ]
    const has2 = (n: string) => secretActions.some((s) => s.name === n && s.action === 'set')
    const out: Plan = { changes, next, notes: [], secretActions, diff: '' }
    const fields: { field: string; message: string; code: string; params: Record<string, unknown> }[] = []
    for (const [k, { Min, Max }] of Object.entries(BOUNDS)) {
      const v = b[k]
      if (typeof v === 'number' && (v < Min || v > Max)) fields.push({ field: k, code: 'out_of_range', params: { min: Min, max: Max, value: v }, message: `must be between ${Min} and ${Max}, got ${v}` })
    }
    const refuse = (code: string, message: string, field?: string) => (out.refusal ??= { code, message, ...(field ? { field } : {}) })
    if (fields.length) out.refusal = { code: 'invalid_settings', message: `${fields[0].field}: ${fields[0].message}`, field: fields[0].field, fields }
    if (has('refuse')) {
      const [code, message, field] = REFUSALS[refuseAt % REFUSALS.length]
      refuse(code, message, field)
    }
    if (!mcp.enabled && next.mcp.admins_direct !== settings.mcp.admins_direct) refuse('mcp_disabled', 'no OAuth issuer is configured for MCP', 'mcp.admins_direct')
    if (next.login.sso_only && !settings.login.sso_only && !localAdmin) refuse('sso_only_no_local_admin', 'sso_only cannot be turned on without a local administrator', 'login.sso_only')
    if (next.login.mode === 'local_only' && settings.login.mode !== 'local_only' && !localAdmin) refuse('no_local_admin', 'there is no local administrator to sign in with', 'login.mode')
    if (next.captcha.enabled && next.captcha.provider !== 'image' && !(secrets.captcha || has2('captcha_secret')) ) refuse('captcha_secret_required', 'a CAPTCHA from a provider cannot be enabled without its secret', 'captcha_secret')
    if (pinned && (next.oidc.issuer !== settings.oidc.issuer || next.oidc.client_id !== settings.oidc.client_id)) refuse('pinned_by_deployment', 'the issuer and client id are pinned by the deployment', 'oidc.issuer')
    if (!envOIDC && next.oidc.issuer && (next.oidc.issuer !== settings.oidc.issuer || next.oidc.client_id !== settings.oidc.client_id) && !has2('oidc_client_secret')) refuse('oidc_secret_required', 'enter the client secret again in the same save', 'oidc_client_secret')
    if (envCaptcha && (has2('captcha_secret') || clear.includes('captcha_secret'))) refuse('secret_from_environment', 'the CAPTCHA secret is set by the deployment', 'captcha_secret')
    if (!stateKey && secretActions.length) refuse('secrets_unavailable', 'secrets cannot be stored without the state key', 'captcha_secret')
    const repoint = ['oidc.issuer', 'oidc.client_id', 'oidc.identity_claim', 'oidc.identity'].some((k) => show(a[k]) !== show(b[k]))
    if (repoint && pr) refuse('pr_mode_repoint', 'the identity provider cannot be changed through a pull request', 'oidc.issuer')
    if (envCaptcha && next.captcha.provider !== settings.captcha.provider && next.captcha.provider !== 'image') out.notes.push({ code: 'captcha_env_secret', message: 'RACKBOOK_CAPTCHA_SECRET is used for whichever provider is live' })
    if (repoint) out.notes.push({ code: 'sso_sessions_end', message: 'everyone signed in through SSO will be signed out' })
    if (repoint && !passed.has(fingerprint(next))) out.notes.push({ code: 'sso_untested', message: 'these settings have not been tested' })
    const ssoChanged = fingerprint(next) !== fingerprint(settings)
    if (ssoChanged && !localAdmin && !passed.has(fingerprint(next))) refuse('sso_test_required', 'these single sign-on settings must be tested first', 'oidc.issuer')
    const lines = changes.flatMap((c) => {
      if (c.path !== 'mcp.admins_direct') return [`-  ${c.path}: ${c.from}`, `+  ${c.path}: ${c.to}`]
      // the switch is an entry of a list; the key goes with it when no other entry is left
      const sign = next.mcp.admins_direct ? '+' : '-'
      return ['   mcp:', ...(mcp.otherDirectPush.length ? ['     direct_push:'] : [`${sign}    direct_push:`]), `${sign}      - {roles: [admin], collections: ["*"]}`]
    })
    out.diff = changes.length ? ['--- a/rackbook.yml', '+++ b/rackbook.yml', '@@ -1,6 +1,6 @@', ' auth:', ...lines].join('\n') + '\n' : ''
    return out
  }

  const err = (status: number, error: string, message: string, extra: Record<string, unknown> = {}): MockResult => ({ status, body: { error, message, ...extra } })
  const conflict = (): MockResult => {
    settings = merge(settings, { throttle: { max: settings.throttle.max + 1 } }) // somebody else saved first
    counter++
    return err(409, 'conflict', 'the sign-in settings changed since you opened them; reload and make your change again', { current: { version: version(), settings } })
  }

  return (method: string, rest: string[], body: any): MockResult | null => {
    if (!rest.length && method === 'GET') return { status: 200, body: view() }
    if (rest[0] === 'banners' && method === 'GET') return { status: 200, body: { banners: banners() } }
    if (rest[0] === 'sso' && rest[1] === 'test') {
      if (method === 'POST') {
        if (reauthLeft > 0 && has('reauth')) {
          reauthLeft = 0
          return err(403, 'reauth_required', 'confirm it is you with your password and second factor, then try again', { reauth: '/auth/local/reauth?return=' + encodeURIComponent('/admin/signin/sso') })
        }
        const s = merge(settings, body.settings)
        if (!s.oidc.issuer) return err(422, 'invalid_settings', 'oidc.issuer: is required to test a sign-in', { field: 'oidc.issuer' })
        const changedPair = s.oidc.issuer !== settings.oidc.issuer || s.oidc.client_id !== settings.oidc.client_id
        if (changedPair && !String(body.secret ?? '').trim() && !envOIDC) return err(422, 'oidc_secret_required', 'no client secret is available for these settings')
        const id = 'mock-' + Math.random().toString(36).slice(2, 10)
        const scenario = has('test-fail') ? 'fail' : has('test-pending') ? 'pending' : has('test-nonadmin') ? 'nonadmin' : 'ok'
        trials.set(id, { polls: 0, fingerprint: fingerprint(s), scenario })
        // the mock needs no identity provider: the browser goes straight back, as it would after the provider's redirect
        return { status: 200, body: { id, url: `/admin/signin/sso?sso_test=${id}`, fingerprint: fingerprint(s), expires: new Date(Date.now() + 600000).toISOString() } }
      }
      const tr = trials.get(rest[2] ?? '')
      if (!tr) return err(404, 'not_found', 'no such test sign-in: it may have expired')
      tr.polls++
      const base = { id: rest[2], fingerprint: tr.fingerprint, expires: new Date(Date.now() + 500000).toISOString() }
      if (tr.scenario === 'pending' && tr.polls < 4) return { status: 200, body: { ...base, state: 'pending', admin: false } }
      if (tr.scenario === 'fail') return { status: 200, body: { ...base, state: 'failed', reason: 'idp_error', admin: false } }
      const admin = tr.scenario !== 'nonadmin'
      if (admin) passed.add(tr.fingerprint)
      return { status: 200, body: { ...base, state: 'ok', identity: user.id, name: user.name, role: admin ? 'admin' : 'viewer', admin } }
    }
    const isPreview = rest[0] === 'preview' && method === 'POST'
    if (method !== 'POST' || (rest.length && !isPreview)) return null
    if (has('degraded')) return err(409, 'config_degraded', 'rackbook.yml does not load, so the sign-in settings cannot be edited: fix the file first', { problem: 'rackbook.yml: yaml: line 12: did not find expected key' })
    if (!isPreview) {
      if (has('readonly')) return err(403, 'read_only', 'the ledger is read-only')
      if (has('audit-down')) return err(503, 'audit_unavailable', 'The sign-in settings cannot be changed: the server cannot write its audit log')
      if (reauthLeft > 0) {
        reauthLeft = 0
        return err(403, 'reauth_required', 'confirm it is you with your password and second factor, then try again', { reauth: '/auth/local/reauth?return=' + encodeURIComponent('/admin/signin') })
      }
    }
    if (!body.version) return err(400, 'bad_request', 'version is required: send the version you read (GET /api/admin/signin)')
    if (!isPreview && conflictLeft > 0) {
      conflictLeft = 0
      return conflict()
    }
    if (!isPreview && /conflict/i.test(String(body.message ?? ''))) return conflict()
    if (body.version !== version()) return err(409, 'conflict', 'the sign-in settings changed since you opened them; reload and make your change again', { current: { version: version(), settings } })
    const p = plan(body)
    if (isPreview) {
      if (p.refusal && has('refuse')) refuseAt++
      return {
        status: 200,
        body: {
          version: version(), changed: p.changes.length > 0, file: 'rackbook.yml', diff: p.diff,
          subject: `sign-in settings: ${p.changes.map((c) => `${c.path}=${c.to}`).join(', ')}`.slice(0, 120),
          changes: p.changes, areas: [...new Set(p.changes.map((c) => c.area))], notes: p.notes, secrets: p.secretActions,
          repoints: p.notes.some((n) => n.code === 'sso_sessions_end'), fingerprint: fingerprint(p.next), tested: passed.has(fingerprint(p.next)), pullRequest: pr, readOnly: has('readonly'),
          ...(p.refusal ? { refusal: p.refusal } : {}),
        },
      }
    }
    if (p.refusal) {
      if (has('refuse')) refuseAt++
      return err(422, p.refusal.code, p.refusal.message, { ...(p.refusal.field ? { field: p.refusal.field } : {}), ...(p.refusal.fields ? { fields: p.refusal.fields } : {}) })
    }
    const subject = String(body.message ?? '').trim() || `sign-in settings: ${p.changes.map((c) => `${c.path}=${c.to}`).join(', ')}`.slice(0, 120)
    for (const s of p.secretActions) {
      if (s.name === 'captcha_secret') secrets.captcha = s.action === 'set'
      if (s.name === 'oidc_client_secret') secrets.oidc = s.action === 'set'
    }
    if (!p.next.oidc.issuer) secrets.oidc = false
    if (has('audit-after')) {
      if (!pr) {
        settings = p.next
        counter++
      }
      return err(503, 'audit_unavailable', 'The settings were saved, but the audit event could not be written', { committed: true })
    }
    if (pr && p.changes.length) {
      return { status: 200, body: { changed: true, pullRequest: true, pullRequestUrl: 'https://github.com/example/ledger/pull/42', subject, file: 'rackbook.yml', secrets: p.secretActions, version: version(), settings, has_captcha_secret: secrets.captcha, has_oidc_client_secret: secrets.oidc } }
    }
    if (p.changes.length) {
      settings = p.next
      counter++
    }
    return {
      status: 200,
      body: {
        changed: p.changes.length > 0, pullRequest: false, commit: createHash('sha1').update(String(Date.now())).digest('hex').slice(0, 7), subject, file: 'rackbook.yml',
        secrets: p.secretActions, version: version(), settings, has_captcha_secret: secrets.captcha, has_oidc_client_secret: secrets.oidc,
      },
    }
  }
}
