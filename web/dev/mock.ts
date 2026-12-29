// Dev-only mock of docs/api.md, served from the example ledger YAML.
// Enabled by `npm run dev:mock` (vite --mode mock); never imported by a production build.
// Writes are kept in memory and are lost on restart. MOCK_READONLY=1 simulates read-only mode,
// MOCK_PROBLEMS=1 seeds records that fail validation: broken records, a firewall collection with a bad port in the second
// row and an unknown device (rows and many-reference fields), a problem with a redacted id and a managed device the
// inventory does not have (a problem without an id). MOCK_PROBLEMS=<n> with n above 1 adds up to n problems in all.
// MOCK_BAD_ROWS=<n> with MOCK_PROBLEMS adds a firewall record with n bad rows. MOCK_RELATED=<n> gives the first device n more services. MOCK_WRITE_MODE=pr makes adding, editing and deleting a
// record answer with a pull request and change nothing. A deleted record is listed first under Deleted records.
// Records can be seen as a viewer with MOCK_ROLE=viewer. MOCK_ROLE=admin|editor|viewer|auditor|auditor-editor
// picks whose view the demo shows (auditor = viewer plus the auditor capability, auditor-editor = editor plus it);
// MOCK_INFRA_AUDITOR=1 makes the user an infra auditor (read-only /infra, no secrets) instead of an infra admin.
// MOCK_LOGIN=1 with MOCK_INFRA_VIA=group|app-role makes the account page show /infra access (administrator, or auditor
// with MOCK_INFRA_AUDITOR=1) through a group or an app role, with the note on when it lapses; MOCK_INFRA_CLAIMS=1 shows the
// group and app role the /infra flags name in the note of the Users → Roles tab.
// MOCK_LOGIN=1 with MOCK_ROLE_FROM=identity|group|app-role (comma-separated) shows where the role comes from on
// the account page; a role without "identity" is read from claims, so the page shows the claims_absolute note and
// creating an API token is refused (creator_role_from_claims). The activity feed carries role_changed events.
// Users → Roles (MOCK_LOGIN=1) edits an in-memory copy of auth.roles: MOCK_WRITE_MODE=pr makes a save open a
// pull request, MOCK_ROLES_DEGRADED=1 pretends rackbook.yml does not load, MOCK_ROLES_CONFLICT=1 makes the first
// save a version conflict (so does a commit message with the word "conflict"). Removing the last admin or the
// caller's own admin entry is refused as the server refuses it. MOCK_AUTH_MODE=none shows the no-sign-in banner and
// MOCK_LEGACY_EDITORS=a@x,b@x the read-only note about the legacy auth.editors list.
// The people of Users (MOCK_LOGIN=1) get their role from those lists: by their own entry, *@example.com, a group, an app role, as auditor
// only, a local account and one with no role; MOCK_PEOPLE=<n> adds people up to n in all, to see the list when it is long.
// MOCK_SIGNIN=<scenarios> picks what the Sign-in & security page (/admin/signin, with MOCK_LOGIN=1) shows: the secrets set or not, the
// deployment's environment override, the pins, the banners, a conflict, a pull request, a refused change, ... (list in dev/mockSignIn.ts).
// MOCK_ACCOUNTS=<scenarios> picks what My account of a local account (/account, with MOCK_ACCOUNT_KIND=local, or any page with ?as=local) and
// Users → Local accounts (/admin/users/local) show: every state, locked and restricted accounts, revocations pending, a link shown once, the
// refusals, re-authentication, a degraded audit log (list in dev/mockAccounts.ts).
// MOCK_CAPTCHA=image|turnstile|recaptcha|hcaptcha turns the CAPTCHA of the local sign-in and of the setup links on (the sign-in
// page at /auth/login, the link page at /auth/local/setup#invite-demo): the image provider's answer is 12345, the third-party
// widgets are replaced by a stand-in button (no script of a provider is loaded and no real key is used). MOCK_CAPTCHA_TRIGGER=always
// (default) or after_failures (the CAPTCHA appears after three failed sign-ins); the user "outage" gets the answer of an
// unreachable provider.
// MOCK_CONSOLE=<scenario>[,<scenario>] shows the Console tab at /infra/hosts/alpha-host/console (the mock infra admin; nothing else is needed,
// no hub or agent), with the actions streamed as the server streams them (dev/mockConsole.ts). listening (the default): everything works, a
// restart or an upgrade answers; notlistening: the machine is not listening (also for 20 s after a reboot); hubdown: the hub cannot be
// reached; stale: the sign-in is not fresh, the prompt's link comes back signed in; locked: the actions that take the infra lock are refused
// because a configuration run is in progress; cooldown: the same, with the lock let go a moment ago; busy: another session is open; toomany: Rackbook's own limit of sessions is reached; lost:
// the connection drops before the result (Show logs ends with "lost", Refresh package lists is cut off); more: the upgradable list is cut
// ("and more"); off: the console is not switched on (no tab). Scenarios can be combined: MOCK_CONSOLE=stale,more.
// Run: MOCK_CONSOLE=listening npm --prefix web run dev:mock, then open /infra/hosts/alpha-host/console (the server prints its port).
// MOCK_VARS_UNMASKED=1 makes a host_vars file with a hidden value (beta-host) one that is neither shown nor edited.
// MOCK_SSH_KEYS=none|hosts-empty changes what /infra/ssh-keys starts with (no list yet / keys but no host listed).
// MOCK_SSH_PROPOSALS=<n> puts n keys (at most 5) that an AI client proposed on the SSH keys page; to check one, save its key line to a
// file and run ssh-keygen -lf on it.
// MOCK_HOSTS=<n> adds managed hosts up to n in all, in several groups and states, to see the host lists of /infra when they are long.
// MOCK_CERTS=<n> adds a certificate module with n monitored certificates (every state among them) to /modules, the home page and
// the credentials; MOCK_CERTS_SHOW=never,outdated,stale,paused,empty changes what it starts with (dev/mockCerts.ts).
// MOCK_LONG=1 gives every second row of each list values that do not fit (dev/mockLong.ts): records (long names outside the
// key, notes of several lines, lists of 18), infra hosts, certificates, IP lists, commits, secrets, SSH keys, tokens, grants,
// people, expiring labels, module runs, types and their fields, console packages. It is for looking at the tables.
// /types (read only) and the authorized MCP clients (/admin/grants, /account) are made up from the collections.
// Infra saves are kept in memory (dev/mockInfra.ts): the hosts are behind afterwards and report again after some seconds.
// MOCK_FRESH=sso|passkey|local|unavailable|nofactor shows the fresh sign-in (dev/mockFresh.ts): the changes that need one (infra writes, secret
// reveal and writes, the console, the roles, the sign-in settings, the accounts, accepting a rewritten history, adding a passkey) are refused
// with fresh_signin_required for that method (the session starts stale), or with fresh_signin_unavailable for unavailable (a token or grant) and
// nofactor (a local account with no second factor, reason no_second_factor). Renewing makes it fresh for 12 hours: the sso link
// (/auth/oidc/start?fresh=1) and the local page (/auth/local/reauth, demo / demo-password-1 / 123456) do it; passkey cannot be renewed
// (the demo has no authenticator: the prompt ends in its failure line). Creating a token and the test sign-in answer reauth_required for
// sso and local until any sign-in at the provider or on that page (then for 10 minutes); passkey is never asked. Add MOCK_LOGIN=1 for the account page and the roles and sign-in
// editors (/admin/users, /admin/signin), and ?as=local (MOCK_ACCOUNTS) for the local account and the accounts editor.
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { Ajv2020 } from 'ajv/dist/2020.js'
import { parse } from 'yaml'
import type { Plugin } from 'vite'
import { isCountryCode } from '../src/lib/countries.ts'
import { entryKey, kindOf } from '../src/lib/rolesDraft.ts'
import { asLocal, createAccountsMock } from './mockAccounts.ts'
import { CERT_SCHEMA_PROPERTIES, createCertsMock } from './mockCerts.ts'
import { createConsoleMock } from './mockConsole.ts'
import { createInfraMock, sshFingerprint } from './mockInfra.ts'
import { freshMock } from './mockFresh.ts'
import { everySecond, lengthenRecords, LONG, LONG_NAME, LONG_TEXT } from './mockLong.ts'
import { createSignInMock } from './mockSignIn.ts'

type Data = Record<string, any>
type Rec = { id: string; hash: string; data: Data }
type CheckErr = { collection: string; id: string; path: string; rule: string; message: string; keyword?: string; params?: Record<string, unknown> }
type RefRule = {
  collection: string
  field: string
  to: string
  toField: string
  allow: string[]
  many: boolean
  title?: string
  message?: string
  i18n?: Record<string, Record<string, string>>
}
type Coll = {
  name: string
  cfg: any
  schema: any
  rows: Data[]
  validate: (d: unknown) => boolean
  validateFn: any
}

const escId = (s: string) => s.replace(/%/g, '%25').replace(/\//g, '%2F')
const canon = (v: any): any =>
  Array.isArray(v)
    ? v.map(canon)
    : v && typeof v === 'object'
      ? Object.fromEntries(
          Object.keys(v)
            .sort()
            .map((k) => [k, canon(v[k])]),
        )
      : v
/** A backref carries its title only: the rule's backref_title of each language, as `title`. */
const backrefI18n = (i18n: Record<string, Record<string, string>> | undefined) =>
  Object.fromEntries(Object.entries(i18n ?? {}).filter(([, v]) => v.backref_title).map(([loc, v]) => [loc, { title: v.backref_title }]))
const hashOf = (d: Data) => createHash('sha256').update(JSON.stringify(canon(d))).digest('hex').slice(0, 16)
const dig = (o: any, p: string) => (p ? p.split('.').reduce((a, k) => a?.[k], o) : o)

// rackbook.yml i18n blocks hold the default language next to the locale tags; the API sends only the tags.
const localeTags = ['zh-CN', 'zh-TW', 'en-US']
const tagsOnly = (i18n: any): Record<string, Record<string, string>> | undefined => {
  const out = Object.fromEntries(Object.entries<any>(i18n ?? {}).filter(([k, v]) => localeTags.includes(k) && v && typeof v === 'object'))
  return Object.keys(out).length ? out : undefined
}
/** Only some keys of each locale entry (a backref carries its title only). */
const pickKeys = (i18n: Record<string, Record<string, string>> | undefined, ...keys: string[]) => {
  if (!i18n) return undefined
  const out = Object.fromEntries(
    Object.entries(i18n)
      .map(([loc, v]) => [loc, Object.fromEntries(keys.filter((k) => v[k] !== undefined).map((k) => [k, v[k]]))] as const)
      .filter(([, v]) => Object.keys(v).length),
  )
  return Object.keys(out).length ? out : undefined
}

// "static" -> `"静态" is not allowed; use code "static"` and one issue for a value of no enum code,
// the way the server words it (the noisy oneOf sub-errors are dropped).
// the message and the structured form (keyword + params) of an enum failure, as the server words it
function enumIssue(e: any): { message: string; params: Record<string, unknown> } | undefined {
  const codes: string[] | undefined =
    e.keyword === 'enum'
      ? e.params.allowedValues.filter((x: unknown) => typeof x === 'string')
      : e.keyword === 'oneOf' && Array.isArray(e.schema) && e.schema.every((x: any) => typeof x?.const === 'string')
        ? e.schema.map((x: any) => x.const)
        : undefined
  if (!codes || typeof e.data !== 'string') return undefined
  const names = (code: string) => {
    const out = [code, ...(Array.isArray(e.parentSchema?.oneOf) ? e.parentSchema.oneOf.filter((x: any) => x.const === code).map((x: any) => x.title) : [])]
    for (const v of Object.values<any>(e.parentSchema?.['x-rackbook-i18n'] ?? {})) out.push(v?.enum?.[code])
    return out.filter(Boolean) as string[]
  }
  const hit = codes.find((c) => names(c).some((n) => n === e.data || n.toLowerCase() === e.data.toLowerCase()))
  return hit
    ? { message: `"${e.data}" is not allowed; use code "${hit}"`, params: { value: e.data, use: hit } }
    : { message: `"${e.data}" is not one of: ${codes.join(', ')}`, params: { value: e.data, allowed: codes } }
}

export function mockApi(root: string): Plugin {
  const readOnly = process.env.MOCK_READONLY === '1'
  const cfg = parse(readFileSync(path.join(root, 'rackbook.yml'), 'utf8'))
  const ajv = new Ajv2020({ strict: false, allErrors: true, verbose: true })
  ajv.addFormat('textarea', true)
  // the two Rackbook formats the example uses (src/lib/formats.ts has the same rules)
  ajv.addFormat('country', (v: string) => v === 'tbd' || isCountryCode(v))
  ajv.addFormat('subdivision', (v: string) => v === 'tbd' || (/^[A-Z]{2}-[A-Z0-9]{1,3}$/.test(v) && isCountryCode(v.slice(0, 2))))

  const docs = new Map<string, any>()
  const load = (file: string) => {
    if (!docs.has(file)) docs.set(file, parse(readFileSync(path.join(root, file), 'utf8')))
    return docs.get(file)
  }

  const colls = new Map<string, Coll>()
  for (const [name, c] of Object.entries<any>(cfg.collections)) {
    const schema = JSON.parse(readFileSync(path.join(root, c.schema), 'utf8'))
    const rows: Data[] = structuredClone(dig(load(c.file), c.path ?? '') ?? [])
    const validateFn = ajv.compile(schema)
    colls.set(name, { name, cfg: c, schema, rows, validate: validateFn as any, validateFn })
  }

  // A credentials collection with expiry dates and a module, so the expiry pages have data.
  const dayOffset = (n: number) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10)
  const credSchema = {
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    type: 'object',
    required: ['name', 'kind', 'expires'],
    additionalProperties: false,
    properties: {
      name: { type: 'string', title: '名称', 'x-rackbook-i18n': { 'en-US': { title: 'Name' }, 'zh-TW': { title: '名稱' } } },
      kind: {
        type: 'string',
        title: '类型',
        oneOf: [
          { const: 'certificate', title: '证书' },
          { const: 'key', title: '密钥' },
          { const: 'app-credential', title: '应用凭据' },
        ],
        'x-rackbook-enum-icons': { certificate: 'shield-check', key: 'key-round', 'app-credential': 'puzzle' },
        'x-rackbook-i18n': {
          'en-US': { title: 'Kind', enum: { certificate: 'Certificate', key: 'Key', 'app-credential': 'App credential' } },
          'zh-TW': { title: '類型', enum: { certificate: '憑證', key: '金鑰', 'app-credential': '應用憑證' } },
        },
      },
      purpose: { type: 'string', title: '用途', 'x-rackbook-i18n': { 'en-US': { title: 'Purpose' }, 'zh-TW': { title: '用途' } } },
      expires: { type: 'string', title: '到期日', 'x-rackbook-i18n': { 'en-US': { title: 'Expires' }, 'zh-TW': { title: '到期日' } } },
      revoked: { type: 'string', title: '吊销日', 'x-rackbook-i18n': { 'en-US': { title: 'Revoked' }, 'zh-TW': { title: '吊銷日' } } },
      source: { type: 'string', title: '来源', 'x-rackbook-i18n': { 'en-US': { title: 'Source' }, 'zh-TW': { title: '來源' } } },
    },
  }
  // MOCK_CERTS: the certificate module's records and the fields they need
  const certCount = Number(process.env.MOCK_CERTS) || 0
  const certsMock = certCount > 0
    ? createCertsMock(certCount, new Set((process.env.MOCK_CERTS_SHOW ?? '').split(',').map((s) => s.trim())), () => colls.get('credentials')!.rows, process.env.MOCK_WRITE_MODE === 'pr')
    : null
  if (certsMock) {
    Object.assign(credSchema.properties, CERT_SCHEMA_PROPERTIES)
    credSchema.properties.kind.oneOf.push({ const: 'ca', title: 'CA' })
  }
  const credCfg = {
    title: '凭据',
    group: '安全',
    i18n: { 'en-US': { title: 'Credentials', group: 'Security' }, 'zh-TW': { title: '憑證', group: '安全' } },
    key: ['name'],
    label: 'name',
    list: ['name', 'kind', 'purpose', 'expires', 'source'],
  }
  const credRows: Data[] = [
    { name: 'tls-www', kind: 'certificate', purpose: '官网 HTTPS', expires: dayOffset(-8) },
    { name: 'tls-grafana', kind: 'certificate', purpose: '监控面板', expires: dayOffset(0) },
    { name: 'entra-rackbook-1a2b3c4d', kind: 'app-credential', purpose: 'Entra 应用 rackbook', expires: dayOffset(13), source: 'entra' },
    { name: 'entra-rackbook-9f8e7d6c', kind: 'app-credential', purpose: 'Entra 应用 rackbook', expires: dayOffset(-2), source: 'entra' },
    { name: 'backup-signing-key', kind: 'key', purpose: '备份签名', expires: dayOffset(75) },
    { name: 'vpn-ca', kind: 'certificate', purpose: 'VPN 根证书', expires: dayOffset(300) },
    { name: 'legacy-api-key', kind: 'key', purpose: '旧接口', expires: 'tbd' },
    { name: 'old-cert', kind: 'certificate', purpose: '已吊销', expires: dayOffset(-30), revoked: dayOffset(-40) },
  ]
  colls.set('credentials', {
    name: 'credentials',
    cfg: credCfg,
    schema: credSchema,
    rows: certsMock ? [...credRows, ...certsMock.records] : credRows,
    validate: ajv.compile(credSchema) as any,
    validateFn: ajv.compile(credSchema),
  })
  const expiryFields: Record<string, { expiryField: string; revokedField: string }> = {
    credentials: { expiryField: 'expires', revokedField: 'revoked' },
  }
  const infraMock = createInfraMock(process.env.MOCK_SSH_KEYS ?? '', Number(process.env.MOCK_HOSTS) || 0, process.env.MOCK_VARS_UNMASKED === '1', Number(process.env.MOCK_SSH_PROPOSALS) || 0)
  const modules = [
    { name: 'entra', type: 'entra', collection: 'credentials', fields: ['kind', 'purpose', 'expires', 'revoked'], directPush: true },
  ]
  if (certsMock) {
    const { name, type, collection, fields, directPush } = certsMock.view()
    modules.unshift({ name, type, collection, fields, directPush })
  }

  // MOCK_PROBLEMS seeds broken records so the problems page has something to show.
  const problems = Number(process.env.MOCK_PROBLEMS) || 0
  if (problems > 0) {
    const devices = colls.get('devices')!
    const managed = devices.rows.find((d) => d.managed === true)
    colls.get('services')!.rows.push({ device: 'ghost-host', service: 'Demo', port: 'TCP 1' })
    devices.rows.push({ name: 'broken-device' })
    if (managed) devices.rows.push({ ...structuredClone(managed), name: 'spare-host' })
    const i18n = (tw: string, en: string) => ({ 'x-rackbook-i18n': { 'zh-TW': { title: tw }, 'en-US': { title: en } } })
    const firewallSchema = {
      $schema: 'https://json-schema.org/draft/2020-12/schema',
      type: 'object',
      required: ['name'],
      additionalProperties: false,
      properties: {
        name: { type: 'string', title: '名称', ...i18n('名稱', 'Name') },
        ports: {
          type: 'array',
          title: '端口',
          ...i18n('連接埠', 'Ports'),
          items: {
            type: 'object',
            required: ['protocol', 'port'],
            properties: {
              protocol: { type: 'string', title: '协议', enum: ['tcp', 'udp'], ...i18n('協定', 'Protocol') },
              port: { type: 'integer', title: '端口号', minimum: 1, maximum: 65535, ...i18n('連接埠號', 'Port') },
            },
          },
        },
        devices: { type: 'array', title: '设备', ...i18n('裝置', 'Devices'), items: { type: 'string' } },
      },
    }
    colls.set('firewall', {
      name: 'firewall',
      cfg: { title: '防火墙', i18n: { 'en-US': { title: 'Firewall' }, 'zh-TW': { title: '防火牆' } }, key: ['name'], label: 'name', list: ['name', 'ports', 'devices'] },
      schema: firewallSchema,
      rows: [{ name: 'edge', ports: [{ protocol: 'tcp', port: 443 }, { protocol: 'icmp', port: 70000 }], devices: [String(devices.rows[0].name), 'ghost-router'] }],
      validate: ajv.compile(firewallSchema) as any,
      validateFn: ajv.compile(firewallSchema),
    })
  }
  const badRows = Number(process.env.MOCK_BAD_ROWS) || 0
  if (badRows > 0) colls.get('firewall')?.rows.push({ name: 'bulk', ports: Array.from({ length: badRows }, () => ({ protocol: 'tcp', port: 70000 })) })
  const related = Number(process.env.MOCK_RELATED) || 0
  const first = colls.get('devices')!.rows[0]
  for (let i = 1; i <= related; i++) colls.get('services')!.rows.push({ device: first.name, service: `Demo ${i}`, port: `TCP ${2000 + i}` })

  const refRules: RefRule[] = (cfg.rules ?? [])
    .filter((r: any) => r.ref)
    .map((r: any) => {
      const [fc, ff] = r.ref.from.split('.')
      const [tc, tf] = r.ref.to.split('.')
      return {
        collection: fc,
        field: ff,
        to: tc,
        toField: tf,
        allow: r.ref.allow ?? [],
        many: !!r.ref.many,
        title: r.ref.backref_title,
        message: r.ref.message,
        i18n: tagsOnly(r.ref.i18n),
      }
    })
  if (colls.has('firewall')) refRules.push({ collection: 'firewall', field: 'devices', to: 'devices', toField: 'name', allow: [], many: true, title: undefined, message: undefined, i18n: undefined })

  if (LONG) {
    for (const c of colls.values()) {
      const rules = refRules.filter((r) => r.collection === c.name)
      const keep = new Set<string>([
        ...(c.cfg.key ?? []),
        ...refRules.filter((r) => r.to === c.name).map((r) => r.toField),
        ...rules.filter((r) => !r.many).map((r) => r.field),
        ...(c.name === 'credentials' ? ['source', 'expires', 'revoked', ...(certsMock?.view().fields ?? [])] : []),
      ])
      lengthenRecords(c.rows, c.schema, (d) => !!c.validateFn(d), keep, new Set(rules.filter((r) => r.many).map((r) => r.field)))
    }
  }

  const idOf = (c: Coll, d: Data, index: number) =>
    c.cfg.key?.length ? c.cfg.key.map((k: string) => escId(String(d[k] ?? ''))).join('/') : `#${index}`
  const records = (c: Coll): Rec[] => c.rows.map((d, i) => ({ id: idOf(c, d, i), hash: hashOf(d), data: d }))

  const normFacet = (f: any) => {
    if (typeof f === 'string') return { field: f, match: 'exact', values: [] }
    if (f.contains) return { field: f.field, match: 'contains', values: f.contains }
    return { field: f.field, match: f.match ?? 'exact', values: f.values ?? [] }
  }

  function check(): CheckErr[] {
    const errs: CheckErr[] = []
    for (const c of colls.values()) {
      const seen = new Set<string>()
      records(c).forEach((r) => {
        if (!c.validateFn(r.data)) {
          // a oneOf enum reports one issue per const; keep a single enum-level message instead
          // missing and undeclared fields are reported once on the object that holds them, as the server does
          const named = new Map<string, CheckErr & { names: string[] }>()
          for (const e of (c.validateFn.errors ?? []).filter((x: any) => !/\/oneOf\/\d+\//.test(x.schemaPath))) {
            if (e.keyword === 'required' || e.keyword === 'additionalProperties') {
              const name = String(e.keyword === 'required' ? e.params.missingProperty : e.params.additionalProperty)
              const key = `${e.keyword} ${e.instancePath}`
              const found = named.get(key) ?? { collection: c.name, id: r.id, path: e.instancePath, rule: 'schema', message: '', keyword: e.keyword, names: [] as string[] }
              found.names.push(name)
              named.set(key, found)
              continue
            }
            const en = enumIssue(e)
            const params = { limit: e.params?.limit, pattern: e.params?.pattern, format: e.params?.format, ...(e.keyword === 'type' ? { want: [String(e.params.type)] } : {}) }
            errs.push(
              en
                ? { collection: c.name, id: r.id, path: e.instancePath, rule: 'schema', message: en.message, keyword: 'enum', params: en.params }
                : { collection: c.name, id: r.id, path: e.instancePath, rule: 'schema', message: e.message ?? 'invalid', keyword: e.keyword, params },
            )
          }
          for (const { names, ...e } of named.values()) {
            const missing = e.keyword === 'required'
            errs.push({ ...e, message: `${missing ? 'missing' : 'unknown'} properties: ${names.join(', ')}`, params: missing ? { missing: names } : { properties: names } })
          }
        }
        if (c.cfg.key?.length) {
          if (seen.has(r.id)) errs.push({ collection: c.name, id: r.id, path: '', rule: 'unique', message: `duplicate key ${r.id}`, keyword: 'unique', params: { fields: c.cfg.key, values: c.cfg.key.map((k: string) => String(r.data[k] ?? '')), key: true } })
          seen.add(r.id)
        }
      })
    }
    for (const rr of refRules) {
      const from = colls.get(rr.collection)!
      const targets = new Set(colls.get(rr.to)!.rows.map((d) => String(d[rr.toField])))
      records(from).forEach((r) => {
        const vals: unknown[] = rr.many ? ([] as unknown[]).concat(r.data[rr.field] ?? []) : r.data[rr.field] === undefined ? [] : [r.data[rr.field]]
        for (const [n, v] of vals.entries()) {
          if (!targets.has(String(v)) && !rr.allow.includes(String(v)))
            errs.push({
              collection: rr.collection,
              id: r.id,
              path: rr.many ? `/${rr.field}/${n}` : `/${rr.field}`,
              rule: 'ref',
              message: (rr.message ? `${rr.message}: ` : '') + `unknown ${rr.to}.${rr.toField} "${v}"`,
              keyword: 'ref',
              params: ruleParams({ value: String(v), target: `${rr.to}.${rr.toField}` }, rr.message, rr.i18n),
            })
        }
      })
    }
    for (const rule of cfg.rules ?? []) {
      if (!rule.same_set) continue
      const { left, right, message } = rule.same_set
      const lset = new Set(
        colls.get(left.collection)!.rows.filter((d) => Object.entries(left.where ?? {}).every(([k, v]) => d[k] === v)).map((d) => String(d[left.field])),
      )
      const rraw = dig(load(right.file), right.path)
      const rset = new Set<string>(right.take === 'keys' ? Object.keys(rraw ?? {}) : (rraw ?? []).map(String))
      const diff = [...lset].filter((x) => !rset.has(x)).concat([...rset].filter((x) => !lset.has(x)))
      if (diff.length) errs.push({ collection: left.collection, id: '', path: '', rule: 'same_set', message: `${message}: ${diff.join(', ')}` })
    }
    // an id that holds a secret is shown redacted
    if (problems > 0) errs.push({ collection: 'todo', id: 'demo…~1a2b3c4d', path: '/notes', rule: 'secret', message: 'looks like a secret' })
    return errs
  }
  for (let i = check().length; problems > 1 && i < problems; i++) colls.get('services')!.rows.push({ device: 'ghost-host', service: `Demo ${i}`, port: `TCP ${3000 + i}` })
  const errKey = (e: CheckErr) => `${e.collection}|${e.id}|${e.path}|${e.rule}|${e.message}`
  let baseline = new Set(check().map(errKey))

  const history: { hash: string; author: string; email: string; date: string; subject: string; collection: string }[] = [
    ['devices', 'edit web-hostco-ashburn-va-us-dc', 3],
    ['services', 'add web-hostco-ashburn-va-us-dc/网络台账（Rackbook）', 26],
    ['addresses', 'edit gw-example-springfield-or-us-home/tailscale', 50],
    ['todo', 'edit 所有服务器 SSH 改到 10511', 24 * 6 * 60],
    ['sites', 'add 下一个站点', 24 * 20 * 60],
  ].map(([collection, what, minsAgo], i) => ({
    hash: createHash('sha1').update(`seed${i}`).digest('hex').slice(0, 7),
    author: 'Mock Editor',
    email: 'editor@example.com',
    date: new Date(Date.now() - (minsAgo as number) * 60000).toISOString(),
    subject: `ledger(${collection}): ${what}`,
    collection: collection as string,
  }))

  // MOCK_LOGIN=1 pretends to be logged in with the built-in login (oidc), with a passkey and a user list,
  // so the login, account and users pages can be seen without a server.
  const login = process.env.MOCK_LOGIN === '1'
  const passkeys: { id: string; name: string; created: string }[] = [
    { id: 'pk1', name: 'MacBook Pro', created: new Date(Date.now() - 3 * 86400000).toISOString() },
  ]
  const mockRole = process.env.MOCK_ROLE ?? 'admin'
  const roleFrom = (process.env.MOCK_ROLE_FROM ?? 'identity').split(',').map((s) => s.trim()).filter(Boolean)
  const fromClaims = !roleFrom.includes('identity')
  const mockTokens: { name: string; prefix: string; scope: string; createdBy: string; created: string; status: string; creatorRole: string; warnings: string[]; lastUsed?: string }[] = [
    { name: 'ci-bot', prefix: 'rbk_Ab12Cd34', scope: 'read', createdBy: 'boss@example.com', created: new Date(Date.now() - 12 * 86400000).toISOString(), status: 'active', creatorRole: 'admin', warnings: [], lastUsed: new Date(Date.now() - 3600000).toISOString() },
  ]
  if (LONG) {
    const made = (name: string, more: Record<string, unknown> = {}) => ({
      name, prefix: 'rbk_Ef56Gh78', scope: 'write', createdBy: `${LONG_NAME}@example.com`, created: new Date(Date.now() - 40 * 86400000).toISOString(), status: 'active', creatorRole: 'admin',
      collections: ['devices', 'addresses', 'services', 'ports', 'sites', 'todo'], actions: ['create', 'update', 'delete'], writeMode: 'push', module: 'certs',
      warnings: ['creator_no_role', 'limited_by_creator', 'push_needs_admin'], expires: new Date(Date.now() + 90 * 86400000).toISOString(), lastUsed: new Date(Date.now() - 7200000).toISOString(), ...more,
    })
    mockTokens.push(made(LONG_NAME), made('old', { status: 'revoked', warnings: [], module: undefined }), made(`second-${LONG_NAME}`))
  }
  const infraAuditor = process.env.MOCK_INFRA_AUDITOR === '1'
  const infraVia = ({ group: 'group', 'app-role': 'app_role' } as Record<string, string>)[process.env.MOCK_INFRA_VIA ?? '']
  const infraClaims = process.env.MOCK_INFRA_CLAIMS === '1'
  // MOCK_CONSOLE=<scenarios>: the remote console panel of /infra/hosts/<name> (see the header, dev/mockConsole.ts)
  const consoleMock = createConsoleMock(new Set((process.env.MOCK_CONSOLE ?? '').split(',').map((s) => s.trim()).filter(Boolean)), freshMock)
  const roleOf = mockRole.startsWith('auditor') ? (mockRole === 'auditor-editor' ? 'editor' : 'viewer') : mockRole
  const user = readOnly
    ? { id: 'viewer@example.com', email: 'viewer@example.com', name: 'viewer', role: 'viewer', authMethod: 'none', canEdit: false, canAdmin: false, canInfra: false }
    : {
        id: process.env.MOCK_ROLE ? `${mockRole}@example.com` : 'editor@example.com',
        email: process.env.MOCK_ROLE ? `${mockRole}@example.com` : 'editor@example.com',
        name: process.env.MOCK_ROLE ? `Mock ${mockRole}` : 'Mock Editor',
        role: roleOf,
        authMethod: login ? 'oidc' : 'none',
        canEdit: roleOf === 'admin' || roleOf === 'editor',
        canAdmin: roleOf === 'admin',
        ...(mockRole.startsWith('auditor') ? { auditor: true } : {}),
        // an administrator is an infra admin unless MOCK_INFRA_AUDITOR is set; the others see no infra
        canInfra: infraAuditor || roleOf === 'admin',
        ...(infraAuditor ? { infraAuditor: true } : roleOf === 'admin' ? { canInfraWrite: true, ...(consoleMock.enabled ? { canInfraConsole: true } : {}) } : {}),
      }
  const seesAudit = user.canAdmin || ('auditor' in user && user.auditor === true)
  // the MCP clients people authorized; a revoked one is gone until the restart
  let mockGrants = ['Desktop client', 'Editor plugin', 'A command line tool', 'Browser extension'].map((clientName, i) => ({
    id: `grant-${i + 1}`, clientId: `client-${i + 1}`, clientName, scopes: i === 1 ? ['ledger:read', 'ledger:write'] : ['ledger:read'], canWrite: i === 1,
    created: new Date(Date.now() - (i + 2) * 86400000).toISOString(), lastUsed: new Date(Date.now() - (i + 1) * 3600000).toISOString(),
    user: i % 2 ? `person-${i}@example.com` : user.id, userName: i % 2 ? `Person ${i}` : user.name,
  }))
  const grantsFor = (admin: boolean) => {
    const list = everySecond(mockGrants, (g) => ({ ...g, clientName: `${g.clientName} ${LONG_TEXT}`, ...(admin ? { user: `${LONG_NAME}@example.com` } : {}) }))
    return admin ? list : list.filter((_, i) => mockGrants[i].user === user.id).map((g) => ({ ...g, user: undefined, userName: undefined }))
  }
  // MOCK_ALERT=1 shows the "history rewritten" banner until it is accepted.
  let alert: { kind: string; lastGood: string; remote: string } | undefined =
    process.env.MOCK_ALERT === '1'
      ? { kind: 'history_rewritten', lastGood: 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678', remote: '9f8e7d6c5b4a39281706f5e4d3c2b1a098765432' }
      : undefined

  // MOCK_AUDIT=1 shows the "audit log problems" banner until an admin acknowledges it.
  let auditProblem = process.env.MOCK_AUDIT === '1'

  // The language preference of the mock user (PUT /api/account/preferences), and a
  // rough Accept-Language match like the server's (internal/locale).
  let userLocale: string | undefined
  const matchLocale = (h: string | undefined) => {
    for (const part of (h ?? '').split(',')) {
      const tag = part.split(';')[0].trim().toLowerCase()
      if (tag === 'zh-tw' || tag === 'zh-hk' || tag === 'zh-mo' || tag.startsWith('zh-hant')) return 'zh-TW'
      if (tag.startsWith('zh')) return 'zh-CN'
      if (tag.startsWith('en')) return 'en-US'
    }
    return 'zh-CN'
  }

  // ---- record history, restore and deleted records (docs/design-audit.md, 3.3) ----
  // Every record has a made-up timeline: a hand edit nobody vouches for (unverified), a restore, nested
  // changes, a hidden value and the creation. Restoring the version whose commit ends in "ee" is refused
  // as "needs an edit" (it opens in the editor) and the one ending in "ff" asks for the secret-scan
  // confirmation. Every collection has two deleted records (one deleted by a commit nobody vouches for).
  const fakeHash = (seed: string, tail = '') => (createHash('sha1').update(seed).digest('hex') + createHash('sha1').update(seed + 'x').digest('hex')).slice(0, 40 - tail.length) + tail
  type MockVersion = { hash: string; minsAgo: number; verified: boolean; who: string; subject: string; change: string; changes: any[]; recordHash: string; restoredFrom?: string; renamedFrom?: string; unreadable?: boolean; approximate?: boolean }
  const restored = new Map<string, MockVersion[]>() // restores made in this session, newest first
  const firstHash = new Map<string, string>()
  const deleted = new Map<string, { id: string; data: Data; last: string; hash: string; minsAgo: number; verified: boolean }[]>()
  const textKeys = (c: Coll, d: Data) => Object.keys(d).filter((k) => typeof d[k] === 'string' && !(c.cfg.key ?? []).includes(k))
  const older = (v: unknown) => `${String(v)} (earlier)`
  const commitItem = (c: Coll, v: { hash: string; minsAgo: number; verified: boolean; who: string; subject: string; restoredFrom?: string }, id: string) => ({
    time: new Date(Date.now() - v.minsAgo * 60000).toISOString(), area: 'ledger', kind: 'commit', hash: v.hash, short: v.hash.slice(0, 7), subject: v.subject,
    identity: v.verified ? user.id : 'lap@example.com', name: v.who, via: 'rackbook (oidc)', verified: v.verified, records: [`${c.name}/${id}`], ...(v.restoredFrom ? { restoredFrom: v.restoredFrom } : {}),
  })
  function timeline(c: Coll, rec: Rec): MockVersion[] {
    const key = `${c.name}/${rec.id}`
    if (!firstHash.has(key)) firstHash.set(key, rec.hash)
    const [k1, k2] = textKeys(c, rec.data)
    const first = (rec.data && k1) || 'notes'
    const v1 = fakeHash(key + '1', 'ff')
    const list: MockVersion[] = [
      ...(restored.get(key) ?? []),
      {
        hash: fakeHash(key + '4'), minsAgo: 40, verified: false, who: 'Lap Top', subject: 'tidy up the notes', change: 'changed', recordHash: firstHash.get(key)!,
        changes: [
          { path: first, op: 'changed', old: older(rec.data[first]), new: rec.data[first] },
          { path: 'notes', op: 'removed', old: 'A long note that nobody needs any more. '.repeat(8) + '\nSecond line\nThird line\nFourth line', new: null },
        ],
      },
      {
        hash: fakeHash(key + '3'), minsAgo: 3 * 60, verified: true, who: user.name, subject: `ledger(${c.name}): restore ${rec.id}`, change: 'changed', restoredFrom: v1, recordHash: fakeHash(key + 'h3').slice(0, 16),
        changes: [
          { path: k2 ?? first, op: 'changed', old: 'something else', new: rec.data[k2 ?? first] ?? 'value' },
          { path: 'meta.owner', op: 'added', old: null, new: 'ann' },
        ],
      },
      {
        hash: fakeHash(key + '2', 'ee'), minsAgo: 26 * 60, verified: true, who: user.name, subject: `ledger(${c.name}): edit ${rec.id}`, change: 'changed', recordHash: fakeHash(key + 'h2').slice(0, 16),
        changes: [
          { path: 'ports[2].proto', op: 'changed', old: 'tcp', new: 'udp' },
          { path: 'ports[3]', op: 'added', old: null, new: { port: 443, proto: 'tcp' } },
          { path: 'meta.tags', op: 'removed', old: ['a', 'b'], new: null },
          { path: 'token', op: 'changed', old: '(hidden)', new: '(hidden)', hidden: true },
        ],
      },
      {
        hash: fakeHash(key + 'u'), minsAgo: 3 * 24 * 60, verified: false, who: 'Lap Top', subject: 'import the whole inventory', change: 'changed', unreadable: true, changes: [], recordHash: '',
      },
      {
        hash: v1, minsAgo: 5 * 24 * 60, verified: true, approximate: true, who: 'Mock Editor', subject: `ledger(${c.name}): add ${rec.id}`, change: 'created', recordHash: fakeHash(key + 'h1').slice(0, 16),
        changes: textKeys(c, rec.data).slice(0, 3).map((k) => ({ path: k, op: 'added', old: null, new: older(rec.data[k]) })),
      },
    ]
    return list
  }
  function deletedOf(c: Coll) {
    if (!deleted.has(c.name)) {
      const base = c.rows.slice(-2)
      deleted.set(c.name, base.map((row, i) => {
        const data = structuredClone(row)
        for (const k of c.cfg.key ?? []) if (typeof data[k] === 'string') data[k] = `${data[k]} (old)`
        return { id: idOf(c, data, 0), data, last: fakeHash(`${c.name}last${i}`), hash: fakeHash(`${c.name}del${i}`), minsAgo: (i + 1) * 90, verified: i === 0 }
      }))
    }
    return deleted.get(c.name)!
  }

  const writeModePR = process.env.MOCK_WRITE_MODE === 'pr'

  function meta(req: IncomingMessage) {
    return {
      locale: matchLocale(req.headers['accept-language']),
      defaultLocale: cfg.i18n?.default ?? 'zh-CN',
      title: cfg.title,
      description: cfg.description ?? '',
      ...(tagsOnly(cfg.i18n) ? { i18n: pickKeys(tagsOnly(cfg.i18n), 'title', 'description') } : {}),
      readOnly,
      writeMode: writeModePR ? 'pr' : (cfg.write?.mode ?? 'push'),
      user: { ...user, ...(asLocal(req.headers.referer) ? { id: 'local:alice', name: 'Alice Admin', email: '', authMethod: 'local', role: 'admin', canAdmin: true, canEdit: true } : {}), ...(userLocale ? { locale: userLocale } : {}) },
      ...(alert ? { alert } : {}),
      ...(auditProblem && seesAudit ? { auditAlert: { problems: 1, firstSeq: 41 } } : {}),
      modules,
      collections: [...colls.values()].map((c) => ({
        expiryField: expiryFields[c.name]?.expiryField ?? '',
        revokedField: expiryFields[c.name]?.revokedField ?? '',
        name: c.name,
        title: c.cfg.title ?? c.name,
        description: c.cfg.description ?? '',
        group: c.cfg.group ?? '',
        ...(tagsOnly(c.cfg.i18n) ? { i18n: pickKeys(tagsOnly(c.cfg.i18n), 'title', 'description', 'group') } : {}),
        key: c.cfg.key ?? [],
        label: c.cfg.label ?? '',
        list: c.cfg.list ?? [],
        facets: (c.cfg.facets ?? []).map(normFacet),
        schema: c.schema,
        refs: refRules.filter((r) => r.collection === c.name).map((r) => ({ field: r.field, to: r.to, toField: r.toField, allow: r.allow, many: r.many })),
        backrefs: refRules
          .filter((r) => r.to === c.name)
          .map((r) => ({ collection: r.collection, field: r.field, ...(r.title ? { title: r.title } : {}), ...(pickKeys(r.i18n, 'backref_title') ? { i18n: backrefI18n(r.i18n) } : {}) })),
        notes: (cfg.notes ?? [])
          .filter((n: any) => n.collection === c.name)
          .map((n: any) => ({ title: n.title, ...(tagsOnly(n.i18n) ? { i18n: pickKeys(tagsOnly(n.i18n), 'title') } : {}), text: String(dig(load(n.file), n.path) ?? '').trim() })),
        count: c.rows.length,
      })),
    }
  }

  // --- Users → Roles: the lists of auth.roles and auth.auditors, kept in memory -------------------------
  type RoleLists = { admin: string[]; editor: string[]; viewer: string[]; auditors: string[] }
  const roleListNames = ['admin', 'editor', 'viewer', 'auditors'] as const
  const mockGroup = '5a3b9c1e-2d4f-4a6b-8c7d-0e1f2a3b4c5d'
  const callerGroups = roleFrom.includes('group') ? [mockGroup] : []
  const callerAppRoles = roleFrom.includes('app-role') ? ['Rackbook.Admin'] : []
  let rolesConflictLeft = process.env.MOCK_ROLES_CONFLICT === '1' ? 1 : 0
  const rolesDegraded = process.env.MOCK_ROLES_DEGRADED === '1'
  let roleLists: RoleLists = {
    admin: [...(roleFrom.includes('identity') ? [user.id] : []), 'owner@example.com', `group:${mockGroup}`],
    editor: ['*@example.com', 'app-role:Rackbook.Editor', 'local:bob'],
    viewer: ['guest@example.com', 'oauth:partner:*', 'oidc:00000000-1111-2222-3333-444444444444', 'local:ghost'],
    auditors: ['audie@example.org', 'app-role:Rackbook.Auditor', 'local:erin'],
  }
  // the local accounts of the mock: bob can sign in, erin is disabled, and nobody is called ghost
  const localAccounts = [
    { username: 'bob', name: 'Bob', state: 'active' },
    { username: 'erin', name: 'Erin', state: 'disabled' },
  ]
  const rolesVersion = (l: RoleLists) => createHash('sha256').update(JSON.stringify(l)).digest('hex').slice(0, 16)
  const fold = (x: string) => x.replace(/[A-Z]/g, (c) => c.toLowerCase())
  type Subject = { id: string; groups: string[]; appRoles: string[] }
  const caller = (): Subject => ({ id: user.id, groups: callerGroups, appRoles: callerAppRoles })
  const rolesMatch = (who: Subject, e: string, identityOnly: boolean) => {
    const k = kindOf(e)
    const me = fold(who.id)
    const s = fold(e.trim())
    // a local account is matched by local: entries alone
    if (me.startsWith('local:')) return k === 'local' && (s === 'local:*' || s === me)
    switch (k) {
      case 'any':
        return true
      case 'identity':
        return s === me
      case 'domain':
        return me.endsWith(s.slice(1))
      case 'group':
        return !identityOnly && who.groups.includes(s.slice(6).trim())
      case 'app-role':
        return !identityOnly && who.appRoles.includes(e.trim().slice(9).trim())
      default:
        return false
    }
  }
  /** A person's role and auditor flag (the caller's, if none is named) under some lists, as the server's evaluator gives them. */
  const rolesCap = (l: RoleLists, who: Subject = caller()) => {
    const roleIn = (identityOnly: boolean) => (['admin', 'editor', 'viewer'] as const).find((n) => l[n].some((e) => rolesMatch(who, e, identityOnly)))
    const full = roleIn(false)
    const auditor = l.auditors.some((e) => rolesMatch(who, e, false))
    const from = new Set<string>()
    for (const e of full ? l[full].filter((x) => rolesMatch(who, x, false)) : []) from.add(kindOf(e) === 'group' ? 'group' : kindOf(e) === 'app-role' ? 'app-role' : 'identity')
    const aud = new Set<string>()
    for (const e of l.auditors.filter((x) => rolesMatch(who, x, false))) aud.add(kindOf(e) === 'group' ? 'group' : kindOf(e) === 'app-role' ? 'app-role' : 'identity')
    const byId = roleIn(true)
    return {
      role: full ?? (auditor ? 'viewer' : 'none'),
      auditor,
      roleFrom: [...from].sort(),
      auditorFrom: [...aud].sort(),
      byIdentity: byId ?? (l.auditors.some((e) => rolesMatch(who, e, true)) ? 'viewer' : 'none'),
      auditorByIdentity: l.auditors.some((e) => rolesMatch(who, e, true)),
    }
  }
  const rolesNotes = (e: string, list: string, l: RoleLists) => {
    const notes: { level: string; code: string; message: string; also?: string }[] = []
    const k = kindOf(e)
    if (!e.trim()) notes.push({ level: 'error', code: 'empty', message: 'the entry is empty' })
    else if (!k) notes.push({ level: 'error', code: 'invalid', message: `${JSON.stringify(e)}: not a valid entry` })
    else {
      if (list === 'admin' && (k === 'any' || k === 'domain')) notes.push({ level: 'warning', code: 'wildcard_admin', message: 'everyone this entry matches is an administrator' })
      if (k === 'oauth' && !fold(e).startsWith('oauth:corp:')) notes.push({ level: 'warning', code: 'unknown_issuer', message: 'no trusted OAuth issuer has this alias' })
      if (k === 'local') {
        const name = fold(e.trim()).slice('local:'.length)
        const acct = localAccounts.find((a) => a.username === name)
        if (name !== '*' && !acct) notes.push({ level: 'warning', code: 'local_no_account', message: 'no local account has this name, so this entry matches nobody yet' })
        else if (acct && acct.state !== 'active') notes.push({ level: 'warning', code: 'local_inactive', message: 'this account is disabled, so this entry matches nobody until it is enabled' })
      }
      if (list !== 'auditors') {
        const other = (['admin', 'editor', 'viewer'] as const).find((n) => n !== list && l[n].some((x) => entryKey(x) === entryKey(e)))
        if (other) notes.push({ level: 'warning', code: 'also_in', message: `also in ${other}`, also: other })
      }
    }
    return notes
  }
  const rolesAnnotate = (l: RoleLists) =>
    Object.fromEntries(roleListNames.map((n) => [n, l[n].map((e) => ({ value: e, kind: kindOf(e), notes: rolesNotes(e, n, l) }))])) as Record<(typeof roleListNames)[number], { value: string; kind: string; notes: any[] }[]>
  const rolesView = () => {
    const a = rolesAnnotate(roleLists)
    return {
      version: rolesVersion(roleLists), loads: !rolesDegraded, ...(rolesDegraded ? { problem: 'rackbook.yml: yaml: line 12: did not find expected key' } : {}),
      explicit: true, roles: { admin: a.admin, editor: a.editor, viewer: a.viewer }, auditors: a.auditors, file: 'rackbook.yml',
      writeMode: writeModePR ? 'pr' : 'push', readOnly, sso: true, infra: true,
      ...(infraClaims ? { infraClaims: { admins: 'app-role:Rackbook.InfraAdmin', auditors: `group:${mockGroup}`, claimsAbsolute: 86400 } } : {}),
      local: { available: true, accounts: localAccounts }, authMode: process.env.MOCK_AUTH_MODE ?? 'oidc', editors: (process.env.MOCK_LEGACY_EDITORS ?? '').split(',').map((x) => x.trim()).filter(Boolean), you: rolesCap(roleLists),
    }
  }
  const yamlItem = (s: string) => (/^[*&!|>%@`'",[\]{}#]/.test(s) || /[:#]\s|^\s|\s$/.test(s) ? JSON.stringify(s) : s)
  const rolesYaml = (l: RoleLists) =>
    [
      '# ---- access ----',
      'auth:',
      '  mode: oidc',
      '  roles:',
      ...(['viewer', 'admin', 'editor'] as const).map((n) => `    ${n}: [${l[n].map(yamlItem).join(', ')}]`),
      `  auditors: [${l.auditors.map(yamlItem).join(', ')}]   # read the audit log`,
      '',
    ].join('\n')
  /** One hunk with three lines of context: enough for a file this small. */
  const unifiedDiff = (a: string, b: string) => {
    if (a === b) return ''
    const x = a.replace(/\n$/, '').split('\n')
    const y = b.replace(/\n$/, '').split('\n')
    let head = 0
    while (head < x.length && head < y.length && x[head] === y[head]) head++
    let tail = 0
    while (tail < x.length - head && tail < y.length - head && x[x.length - 1 - tail] === y[y.length - 1 - tail]) tail++
    const ctx = 3
    const from = Math.max(0, head - ctx)
    const endX = Math.min(x.length, x.length - tail + ctx)
    const endY = Math.min(y.length, y.length - tail + ctx)
    const out = ['--- a/rackbook.yml', '+++ b/rackbook.yml', `@@ -${from + 1},${endX - from} +${from + 1},${endY - from} @@`]
    for (let i = from; i < head; i++) out.push(' ' + x[i])
    for (let i = head; i < x.length - tail; i++) out.push('-' + x[i])
    for (let i = head; i < y.length - tail; i++) out.push('+' + y[i])
    for (let i = x.length - tail; i < endX; i++) out.push(' ' + x[i])
    return out.join('\n') + '\n'
  }
  const rolesSubject = (a: RoleLists, b: RoleLists, message?: string) => {
    if (message && message.trim()) return message.trim().replace(/\s+/g, ' ').slice(0, 200)
    const parts: string[] = []
    for (const n of roleListNames) {
      const ch = [...b[n].filter((e) => !a[n].includes(e)).map((e) => '+' + e), ...a[n].filter((e) => !b[n].includes(e)).map((e) => '-' + e)]
      if (ch.length) parts.push(`${n} ${ch.join(' ')}`)
    }
    const s = 'roles: ' + parts.join('; ')
    return s.length > 120 ? s.slice(0, 120) + '…' : s
  }
  /** What a save of `next` would do and whether it is allowed (the same rules as internal/rolesedit). */
  const rolesPlan = (next: RoleLists, message?: string) => {
    const entries = rolesAnnotate(next)
    const hasError = roleListNames.some((n) => entries[n].some((e) => e.notes.some((x) => x.level === 'error')))
    const changed = JSON.stringify(Object.values(next).map((l) => [...l].sort())) !== JSON.stringify(Object.values(roleLists).map((l) => [...l].sort()))
    const now = rolesCap(roleLists)
    const after = rolesCap(next)
    let refusal: { code: string; message: string; entries?: unknown } | undefined
    if (hasError) refusal = { code: 'invalid_entries', message: 'some entries are not valid', entries }
    else if (changed && next.admin.length === 0) refusal = { code: 'last_admin', message: 'at least one admin entry must remain' }
    else if (changed && after.role !== 'admin') refusal = { code: 'self_lockout', message: 'you would no longer be an administrator after this change' }
    else if (changed && after.byIdentity !== 'admin') refusal = { code: 'self_lockout_claims', message: 'you would be an administrator only through a group or an app role' }
    const warnings: { list: string; entry: string; note: any }[] = []
    if (!hasError)
      for (const n of roleListNames)
        for (const e of next[n].filter((x) => !roleLists[n].includes(x)))
          for (const note of entries[n].find((x) => x.value === e)?.notes ?? []) if (note.level === 'warning') warnings.push({ list: n, entry: e, note })
    const diff = hasError ? '' : unifiedDiff(rolesYaml(roleLists), rolesYaml(next))
    return { entries, changed, now, after, refusal, warnings, diff, subject: rolesSubject(roleLists, next, message) }
  }
  const rolesViewLists = () => {
    const v = rolesView()
    return { version: v.version, roles: v.roles, auditors: v.auditors }
  }
  const rolesBodyLists = (body: any): RoleLists | undefined => {
    const r = body?.roles
    const ok = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string')
    if (!r || !ok(r.admin) || !ok(r.editor) || !ok(r.viewer) || !ok(body.auditors)) return undefined
    return { admin: r.admin.map((x: string) => x.trim()), editor: r.editor.map((x: string) => x.trim()), viewer: r.viewer.map((x: string) => x.trim()), auditors: body.auditors.map((x: string) => x.trim()) }
  }

  const send = (res: ServerResponse, status: number, body: unknown) => {
    res.statusCode = status
    res.setHeader('Content-Type', 'application/json; charset=utf-8')
    res.end(JSON.stringify(body))
  }
  // the Sign-in & security page (MOCK_SIGNIN, see dev/mockSignIn.ts)
  const signInMock = createSignInMock({ id: user.id, name: user.name }, writeModePR)
  // My account of a local account and Users → Local accounts (MOCK_ACCOUNTS, see dev/mockAccounts.ts)
  const accountsMock = createAccountsMock()
  const readBody = (req: IncomingMessage) =>
    new Promise<any>((resolve) => {
      let s = ''
      req.on('data', (d) => (s += d))
      req.on('end', () => resolve(s ? JSON.parse(s) : {}))
    })

  const commit = (c: Coll, action: string, id: string) => {
    const hash = createHash('sha1').update(`${Date.now()}${Math.random()}`).digest('hex').slice(0, 7)
    history.unshift({ hash, author: user.name, email: user.email, date: new Date().toISOString(), subject: `ledger(${c.name}): ${action} ${id}`, collection: c.name })
    return hash
  }

  /** Apply `mutate` to a copy of the rows, validate, keep it only when nothing new breaks. */
  function tryWrite(c: Coll, mutate: (rows: Data[]) => void): CheckErr[] {
    const before = c.rows
    c.rows = structuredClone(before)
    mutate(c.rows)
    const introduced = check().filter((e) => !baseline.has(errKey(e)))
    if (introduced.length) c.rows = before
    return introduced
  }

  // ---- /types, read only: made up from the collections ------------------------------------------------------------
  const FORMAT_TYPES = ['textarea', 'ip', 'ipv4', 'ipv6', 'cidr', 'port', 'port-spec', 'hostname', 'country', 'subdivision', 'url', 'date']
  function typeFields(c: Coll) {
    const fields = Object.entries<any>(c.schema.properties ?? {}).map(([name, p]) => {
      const ref = refRules.find((r) => r.collection === c.name && r.field === name)
      const values: { value: string; label?: string }[] | undefined = p.enum?.map((value: string) => ({ value })) ?? (p.oneOf?.every((x: any) => typeof x.const === 'string') ? p.oneOf.map((x: any) => ({ value: x.const, label: x.title })) : undefined)
      const type = ref ? 'ref' : values ? 'enum' : p.type === 'boolean' ? 'bool' : p.type === 'integer' || p.type === 'number' ? p.type : p.type === 'string' ? (FORMAT_TYPES.includes(p.format) ? p.format : 'text') : 'advanced'
      return {
        name, title: p.title, i18n: pickKeys(tagsOnly(p['x-rackbook-i18n']), 'title', 'description'), type,
        required: (c.schema.required ?? []).includes(name), unique: false, ...(values ? { enum: values } : {}), ...(type === 'advanced' ? { advanced: true } : {}),
        ...(ref ? { ref: { to: ref.to, toField: ref.toField, many: ref.many, allow: ref.allow, ...(ref.title ? { backrefTitle: ref.title } : {}) } } : {}),
      }
    })
    return everySecond(fields, (f) => ({ ...f, title: `${f.title ?? f.name} ${LONG_TEXT}`, i18n: undefined, advanced: true }))
  }
  const typeBase = (c: Coll) => ({
    name: c.name, title: c.cfg.title ?? c.name, description: c.cfg.description, group: c.cfg.group, i18n: tagsOnly(c.cfg.i18n), icon: c.cfg.icon,
    file: c.cfg.file ?? `data/${c.name}.yml`, path: c.cfg.path, schemaFile: c.cfg.schema ?? `schemas/${c.name}.json`, count: c.rows.length,
  })
  function typeList() {
    const errors = check()
    const types = [...colls.values()].map((c) => ({ ...typeBase(c), fields: Object.keys(c.schema.properties ?? {}).length, problems: errors.filter((e) => e.collection === c.name).length }))
    return {
      types: everySecond(types, (x) => ({ ...x, path: 'a/very/deep/path/inside/the/data/file/that/is/long', problems: x.problems || 3 })),
      fieldTypes: ['text', 'textarea', 'integer', 'number', 'ip', 'ipv4', 'ipv6', 'cidr', 'port', 'port-spec', 'hostname', 'country', 'subdivision', 'url', 'enum', 'bool', 'date', 'ref'],
      formats: FORMAT_TYPES, dataDir: 'docs/ledger', schemaDir: 'schemas', writeMode: writeModePR ? 'pr' : 'push',
    }
  }
  function typeDetail(c: Coll) {
    return {
      type: { ...typeBase(c), key: c.cfg.key ?? [], label: c.cfg.label, list: c.cfg.list ?? [], facets: (c.cfg.facets ?? []).map(normFacet), fields: typeFields(c), unique: [], version: '1' },
      incoming: refRules.filter((r) => r.to === c.name).map((r) => ({ collection: r.collection, field: r.field, ...(r.title ? { title: r.title } : {}), i18n: backrefI18n(r.i18n) })),
    }
  }

  const pullRequest = { pullRequest: true, commit: 'https://example.org/pulls/1' }
  /** In pull-request mode a write is checked and nothing changes. */
  function writeRows(c: Coll, mutate: (rows: Data[]) => void): CheckErr[] {
    const before = c.rows
    const errors = tryWrite(c, mutate)
    if (writeModePR) c.rows = before
    return errors
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    const url = new URL(req.url ?? '/', 'http://x')
    const p = url.pathname
    const method = req.method ?? 'GET'
    if (p === '/export.json') {
      send(res, 200, { title: cfg.title, collections: Object.fromEntries([...colls.values()].map((c) => [c.name, c.rows])), notes: [] })
      return true
    }
    if (p === '/auth/config') {
      // MOCK_LOGIN_MODE (dual, sso_first, sso_redirect, local_only) and MOCK_LOCAL=0 shape the sign-in page as the settings do
      return send(res, 200, {
        oidc: true, provider: 'microsoft', passkeys: false, mode: process.env.MOCK_LOGIN_MODE ?? 'dual', local: process.env.MOCK_LOCAL !== '0',
        ...(mockCaptcha ? { captcha: { login: true, links: true } } : {}),
        locale: matchLocale(req.headers['accept-language']), defaultLocale: cfg.i18n?.default ?? 'zh-CN',
      }), true
    }
    if (p === '/auth/passkey/fresh/begin' && method === 'POST') {
      // MOCK_FRESH=passkey: no authenticator is behind the demo, so the in-place prompt ends in its failure line
      return send(res, 503, { error: 'passkey_unavailable', message: 'passkeys are unavailable in the demo' }), true
    }
    if (p.startsWith('/auth/local/') && method === 'POST') return localAuthDemo(p, await readBody(req), res), true
    if (p === '/auth/oidc/start' && method === 'GET') {
      freshMock.signedIn()
      // the console's fresh sign-in (MOCK_CONSOLE=stale): the provider is not there, the person is simply back at the page they came from
      if (url.searchParams.get('fresh') === '1') {
        consoleMock.signedInAgain()
        freshMock.renew()
      }
      const back = url.searchParams.get('return') ?? '/'
      res.statusCode = 302
      res.setHeader('Location', back.startsWith('/') && !back.startsWith('//') ? back : '/')
      res.end()
      return true
    }
    if (p === '/auth/logout') return send(res, 200, { login: '/auth/login?error=logged_out' }), true
    if (!p.startsWith('/api/')) return false
    const parts = p.slice(5).split('/').filter(Boolean).map(decodeURIComponent)
    // decodeURIComponent above turns %2F inside an id into "/" after splitting, which is what the id is.
    const [head, cname, ...rest] = parts
    const rid = rest.length ? rest.join('/') : undefined
    // MOCK_FRESH: a change that needs a fresh sign-in is refused until it is renewed (dev/mockFresh.ts)
    if (freshMock.gated(method, parts)) {
      const refused = freshMock.refusal()
      if (refused) return send(res, 403, refused), true
    }
    const stale = freshMock.recentRefusal(method, parts)
    if (stale) return send(res, 403, stale), true
    if (head === 'meta' && method === 'GET') return send(res, 200, meta(req)), true
    if (head === 'account' && cname === 'preferences' && method === 'PUT') {
      const body = await readBody(req)
      const l = String(body.locale ?? '')
      if (l && !['zh-CN', 'zh-TW', 'en-US'].includes(l)) return send(res, 400, { error: 'invalid_locale', message: 'unsupported locale' }), true
      userLocale = l || undefined
      return send(res, 200, { locale: l }), true
    }
    if (login && head === 'account' && !cname && method === 'GET') {
      // people who sign in through single sign-on have no passkeys: the console hides that part
      return send(res, 200, {
        id: user.id, name: user.name, email: user.email, role: user.role, ...('auditor' in user ? { auditor: true } : {}), authMethod: 'oidc',
        ...(userLocale ? { locale: userLocale } : {}), passkeysEnabled: !!freshMock.kind, canEnrol: !!freshMock.kind && freshMock.isFresh() && !readOnly, passkeys: [],
        ...(freshMock.kind && freshMock.isFresh() ? { enrolUntil: new Date(Date.now() + 43200000).toISOString() } : {}),
        roleFrom, auditorFrom: 'auditor' in user ? ['group'] : [],
        ...(fromClaims ? { claimsAbsolute: 86400, sessionEnds: new Date(Date.now() + 20 * 3600000).toISOString() } : {}),
        ...(infraVia && user.canInfra
          ? { [infraAuditor ? 'infraAuditorFrom' : 'infraFrom']: infraVia, infraClaimsAbsolute: 86400, infraEnds: new Date(Date.now() + 20 * 3600000).toISOString() }
          : {}),
      }), true
    }
    if (login && head === 'account' && cname === 'passkeys' && method === 'DELETE') {
      const i = passkeys.findIndex((k) => k.id === rest[0])
      if (i >= 0) passkeys.splice(i, 1)
      return send(res, 200, { ok: true }), true
    }
    if (login && head === 'admin' && cname === 'users' && method === 'GET') {
      // roles and the auditor flag follow the lists, so a change on the page shows
      const person = (id: string, name: string | undefined, hours: number | undefined, more: { method?: string; groups?: string[]; appRoles?: string[] } = {}) => {
        const cap = rolesCap(roleLists, { id, groups: more.groups ?? [], appRoles: more.appRoles ?? [] })
        return {
          id, ...(name ? { name } : {}), ...(hours === undefined ? { seen: false } : { method: more.method ?? 'oidc', seen: true, lastSeen: new Date(Date.now() - hours * 3600000).toISOString() }),
          role: cap.role, ...(cap.auditor ? { auditor: true } : {}), passkeys: [] as { id: string; name: string; created: string }[],
        }
      }
      const users = [
        person(user.id, user.name, 0, { groups: callerGroups, appRoles: callerAppRoles }),
        person('owner@example.com', 'Olive', 5),
        person('sam@example.com', 'Sam', 1),
        person('gail@example.org', 'Gail', 3, { groups: [mockGroup] }),
        person('ann@example.org', 'Ann', 4, { appRoles: ['Rackbook.Editor'] }),
        person('audie@example.org', 'Audie', 2),
        person('local:bob', 'Bob', 6, { method: 'local' }),
        person('former@example.org', undefined, undefined),
      ]
      for (let i = users.length; i < (Number(process.env.MOCK_PEOPLE) || 0); i++) {
        const domain = i % 3 === 0 ? 'example.com' : 'example.org'
        users.push(person(`person-${i}@${domain}`, `Person ${i}`, i, i % 7 === 0 ? { groups: [mockGroup] } : {}))
      }
      const listed = everySecond(users, (u, i) => ({
        ...u, id: `${LONG_NAME}.${i}@example.com`, name: `${LONG_TEXT.slice(0, 90)} ${i}`, auditor: true,
        passkeys: [1, 2, 3].map((n) => ({ id: `k${i}-${n}`, name: `Key ${n} ${LONG_NAME}`, created: new Date(Date.now() - n * 86400000).toISOString() })),
      }))
      return send(res, 200, { passkeysEnabled: LONG, users: listed }), true
    }
    if ((head === 'admin' || head === 'account') && cname === 'grants') {
      const admin = head === 'admin'
      if (admin && !user.canAdmin) return send(res, 403, { error: 'forbidden', message: 'only administrators may see everybody\'s clients' }), true
      if (method === 'GET' && !rest.length) return send(res, 200, { grants: grantsFor(admin) }), true
      if (method === 'DELETE' && rest.length === 1) {
        if (!mockGrants.some((g) => g.id === rest[0])) return send(res, 404, { error: 'not_found', message: 'no such grant' }), true
        mockGrants = mockGrants.filter((g) => g.id !== rest[0])
        return send(res, 200, { ok: true }), true
      }
    }
    if (head === 'types' && method === 'GET' && !rest.length) {
      if (!user.canAdmin) return send(res, 403, { error: 'forbidden', message: 'only administrators may manage data types' }), true
      if (!cname) return send(res, 200, typeList()), true
      const found = colls.get(cname)
      return found ? (send(res, 200, typeDetail(found)), true) : (send(res, 404, { error: 'not_found', message: 'no such type' }), true)
    }
    if (head === 'admin' && cname === 'tokens') {
      // API tokens: kept in memory. A creator whose role comes only from groups or app roles is refused, as the server does.
      if (!user.canAdmin) return send(res, 403, { error: 'forbidden', message: 'only administrators may manage API tokens' }), true
      if (method === 'GET' && !rest.length) return send(res, 200, { tokens: mockTokens, mcpUrl: 'https://ledger.example.com/mcp' }), true
      if (method === 'POST' && !rest.length) {
        const body = await readBody(req)
        if (fromClaims) {
          return send(res, 403, { error: 'creator_role_from_claims', message: 'your role comes from a group or an app role, which an API token cannot inherit: ask an administrator to list you by name (or *@domain) in auth.roles, then create the token' }), true
        }
        const name = String(body.name ?? '').trim()
        if (!name) return send(res, 400, { error: 'bad_request', message: 'a token needs a name' }), true
        if (mockTokens.some((k) => k.name === name)) return send(res, 409, { error: 'exists', message: 'a token with this name already exists' }), true
        const secret = 'rbk_' + 'x'.repeat(43)
        const token = { name, prefix: secret.slice(0, 12), scope: body.scope === 'write' ? 'write' : 'read', createdBy: user.id, created: new Date().toISOString(), status: 'active', creatorRole: user.role, warnings: [] as string[] }
        mockTokens.unshift(token)
        return send(res, 201, { token, secret, snippet: { type: 'streamable-http', url: 'https://ledger.example.com/mcp', headers: { Authorization: 'Bearer ' + secret } }, claudeCode: `claude mcp add --transport http rackbook https://ledger.example.com/mcp --header "Authorization: Bearer ${secret}"` }), true
      }
      if (method === 'DELETE' && rest.length === 1) {
        const k = mockTokens.find((x) => x.name === rest[0])
        if (!k) return send(res, 404, { error: 'not_found', message: 'no such token' }), true
        k.status = 'revoked'
        return send(res, 200, { ok: true }), true
      }
    }
    if (head === 'admin' && cname === 'roles') {
      if (!user.canAdmin) return send(res, 403, { error: 'forbidden', message: 'only administrators signed in on the console may edit roles' }), true
      if (!rest.length && method === 'GET') return send(res, 200, rolesView()), true
      const isPreview = rest[0] === 'preview' && method === 'POST'
      if (method !== 'POST' || (rest.length && !isPreview)) return false
      const body = await readBody(req)
      if (rolesDegraded) return send(res, 409, { error: 'config_degraded', message: 'rackbook.yml does not load, so the roles cannot be edited: fix the file first', problem: 'rackbook.yml: yaml: line 12: did not find expected key' }), true
      if (!isPreview && readOnly) return send(res, 403, { error: 'read_only', message: 'the ledger is read-only' }), true
      const lists = rolesBodyLists(body)
      if (!lists) return send(res, 400, { error: 'bad_request', message: 'roles.admin, roles.editor, roles.viewer and auditors are required: complete lists, [] for none' }), true
      const stale = body.version !== rolesVersion(roleLists)
      const staleBody = () => {
        const a = rolesAnnotate(roleLists)
        return { error: 'conflict', message: 'the roles changed since you opened them; reload and make your change again', current: { version: rolesVersion(roleLists), roles: { admin: a.admin, editor: a.editor, viewer: a.viewer }, auditors: a.auditors } }
      }
      if (!isPreview && rolesConflictLeft === 0 && /conflict/i.test(String(body.message ?? ''))) rolesConflictLeft = 1
      if (!isPreview && rolesConflictLeft > 0) {
        // somebody else saved first
        rolesConflictLeft = 0
        roleLists = { ...roleLists, viewer: [...roleLists.viewer, 'theirs@example.com'] }
        return send(res, 409, staleBody()), true
      }
      if (stale) return send(res, 409, staleBody()), true
      const plan = rolesPlan(lists, body.message)
      if (isPreview) {
        return send(res, 200, {
          version: rolesVersion(roleLists), changed: plan.changed, file: 'rackbook.yml', diff: plan.diff, subject: plan.subject, entries: plan.entries,
          warnings: plan.warnings, you: { now: plan.now, after: plan.after }, pullRequest: writeModePR, readOnly,
          ...(plan.refusal ? { refusal: plan.refusal } : {}),
        }), true
      }
      if (plan.refusal) return send(res, 422, { error: plan.refusal.code, message: plan.refusal.message, ...(plan.refusal.entries ? { entries: plan.refusal.entries } : {}) }), true
      if (!plan.changed) return send(res, 200, { changed: false, pullRequest: false, subject: plan.subject, file: 'rackbook.yml', commit: '', ...rolesViewLists() }), true
      if (writeModePR) {
        return send(res, 200, { changed: true, pullRequest: true, pullRequestUrl: 'https://github.com/example/ledger/pull/42', subject: plan.subject, file: 'rackbook.yml' }), true
      }
      roleLists = lists
      return send(res, 200, { changed: true, pullRequest: false, commit: createHash('sha1').update(String(Date.now())).digest('hex').slice(0, 7), subject: plan.subject, file: 'rackbook.yml', ...rolesViewLists() }), true
    }
    if ((head === 'account' || head === 'admin') && (cname === 'local' || cname === 'accounts') && (head === 'account') === (cname === 'local')) {
      if (head === 'admin' && !user.canAdmin) return send(res, 403, { error: 'forbidden', message: 'only administrators may manage local accounts' }), true
      const body = method === 'GET' ? {} : await readBody(req)
      const r = head === 'admin' ? accountsMock.admin(method, rest, body) : accountsMock.mine(method, rest, body)
      return send(res, r.status, r.body), true
    }
    if (head === 'admin' && cname === 'signin') {
      if (!user.canAdmin) return send(res, 403, { error: 'forbidden', message: 'only administrators signed in on the console may change the sign-in settings' }), true
      const body = method === 'POST' ? await readBody(req) : {}
      const r = signInMock(method, rest, body)
      if (!r) return false
      return send(res, r.status, r.body), true
    }
    if (head === 'admin' && cname === 'accept-remote' && method === 'POST') {
      const body = await readBody(req)
      if (!alert || body.commit !== alert.remote) return send(res, 409, { error: 'not_remote_tip', message: 'not the remote tip' }), true
      alert = undefined
      return send(res, 200, { ok: true }), true
    }
    if (head === 'infra' && cname === 'hosts' && rest[1] === 'console' && user.canInfra && !('infraAuditor' in user)) {
      await consoleMock.handle(method, rest[0], rest.slice(2), method === 'POST' ? await readBody(req) : {}, res)
      return true
    }
    // an infra auditor reads; the secrets, the raw vars and every write are the infra administrators'
    if (head === 'infra' && user.canInfra && 'infraAuditor' in user && (method !== 'GET' || (cname === 'hosts' && (rest[1] === 'secrets' || rest[1] === 'vars')) || (cname === 'ssh-keys' && rest[0] === 'proposals'))) {
      return send(res, 403, { error: 'forbidden', message: 'this is for the infra administrators who signed in with the console login' }), true
    }
    if (head === 'infra' && cname === 'ssh-keys' && rest[0] === 'proposals' && user.canInfra) {
      if (method === 'GET') return send(res, 200, { proposals: infraMock.sshProposals() }), true
      if (method === 'DELETE' && rest[1]) return infraMock.dismissProposal(rest[1]) ? send(res, 200, { ok: true }) : send(res, 404, { error: 'not_found', message: 'no such proposal' }), true
    }
    if (head === 'infra' && method === 'POST' && user.canInfra) {
      const body = await readBody(req)
      if (cname === 'hosts' && rest[1] === 'secrets' && rest[2] === 'reveal') return send(res, 200, { key: body.key, value: 'mock-secret-value' }), true
      if (cname === 'ssh-keys' && rest[0] === 'inspect') {
        const line = String(body.key ?? '').trim().split(/\s+/)
        if (line[0] === 'ssh-rsa') return send(res, 422, { error: 'invalid', message: 'RSA keys are not accepted', issues: [{ code: 'ssh.key_rsa', severity: 'error', message: 'RSA keys are not accepted' }] }), true
        if (!/^(ssh-ed25519|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)$/.test(line[0] ?? '') || !line[1]) {
          return send(res, 422, { error: 'invalid', message: 'not a public key line', issues: [{ code: 'ssh.key_format', severity: 'error', message: 'not a public key line' }] }), true
        }
        return send(res, 200, { key: line.join(' '), type: line[0], fingerprint: sshFingerprint(line[1]), ...(line[2] ? { comment: line.slice(2).join(' ') } : {}) }), true
      }
      const r = infraMock.post([cname, ...rest], body)
      if (!r) return false
      return send(res, r.status, r.body), true
    }
    if (head === 'infra' && method === 'GET' && user.canInfra) {
      const ago = (s: number) => new Date(Date.now() - s * 1000).toISOString()
      const hub = { state: 'ok', ageSeconds: 12, time: ago(12) }
      const repo = infraMock.repo()
      if (cname === 'hosts' && rest[1] === 'vars') {
        const v = infraMock.vars(rest[0])
        return v ? (send(res, 200, v), true) : (send(res, 404, { error: 'not_found', message: 'no such host' }), true)
      }
      if (cname === 'hosts' && rest[1] === 'secrets') {
        const pub = 'age1nat457r4f36vu5h6v48g4t4g39lua8md7er754fzvnxxrmhdh6mzpwl58u'
        const stored = infraMock.secrets(rest[0])
        return send(res, 200, {
          enabled: true, canWrite: true, publicKey: pub,
          file: {
            host: rest[0], path: 'secrets/' + rest[0] + '.sops.yaml', exists: true, base: stored.base,
            keys: stored.keys,
            recipients: [pub, 'age1uyhyewqasw0dgv8zalj57qd3jq3r5s5dlzd5wnvquzrazsk2k5ms3qpjck'], rule: [pub, 'age1cpazu35npqzx56ky54mwlsq2xqc8z4fl9httz6cwtk9vkuqsga6dagg0zd'], canDecrypt: true, lastModified: ago(3600),
          },
        }), true
      }
      if (cname === 'hosts' && rest[0] === undefined) return send(res, 200, { repo, hub, hosts: infraMock.hosts() }), true
      if (cname === 'hosts') {
        const h = infraMock.host(rest[0])
        if (!h) return send(res, 404, { error: 'not_found', message: 'no such host' }), true
        return send(res, 200, { repo, hub, ...h }), true
      }
      if (cname === 'certs') return send(res, 200, { hub, certs: everySecond([
        { name: 'alpha.example.org', owner: 'alpha-host', notAfter: ago(-86400 * 60), failing: false },
        { name: 'beta.example.org', owner: 'beta-host', notAfter: ago(-86400 * 3), failing: true, lastError: 'DNS challenge failed' },
      ], (x) => ({ ...x, name: LONG_NAME, lastError: LONG_TEXT })) }), true
      if (cname === 'iplists') return send(res, 200, { hub, lists: everySecond([
        { name: 'cloudflare', version: 'v42', entries: 22, warnings: [] as string[] },
        { name: 'office', version: 'v7', entries: 3, warnings: ['the list shrank by 40%'] },
      ], (x) => ({ ...x, name: LONG_NAME, version: '0123456789abcdef'.repeat(4), warnings: [...x.warnings, LONG_TEXT, 'an entry was skipped'] })) }), true
      if (cname === 'write' && freshMock.kind && !('infraAuditor' in user)) return send(res, 200, { enabled: true, secrets: true, ...freshMock.state() }), true
      if (cname === 'write') return send(res, 200, 'infraAuditor' in user ? { enabled: false, secrets: false, fresh: false, auditor: true, maxAgeSeconds: 43200 } : { enabled: true, secrets: true, fresh: true, maxAgeSeconds: 43200, signedInAt: ago(600) }), true
      if (cname === 'features') return send(res, 200, { invalid: [], features: [{ name: 'beszel-agent', description: 'Monitoring agent', settings: [
        { name: 'mode', type: 'enum', enum: ['websocket', 'listen'], default: 'websocket', description: 'How the agent connects' },
        { name: 'hub_url', type: 'string', description: 'Address of the hub', required: true },
        { name: 'port', type: 'int', min: 1, max: 65535 },
        { name: 'docker_stats', type: 'bool', default: false },
        { name: 'token', type: 'string', secret: true },
      ] }] }), true
      if (cname === 'ssh-keys') return send(res, 200, infraMock.ssh()), true
      if (cname === 'groups') return send(res, 200, infraMock.groups()), true
      if (cname === 'commits') return send(res, 200, { repo, canRevert: !('infraAuditor' in user), commits: infraMock.commits() }), true
    }
    // the module list, its one module's last run failed (the demo runs no module)
    if (head === 'modules' && !cname && method === 'GET' && user.canAdmin) {
      const at = (minsAgo: number) => new Date(Date.now() - minsAgo * 60_000).toISOString()
      const run = { started: at(61), finished: at(60), status: 'failed', counts: { created: 0, updated: 0, revoked: 0, sent: 0 }, error: LONG ? LONG_TEXT : 'the identity provider refused the request' }
      // MOCK_LONG: a longer history, every second run of it failed
      const history = (first: object[]) => (LONG ? [...first, ...[1, 2, 3].map((n) => ({ ...run, started: at(n * 1440 + 1), finished: at(n * 1440), ...(n % 2 ? {} : { status: 'ok', error: undefined }) }))] : first)
      const certs = () => {
        const view = certsMock!.view()
        return { ...view, runs: history(view.runs) }
      }
      return send(res, 200, { now: at(0), historyKept: true, writeMode: writeModePR ? 'pr' : 'push', modules: [...(certsMock ? [certs()] : []), {
        ...modules.find((m) => m.name === 'entra')!, token: 'entra', tokenStatus: 'active', readOnly: false, settings: {}, version: '1', paused: false, status: 'failed',
        lastRun: run, lastOk: at(24 * 60), runs: history([run]), runRequest: null, schedule: { times: ['06:00'], timezone: 'UTC', default: true }, nextRun: null, due: false, keys: [],
        problems: 0, toHandOver: 0, stale: false,
      }] }), true
    }
    if (head === 'modules' && cname && certsMock && user.canAdmin) {
      if (cname !== 'certs') return send(res, 404, { error: 'not_found', message: 'no such module' }), true
      if (rest[0] === 'checks' && method === 'GET') return send(res, 200, certsMock.checks()), true
      const answer = rest[0] === 'settings' && method === 'PUT' ? certsMock.save(await readBody(req)) : rest[0] === 'run-request' && method === 'POST' ? certsMock.requestRun() : null
      if (answer) return send(res, answer.status, answer.body), true
    }
    if (head === 'expiring' && method === 'GET') {
      const days = Number(url.searchParams.get('days') ?? 30)
      const only = url.searchParams.getAll('collection')
      const withUnknown = url.searchParams.get('unknown') === 'true'
      const today = new Date().toISOString().slice(0, 10)
      const dayNum = (d: string) => Math.round(Date.parse(d + 'T00:00:00Z') / 86400000)
      const items: any[] = []
      for (const c of colls.values()) {
        const f = expiryFields[c.name]
        if (!f || (only.length && !only.includes(c.name))) continue
        for (const r of records(c)) {
          if (r.data[f.revokedField]) continue
          const v = r.data[f.expiryField]
          if (v === undefined || v === '') continue
          const label = String(r.data[c.cfg.label] ?? r.id)
          const source = String(r.data.source ?? '')
          if (!/^\d{4}-\d{2}-\d{2}$/.test(String(v))) {
            if (withUnknown) items.push({ collection: c.name, id: r.id, label, expires: String(v), daysLeft: null, status: 'unknown', source })
            continue
          }
          const daysLeft = dayNum(String(v)) - dayNum(today)
          if (daysLeft > days) continue
          items.push({ collection: c.name, id: r.id, label, expires: String(v), daysLeft, status: daysLeft < 0 ? 'expired' : 'expiring', source })
        }
      }
      items.sort((a, b) => (a.daysLeft ?? Infinity) - (b.daysLeft ?? Infinity))
      return send(res, 200, { today, days, items: everySecond(items, (x) => ({ ...x, label: `${x.label} ${LONG_NAME}` })) }), true
    }
    if (head === 'check' && method === 'GET') {
      const errors = check()
      return send(res, 200, { ok: errors.length === 0, errors }), true
    }
    if (head === 'history' && method === 'GET') {
      const limit = Number(url.searchParams.get('limit') ?? 20)
      const col = url.searchParams.get('collection')
      const commits = history.filter((h) => !col || h.collection === col).slice(0, limit).map((h) => ({ hash: h.hash, author: h.author, email: h.email, date: h.date, subject: h.subject }))
      return send(res, 200, { commits }), true
    }
    if (head === 'audit' && !seesAudit) return send(res, 403, { error: 'forbidden', message: 'only administrators and auditors may see the audit log status' }), true
    if (head === 'audit' && cname === 'status' && method === 'GET') {
      const problems = auditProblem ? [{ kind: 'cut_from_end', seq: 41, file: 'audit-2026-11.jsonl', recordedAt: 44 }] : []
      return send(res, 200, { enabled: true, ok: !auditProblem, problems, lastSeq: 52 }), true
    }
    if (head === 'audit' && cname === 'identities' && method === 'GET') {
      const ago = (m: number) => new Date(Date.now() - m * 60000).toISOString()
      return send(res, 200, {
        enabled: true, max: 5000,
        identities: [
          { identity: user.id, name: user.name, role: user.role, ...('auditor' in user ? { auditor: true } : {}), lastSignIn: ago(2), method: 'oidc' },
          { identity: 'ann@example.org', name: 'Ann', role: 'editor', lastSignIn: ago(60), method: 'oidc' },
          { identity: 'audie@example.org', name: 'Audie', role: 'viewer', auditor: true, lastSignIn: ago(120), method: 'oidc' },
        ],
      }), true
    }
    if (head === 'audit' && cname === 'ack' && method === 'POST') {
      if (!user.canAdmin) return send(res, 403, { error: 'forbidden', message: 'only administrators may acknowledge the audit log status' }), true
      auditProblem = false
      return send(res, 200, { enabled: true, ok: true, problems: [], lastSeq: 53 }), true
    }
    if (head === 'activity' && cname === 'commit' && method === 'GET') {
      const diff = '--- a/docs/ledger/todo.yml\n+++ b/docs/ledger/todo.yml\n@@ -1,3 +1,3 @@\n - item: 示例\n-  status: 待办\n+  status: 完成\n   notes: ""\n'
      return send(res, 200, {
        area: rest[0],
        hash: rest[1],
        files: [
          { status: 'M', path: 'docs/ledger/todo.yml', patch: diff },
          { status: 'A', path: 'secrets/alpha.sops.yaml', hidden: true },
          { status: 'M', path: 'docs/ledger/big.yml', patch: diff, truncated: true },
        ],
        moreFiles: true,
      }), true
    }
    if (head === 'activity' && method === 'GET') {
      const q = url.searchParams
      const ago = (m: number) => new Date(Date.now() - m * 60000).toISOString()
      const visible = ['ledger', ...(user.canInfra ? ['infra'] : []), ...(seesAudit ? ['audit'] : [])]
      const areas = q.getAll('area').flatMap((a) => a.split(','))
      if (areas.some((a) => !visible.includes(a))) return send(res, 403, { error: 'forbidden', message: 'you may not see that activity' }), true
      let items: Record<string, unknown>[] = history.map((h, i) => ({
        time: h.date, area: 'ledger', kind: 'commit', hash: h.hash.padEnd(40, '0'), short: h.hash, subject: h.subject,
        identity: i === 3 ? 'mallory@example.com' : user.id, name: i === 3 ? 'Mallory' : user.name, verified: i !== 3, via: 'rackbook (oidc)',
        records: [`${h.collection}/${h.subject.split(' ').slice(2).join(' ')}`], ...(i === 1 ? { token: 'ci-bot' } : {}), collection: h.collection,
      }))
      items.push(
        { time: ago(2), area: 'audit', kind: 'login', seq: 51, identity: user.id, name: user.name, method: 'oidc', role: roleOf, addr: '203.0.113.0' },
        { time: ago(40), area: 'audit', kind: 'login_refused', seq: 50, identity: 'guest@example.com', reason: 'no_role', method: 'oidc' },
        // a role that changed after rackbook.yml did (seen lazily), one seen at sign-in, an auditor flag, and a sign-in whose groups were cut off
        { time: ago(8), area: 'audit', kind: 'role_changed', seq: 53, identity: 'ann@example.org', name: 'Ann', method: 'oidc', from: 'viewer', to: 'editor', auditor_from: false, auditor_to: false, cause: 'config' },
        { time: ago(12), area: 'audit', kind: 'role_changed', seq: 52, identity: 'audie@example.org', name: 'Audie', method: 'oidc', from: 'viewer', to: 'viewer', auditor_from: false, auditor_to: true, cause: 'sign_in', addr: '203.0.113.0' },
        { time: ago(20), area: 'audit', kind: 'login', seq: 49, identity: 'big@example.com', name: 'Big Groups', method: 'oidc', role: 'viewer', groups: 'overage', addr: '203.0.113.0' },
        { time: ago(25), area: 'audit', kind: 'account_disabled', seq: 48, identity: 'cli', method: 'cli', target: 'local:erin' },
        { time: ago(26 * 60), area: 'audit', kind: 'chain_problem', seq: 44, code: 'cut_from_end', detail: ['seq=41'] },
        { time: ago(26 * 60 - 5), area: 'infra', kind: 'secret_revealed', seq: 45, identity: user.id, name: user.name, host: 'alpha-host' },
        { time: ago(30 * 60), area: 'infra', kind: 'commit', hash: 'e5f6a7b8'.padEnd(40, '1'), short: 'e5f6a7b', subject: 'infra(host_vars/alpha-host): enable beszel-agent', identity: user.id, name: user.name, verified: true },
        { time: ago(24 * 60), area: 'ledger', kind: 'commit', hash: 'c0ffee1'.padEnd(40, '2'), short: 'c0ffee1', subject: 'rackbook(auth): add passkey', identity: user.id, name: user.name, verified: true, state: 'only' },
      )
      if (process.env.MOCK_SSH_PROPOSALS) {
        items.push({ time: ago(5), area: 'infra', kind: 'ssh_key_proposed', seq: 54, identity: user.id, name: user.name, detail: ['name:carol-desktop', `fingerprint:${sshFingerprint('bW9jaw==')}`, 'client:Example Agent'] })
      }
      const col = q.get('collection')
      const who = q.get('identity')
      items = items
        .filter((it) => (areas.length ? areas.includes(String(it.area)) : visible.includes(String(it.area))) && (seesAudit || it.state === undefined) && (!col || it.collection === col) && (!who || (it.identity === who && it.verified !== false)))
        .sort((a, b) => String(b.time).localeCompare(String(a.time)))
      const start = Number(q.get('cursor') || 0)
      const page = items.slice(start, start + 5)
      return send(res, 200, { items: page, areas: visible, audit: true, ...(start + 5 < items.length ? { cursor: String(start + 5) } : {}) }), true
    }
    if (head === 'c' && cname && parts.length >= 3) {
      const hc = colls.get(cname)
      const [, , a, b, d] = parts
      if (hc && method === 'GET' && a === 'deleted' && parts.length === 3) {
        const list = deletedOf(hc).map((x) => ({
          ...commitItem(hc, { hash: x.hash, minsAgo: x.minsAgo, verified: x.verified, who: x.verified ? user.name : 'Lap Top', subject: `ledger(${hc.name}): delete ${x.id}` }, x.id),
          id: x.id, last: x.last, deletedAt: new Date(Date.now() - x.minsAgo * 60000).toISOString(),
          summary: (hc.cfg.list ?? Object.keys(x.data)).slice(0, 3).filter((k: string) => x.data[k] !== undefined).map((k: string) => ({ field: k, value: String(x.data[k]) })),
        }))
        return send(res, 200, { records: list, complete: true, more: false, audit: true }), true
      }
      if (hc && method === 'GET' && b === 'history' && parts.length <= 5) {
        const rec = records(hc).find((r) => r.id === a)
        const gone = deletedOf(hc).find((x) => x.id === a)
        if (d === undefined) {
          if (!rec) return send(res, 200, { id: a, versions: [], audit: true }), true
          const all = timeline(hc, rec).map((v) => ({ ...commitItem(hc, v, rec.id), change: v.change, recordHash: v.recordHash, changes: v.changes, ...(v.unreadable ? { unreadable: true } : {}), ...(v.approximate ? { approximate: true } : {}) }))
          const start = Number(url.searchParams.get('cursor') || 0)
          const page = all.slice(start, start + 3)
          return send(res, 200, { id: rec.id, versions: page, audit: true, ...(start + 3 < all.length ? { cursor: String(start + 3) } : {}) }), true
        }
        if (gone && d === gone.last) {
          return send(res, 200, { id: gone.id, commit: commitItem(hc, { hash: gone.last, minsAgo: gone.minsAgo + 60, verified: true, who: user.name, subject: `ledger(${hc.name}): edit ${gone.id}` }, gone.id), recordHash: hashOf(gone.data), data: gone.data, hidden: 0, exists: false, current: false, changes: [] }), true
        }
        if (!rec) return send(res, 404, { error: 'not_found', message: 'no such version of this record' }), true
        const v = timeline(hc, rec).find((x) => x.hash === d)
        if (!v) return send(res, 404, { error: 'not_found', message: 'no such version of this record' }), true
        const [k1] = textKeys(hc, rec.data)
        const data = k1 ? { ...rec.data, [k1]: older(rec.data[k1]) } : { ...rec.data }
        return send(res, 200, {
          id: rec.id, commit: commitItem(hc, v, rec.id), recordHash: v.recordHash, data, hidden: 0, exists: true, current: v.recordHash === rec.hash,
          changes: k1 ? [{ path: k1, op: 'changed', old: rec.data[k1], new: older(rec.data[k1]) }, { path: 'meta.owner', op: 'removed', old: 'ann', new: null }] : [],
        }), true
      }
      if (hc && method === 'POST' && b === 'restore' && parts.length === 4) {
        if (readOnly || !user.canEdit) return send(res, 403, { error: 'read_only', message: 'read-only' }), true
        const body = await readBody(req)
        const rec = records(hc).find((r) => r.id === a)
        const key = `${hc.name}/${a}`
        const commitHash = String(body.commit ?? '')
        if (!rec) {
          const gone = deletedOf(hc).find((x) => x.id === a && x.last === commitHash)
          if (!gone) return send(res, 404, { error: 'not_found', message: 'the record did not exist in that commit' }), true
          if (body.hash) return send(res, 409, { error: 'conflict', message: 'record no longer exists', current: null }), true
          const errors = tryWrite(hc, (rows) => void rows.push(structuredClone(gone.data)))
          if (errors.length) return send(res, 409, { error: 'restore_needs_edit', message: 'that version no longer fits', data: gone.data, hidden: 0, hiddenPaths: [], commit: commitHash, errors }), true
          deleted.set(hc.name, deletedOf(hc).filter((x) => x !== gone))
          return send(res, 201, { id: gone.id, hash: hashOf(gone.data), data: gone.data, commit: commit(hc, 'restore', gone.id), restoredFrom: commitHash }), true
        }
        if (rec.hash !== body.hash) return send(res, 409, { error: 'conflict', message: 'record changed', current: rec }), true
        const [k1] = textKeys(hc, rec.data)
        const data = k1 ? { ...rec.data, [k1]: older(rec.data[k1]) } : { ...rec.data }
        if (commitHash.endsWith('ee'))
          return send(res, 409, { error: 'restore_needs_edit', message: 'that version no longer fits', data, hidden: 1, hiddenPaths: ['/token'], commit: commitHash, errors: k1 ? [{ collection: hc.name, id: rec.id, path: '/' + k1, rule: 'schema', message: 'no longer valid', keyword: 'format', params: {} }] : [] }), true
        if (commitHash.endsWith('ff') && !body.confirm_not_secret)
          return send(res, 422, { error: 'secret_suspected', message: 'looks like a secret', findings: [{ collection: hc.name, id: rec.id, path: '/' + (k1 ?? 'notes'), rule: 'secret-assignment', excerpt: 'pass…', tier: 'confirm' }] }), true
        const idx = hc.rows.indexOf(rec.data)
        const errors = tryWrite(hc, (rows) => void (rows[idx] = data))
        if (errors.length) return send(res, 422, { error: 'invalid', message: 'invalid record', errors }), true
        const sha = commit(hc, 'restore', rec.id)
        restored.set(key, [{ hash: fakeHash(key + sha), minsAgo: 0, verified: true, who: user.name, subject: `ledger(${hc.name}): restore ${rec.id}`, change: 'changed', restoredFrom: commitHash, recordHash: hashOf(data), changes: k1 ? [{ path: k1, op: 'changed', old: rec.data[k1], new: data[k1] }] : [] }, ...(restored.get(key) ?? [])])
        firstHash.set(key, fakeHash(key + 'old').slice(0, 16))
        return send(res, 200, { id: rec.id, hash: hashOf(data), data, commit: sha, restoredFrom: commitHash }), true
      }
    }
    if (head !== 'c') return send(res, 404, { error: 'not_found', message: 'no such endpoint' }), true
    const c = colls.get(cname)
    if (!c) return send(res, 404, { error: 'not_found', message: `unknown collection ${cname}` }), true

    if (method === 'GET' && rid === undefined) return send(res, 200, { records: records(c) }), true
    if (method === 'GET') {
      const rec = records(c).find((r) => r.id === rid)
      if (!rec) return send(res, 404, { error: 'not_found', message: 'record not found' }), true
      const backrefs: Record<string, Rec[]> = {}
      for (const br of refRules.filter((r) => r.to === c.name)) {
        const from = colls.get(br.collection)!
        backrefs[br.collection] = (backrefs[br.collection] ?? []).concat(
          records(from).filter((r) => {
            const v = r.data[br.field]
            const vs = br.many ? [].concat(v ?? []) : [v]
            return vs.some((x) => x === rec.data[br.toField] || br.allow.includes(String(x)))
          }),
        )
      }
      return send(res, 200, { ...rec, backrefs }), true
    }

    if (readOnly || !user.canEdit) return send(res, 403, { error: 'read_only', message: 'read-only' }), true
    if (alert) return send(res, 503, { error: 'history_rewritten', message: 'writes are paused', lastGood: alert.lastGood, remote: alert.remote }), true

    // a value like password=... is held until the editor says that it is not a secret
    const looksSecret = (collection: string, data: Record<string, unknown>) => {
      const field = Object.keys(data).find((k) => /(password|token)=\S/i.test(String(data[k])))
      return field === undefined ? null : { error: 'secret_suspected', message: 'looks like a secret', findings: [{ collection, path: '/' + field, rule: 'secret-assignment', excerpt: 'pass…', tier: 'confirm' }] }
    }
    if (method === 'POST' && rid === undefined) {
      const { data, confirm_not_secret } = await readBody(req)
      const held = confirm_not_secret ? null : looksSecret(c.cfg.name, data)
      if (held) return send(res, 422, held), true
      const id = idOf(c, data, c.rows.length)
      const dup = records(c).find((r) => r.id === id)
      if (dup && c.cfg.key?.length) return send(res, 409, { error: 'conflict', message: 'record exists', current: dup }), true
      const errors = writeRows(c, (rows) => rows.push(data))
      if (errors.length) return send(res, 422, { error: 'invalid', message: 'invalid record', errors }), true
      return send(res, 201, { id, hash: hashOf(data), data, ...(writeModePR ? pullRequest : { commit: commit(c, 'add', id) }) }), true
    }
    if (method === 'PUT' && rid !== undefined) {
      const { data, hash, confirm_not_secret } = await readBody(req)
      const held = confirm_not_secret ? null : looksSecret(c.cfg.name, data)
      if (held) return send(res, 422, held), true
      const cur = records(c).find((r) => r.id === rid)
      if (!cur) return send(res, 409, { error: 'conflict', message: 'record was deleted', current: null }), true
      if (cur.hash !== hash) return send(res, 409, { error: 'conflict', message: 'record changed', current: cur }), true
      const idx = c.rows.indexOf(cur.data)
      const newId = idOf(c, data, idx)
      const clash = newId !== rid && records(c).find((r) => r.id === newId)
      if (clash) return send(res, 409, { error: 'conflict', message: 'record exists', current: clash }), true
      const errors = writeRows(c, (rows) => void (rows[idx] = data))
      if (errors.length) return send(res, 422, { error: 'invalid', message: 'invalid record', errors }), true
      return send(res, 200, { id: newId, hash: hashOf(data), data, ...(writeModePR ? pullRequest : { commit: commit(c, 'edit', rid) }) }), true
    }
    if (method === 'DELETE' && rid !== undefined) {
      const cur = records(c).find((r) => r.id === rid)
      if (!cur) return send(res, 409, { error: 'conflict', message: 'record was deleted', current: null }), true
      if (cur.hash !== url.searchParams.get('hash')) return send(res, 409, { error: 'conflict', message: 'record changed', current: cur }), true
      const idx = c.rows.indexOf(cur.data)
      const gone = deletedOf(c) // read before the row goes: the made-up entries come from the rows
      const errors = writeRows(c, (rows) => void rows.splice(idx, 1))
      if (errors.length) return send(res, 422, { error: 'invalid', message: 'invalid after delete', errors }), true
      if (writeModePR) return send(res, 200, pullRequest), true
      const sha = commit(c, 'delete', rid)
      deleted.set(c.name, [{ id: rid, data: structuredClone(cur.data), last: fakeHash(`${c.name}${rid}${sha}`), hash: fakeHash(`${sha}del`), minsAgo: 0, verified: true }, ...gone.filter((x) => x.id !== rid)])
      return send(res, 200, { commit: sha }), true
    }
    return send(res, 404, { error: 'not_found', message: 'no such endpoint' }), true
  }

  return {
    name: 'rackbook-mock-api',
    apply: 'serve',
    configureServer(server) {
      baseline = new Set(check().map(errKey))
      server.middlewares.use((req, res, next) => {
        handle(req, res).then(
          (done) => {
            if (!done) next()
          },
          (e) => send(res, 500, { error: 'internal', message: String(e) }),
        )
      })
    },
  }
}

/** A rule's own message and its translations in the params of its issues (as the server sends them). */
function ruleParams(params: Record<string, unknown>, message: string | undefined, i18n: Record<string, Record<string, string>> | undefined) {
  if (message) params.ruleMessage = message
  const tr = Object.fromEntries(Object.entries(i18n ?? {}).flatMap(([l, v]) => (v?.message ? [[l, v.message]] : [])))
  if (Object.keys(tr).length) params.ruleMessageI18n = tr
  return params
}


// A demo of the local sign-in and setup pages (design-local-accounts.md, 12). Sign in as demo / demo-password-1 with the
// code 123456; every other attempt gets the one answer a failed sign-in gets, whatever was wrong. The links to open at
// /auth/local/setup#<token>: invite-demo, reset-password-demo, reset-factor-demo, reset-all-demo, invite-norole-demo,
// expired-demo, claimed-demo (anything else is not valid).
// The CAPTCHA of the demo (MOCK_CAPTCHA): every attempt is used once, and says whether it carries a challenge. The test keys of the
// providers are not needed: the page shows a stand-in for the widget.
const mockCaptcha = ['image', 'turnstile', 'recaptcha', 'hcaptcha'].includes(process.env.MOCK_CAPTCHA ?? '') ? (process.env.MOCK_CAPTCHA as string) : ''
const mockAttempts = new Map<string, { challenge: boolean; kind: string }>()
let mockAttemptSeq = 0
let mockFailures = 0
const mockImage =
  'data:image/svg+xml;utf8,' +
  encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" width="240" height="80" viewBox="0 0 240 80"><rect width="240" height="80" fill="#fff"/>' +
      '<path d="M0 20 Q60 60 120 20 T240 40 M0 60 Q80 10 160 55 T240 20" stroke="#999" fill="none"/>' +
      '<text x="24" y="56" font-family="monospace" font-size="44" letter-spacing="14" fill="#223" transform="rotate(-4 120 40)">12345</text></svg>',
  )

function mockChallenge(kind: string, id: string) {
  if (mockCaptcha === 'image') return { provider: 'image', image: mockImage }
  if (mockCaptcha === 'turnstile') return { provider: 'turnstile', site_key: '1x00000000000000000000AA', action: kind, cdata: id }
  return { provider: mockCaptcha, site_key: mockCaptcha === 'recaptcha' ? '6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI' : '10000000-ffff-ffff-ffff-000000000001' }
}

/** The CAPTCHA step of the demo: null lets the request go on, otherwise the answer to give. */
function mockCaptchaGate(body: Record<string, any>, kind: string): { status: number; error: string } | null {
  if (!mockCaptcha) return null
  const a = mockAttempts.get(String(body.attempt ?? ''))
  if (!a || a.kind !== kind) return { status: 401, error: 'captcha_required' }
  mockAttempts.delete(String(body.attempt))
  if (!a.challenge) return null
  if (body.username === 'outage') return { status: 503, error: 'captcha_unavailable' }
  const right = mockCaptcha === 'image' ? String(body.captcha ?? '') === '12345' : body.captcha === 'mock-token'
  return right ? null : { status: 401, error: 'captcha_required' }
}

function localAuthDemo(p: string, body: Record<string, any>, res: ServerResponse) {
  const send = (r: ServerResponse, status: number, b: unknown) => {
    r.statusCode = status
    r.setHeader('Content-Type', 'application/json; charset=utf-8')
    r.end(JSON.stringify(b))
  }
  const fail = (status: number, error: string, extra: Record<string, unknown> = {}) => send(res, status, { error, message: error, ...extra })
  const sign = (b: Record<string, any>) => b.password === 'demo-password-1' && b.code === '123456'
  switch (p) {
    case '/auth/local/attempt': {
      const passkey = { publicKey: { challenge: 'AAAA', rpId: 'localhost', timeout: 60000, userVerification: 'preferred' } }
      const kind = typeof body.context === 'string' && body.context ? body.context : 'login'
      if (!mockCaptcha || (kind !== 'login' && kind !== 'link')) return send(res, 200, { attempt: 'demo-attempt', captcha: false, passkey })
      const id = (++mockAttemptSeq).toString(16).padStart(32, '0')
      const need = body.challenge === true || kind === 'link' || (process.env.MOCK_CAPTCHA_TRIGGER ?? 'always') === 'always' || mockFailures >= 3
      mockAttempts.set('demo-attempt-' + id, { challenge: need, kind })
      return send(res, 200, { attempt: 'demo-attempt-' + id, captcha: need, passkey, ...(need ? { challenge: mockChallenge(kind, id) } : {}) })
    }
    case '/auth/local/login': {
      const gate = mockCaptchaGate(body, 'login')
      if (gate) return fail(gate.status, gate.error)
      if (body.username !== 'demo' || !sign(body)) mockFailures++
      else mockFailures = 0
      if (body.username === 'busy') return fail(503, 'busy')
      if (body.username === 'throttled') return fail(429, 'too_many_attempts')
      if (body.username === 'sso') return fail(403, 'sso_required')
      if (body.username === 'norole') return fail(403, 'no_role')
      if (body.username === 'demo' && sign(body)) return send(res, 200, { ok: true, return: typeof body.return === 'string' && body.return ? body.return : '/' })
      return fail(401, 'sign_in_failed')
    }
    case '/auth/local/reauth':
      if (sign(body)) { freshMock.renew(); return send(res, 200, { ok: true, return: typeof body.return === 'string' && body.return ? body.return : '/' }) }
      return fail(401, 'sign_in_failed')
    case '/auth/local/setup/open': {
      const gate = mockCaptchaGate(body, 'link')
      if (gate) return fail(gate.status, gate.error)
      const t = String(body.token ?? '')
      const base = { username: 'dana', name: 'Dana', minLength: 12, expires: new Date(Date.now() + 70 * 3600000).toISOString() }
      const info: Record<string, any> = {
        'invite-demo': { kind: 'invite', scope: 'all', newPassword: true, currentPassword: false, newFactor: true, proveFactor: false, proveWith: [] },
        'invite-norole-demo': { kind: 'invite', scope: 'all', newPassword: true, currentPassword: false, newFactor: true, proveFactor: false, proveWith: [] },
        'reset-password-demo': { kind: 'reset', scope: 'password', newPassword: true, currentPassword: false, newFactor: false, proveFactor: true, proveWith: ['totp', 'passkey'] },
        'reset-factor-demo': { kind: 'reset', scope: 'second_factor', newPassword: false, currentPassword: true, newFactor: true, proveFactor: false, proveWith: [] },
        'reset-all-demo': { kind: 'reset', scope: 'all', newPassword: true, currentPassword: false, newFactor: true, proveFactor: false, proveWith: [] },
      }
      if (t === 'expired-demo') return fail(410, 'invite_expired')
      if (t === 'claimed-demo') return fail(409, 'invite_claimed')
      if (!info[t]) return fail(404, 'invite_invalid')
      return send(res, 200, { ...base, ...info[t] })
    }
    case '/auth/local/setup/totp':
      return send(res, 200, { enrol: 'demo-enrol', secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP', uri: 'otpauth://totp/Rackbook:dana?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Rackbook' })
    case '/auth/local/setup/passkey':
      return send(res, 200, { ceremony: 'demo-ceremony', options: { publicKey: { challenge: 'AAAA', rp: { name: 'Rackbook', id: 'localhost' }, user: { id: 'AAAA', name: 'dana', displayName: 'Dana' }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }], timeout: 60000 } } })
    case '/auth/local/setup/finish':
      if (body.password === 'password1234') return send(res, 422, { error: 'password_rules', message: 'common', rule: 'common', min: 12 })
      if (body.password === 'abcabcabcabc') return send(res, 422, { error: 'password_rules', message: 'weak', rule: 'weak', min: 12 })
      if (body.totp && body.totp.code === '000000') return fail(422, 'bad_code')
      if (body.proof && body.proof.code !== '123456' && !body.proof.passkey) return fail(401, 'sign_in_failed')
      if (body.current_password === 'wrong-password') return fail(401, 'sign_in_failed')
      return send(res, 200, { ok: true, signedIn: body.token !== 'invite-norole-demo', return: '/' })
  }
  return fail(404, 'not_found')
}
