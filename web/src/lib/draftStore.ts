// The unsaved changes of an /infra editor, kept in sessionStorage while the person signs in again. No secret is ever put in: secret
// feature settings are left out, and a host_vars text or a key line that looks secret is not kept at all. What is read back is
// untrusted: every field is type-checked, also against the hosts, groups and features of now. Imports only relative .ts files so
// scripts/check-console-logic.mts can test it.
import { isSecretName } from './secretName.ts'

export const DRAFT_TTL_MS = 30 * 60 * 1000

export const draftKey = (path: string) => `rackbook:draft:${path}`

/** base: the version of the file the changes were made on; the save sends it, so a file changed since is a conflict. */
export type Stored = { base: string; data: unknown }

export function encodeDraft(user: string, path: string, base: string, data: unknown, now: number): string {
  return JSON.stringify({ user, path, base, at: now, data })
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v)
const isStr = (v: unknown): v is string => typeof v === 'string'
const isStrs = (v: unknown): v is string[] => Array.isArray(v) && v.every(isStr)
const isBool = (v: unknown): v is boolean => typeof v === 'boolean'

export function decodeDraft(raw: string | null, user: string, path: string, now: number): Stored | null {
  if (!raw || !user) return null
  let v: unknown
  try {
    v = JSON.parse(raw)
  } catch {
    return null
  }
  if (!isObj(v) || v.user !== user || v.path !== path || !isStr(v.base) || typeof v.at !== 'number') return null
  const age = now - v.at
  if (!(age >= 0 && age <= DRAFT_TTL_MS)) return null
  return { base: v.base, data: v.data }
}

// The values internal/secretscan refuses outright (rules.go, the block tier), looser where that is shorter.
const tokenRe =
  /PRIVATE KEY|AGE-SECRET-KEY|LS0tLS1CRUdJTi|gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{22}|\bsk-[\w-]{20}|xox[abposr]-[\w-]{10}|xapp-\d-[\w-]{10}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[\w-]{35}|(?:sk|rk)_live_[0-9a-zA-Z]{24}|eyJ[\w-]{8,}\.eyJ[\w-]{8}|glpat-[\w-]{20}|npm_[A-Za-z0-9]{36}|hf_[A-Za-z]{34}|tskey-[a-z]+-[\w-]{10}|SG\.[\w-]{22}\.[\w-]{43}|AccountKey=|"kty"|\bBearer [\w.~+/-]{20}/
/** A password in a URL, or a secret in its query. */
const urlSecretRe = /:\/\/[^/\s:@]+:[^/\s@]+@|[?&](?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd|key|sig|signature)=[^&\s]{8}/i
/** The key names whose values the server hides (secretKeyRe, internal/ansiblerepo/inventory.go). */
const hiddenKeyRe = /secret|token|passw|passphrase|private|credential|api[_-]?key/i

/** Does this text (host_vars YAML) hold or name anything that looks secret? It errs towards yes: what is not kept is only typed again. */
export function textLooksSecret(text: string): boolean {
  if (tokenRe.test(text) || urlSecretRe.test(text)) return true
  // a whole key at the start of a line ("api key:"), then every word before a colon or "=" (flow mappings, comments, quoted keys)
  const keys = [/^[ \t-]*["']?([^:#\n"']+?)["']?[ \t]*:/gm, /([^\s:=,{}[\]"'#?]+)["']?[ \t]*[:=]/g, /["']([^"'\n]+)["'][ \t]*:/g]
  return keys.some((re) => [...text.matchAll(re)].some((m) => isSecretName(m[1].trim()) || hiddenKeyRe.test(m[1])))
}

/** Something typed was left out of this draft when it was kept. */
export const partlyLost = (stored: Stored) => isObj(stored.data) && stored.data.lost === true

/**
 * Whether the server's checks say a value may be, or is, a secret; problems the repository already had are only warnings.
 */
export const findsSecret = (issues: { code: string; severity: string }[]) => issues.some((i) => i.severity === 'confirm' || (i.severity === 'error' && i.code.startsWith('secret.')))

// --- SSH keys ---

export type SSHRow = { name: string; key: string; type: string; fingerprint: string; comment?: string; options?: string[]; from?: string; proposed?: boolean; fresh: boolean; removed: boolean }
/** The changed list: rows as the table shows them, the ticked hosts, and the hosts that were ticked when the change began. */
export type SSHList = { base: string; rows: SSHRow[]; hosts: string[]; was: string[] }
/** The "add a key" form, not yet in the list. proposed: the key an AI client proposed, when the form was filled with one. */
export type SSHAdd = { line: string; name: string; from: string; options: string[]; proposed?: string }

/** A key type in short, for the list; null for one the editor does not know. */
export const keyKind = (type: string) => (type.startsWith('sk-') ? 'sk' : type === 'ssh-ed25519' ? 'ed25519' : type.startsWith('ecdsa-') ? 'ecdsa' : null)

export const emptyAdd: SSHAdd = { line: '', name: '', from: '', options: [] }
/** The options do not count: their boxes show only for a pasted security key. */
export const addPending = (a: SSHAdd) => !!(a.line.trim() || a.name || a.from)
/** Only what starts like a public key is kept of the key box: a private key pasted by mistake must not be. */
const publicLine = (line: string) => !line.trim() || (/^\s*(ssh-|ecdsa-|sk-(ssh|ecdsa)-)/.test(line) && !tokenRe.test(line))

export const sshChanges = (l: SSHList) =>
  l.rows.filter((r) => r.fresh || r.removed).length + l.hosts.filter((h) => !l.was.includes(h)).length + l.was.filter((h) => !l.hosts.includes(h)).length

export function keepSSH(list: SSHList | null, add: SSHAdd): { data: unknown; lost: boolean } {
  const kept = publicLine(add.line) ? add : { ...add, line: '' }
  const lost = !publicLine(add.line)
  return { data: { list: list && { rows: list.rows, hosts: list.hosts, was: list.was }, add: kept, ...(lost ? { lost } : {}) }, lost }
}

function sshRow(v: unknown): SSHRow | null {
  if (!isObj(v)) return null
  const { name, key, type, fingerprint, comment, options, from, proposed, fresh, removed } = v
  if (!isStr(name) || !isStr(key) || !isStr(type) || !isStr(fingerprint) || !isBool(fresh) || !isBool(removed)) return null
  if (comment !== undefined && !isStr(comment)) return null
  if (options !== undefined && !isStrs(options)) return null
  if (from !== undefined && !isStr(from)) return null
  if (proposed !== undefined && !isBool(proposed)) return null
  return { name, key, type, fingerprint, fresh, removed, ...(comment !== undefined ? { comment } : {}), ...(options ? { options } : {}), ...(from !== undefined ? { from } : {}), ...(proposed !== undefined ? { proposed } : {}) }
}

export function parseSSH(stored: Stored, knownHosts: string[]): { list: SSHList | null; add: SSHAdd } | null {
  const d = stored.data
  if (!isObj(d) || !isObj(d.add)) return null
  const a = d.add
  if (!isStr(a.line) || !isStr(a.name) || !isStr(a.from) || !isStrs(a.options)) return null
  if (a.proposed !== undefined && !isStr(a.proposed)) return null
  const add = { line: a.line, name: a.name, from: a.from, options: a.options, ...(a.proposed !== undefined ? { proposed: a.proposed } : {}) }
  if (d.list === null) return { list: null, add }
  const l = d.list
  const hosts = (v: unknown): v is string[] => isStrs(v) && v.every((h) => knownHosts.includes(h))
  if (!isObj(l) || !Array.isArray(l.rows) || !hosts(l.hosts) || !hosts(l.was)) return null
  const rows = l.rows.map(sshRow)
  if (rows.some((r) => !r)) return null
  return { list: { base: stored.base, rows: rows as SSHRow[], hosts: l.hosts, was: l.was }, add }
}

// --- groups ---

export type GroupChange = { host: string; group: string; member: boolean }

export function parseGroups(stored: Stored, groups: string[], hosts: string[]): GroupChange[] | null {
  const d = stored.data
  if (!isObj(d) || !Array.isArray(d.changes)) return null
  const ok = d.changes.every((c) => isObj(c) && isStr(c.host) && hosts.includes(c.host) && isStr(c.group) && groups.includes(c.group) && isBool(c.member))
  return ok ? (d.changes as GroupChange[]).map(({ host, group, member }) => ({ host, group, member })) : null
}

// --- a host: its host_vars text or one feature, which write the same file ---

export type HostDraft =
  | { target: 'vars'; base: string; text: string }
  | { target: 'feature'; name: string; base: string; enabled: boolean; vals: Record<string, string> }
export type FeatureShape = { name: string; settings: { name: string; secret?: boolean }[] }

/** What the server puts in place of a value it hides; sent back, it keeps the value. */
export const HIDDEN = '(hidden)'

const secretSetting = (s: { name: string; secret?: boolean }) => !!s.secret || isSecretName(s.name)

// a line the server put in place of a hidden part, as it wrote it: its key may name a secret, but the line holds none
const placeholderRe = /^[ \t]*(?:-[ \t]+)*(?:(?:"[^"\n]*"|'[^'\n]*'|[^:#\n"']+):[ \t]+|#[ \t]+)?\(hidden-\d+\)[ \t]*\r?$/gm

/**
 * What of a host draft may be kept. scanAsked: the last review asked to confirm that values are not secrets, so nothing is kept.
 * lost says that something typed will not be there after signing in again.
 */
export function keepHost(draft: HostDraft, features: FeatureShape[], scanAsked: boolean): { data: unknown; lost: boolean } {
  if (scanAsked) return { data: null, lost: true }
  if (draft.target === 'vars') {
    return textLooksSecret(draft.text.replace(placeholderRe, '')) ? { data: null, lost: true } : { data: { target: 'vars', text: draft.text }, lost: false }
  }
  const spec = features.find((f) => f.name === draft.name)
  if (!spec) return { data: null, lost: true }
  const vals: Record<string, string> = {}
  let lost = false
  for (const [k, v] of Object.entries(draft.vals)) {
    const s = spec.settings.find((x) => x.name === k)
    // the server's mark for a value it hides: nobody typed it, and the form takes it from the host again
    if (s && !s.secret && v === HIDDEN) continue
    if (s && !secretSetting(s) && !textLooksSecret(v)) vals[k] = v
    else if (v !== '') lost = true
  }
  return { data: { target: 'feature', name: draft.name, enabled: draft.enabled, vals, ...(lost ? { lost } : {}) }, lost }
}

export function parseHost(stored: Stored, features: FeatureShape[], varsEditable: boolean): HostDraft | null {
  const d = stored.data
  if (!isObj(d)) return null
  if (d.target === 'vars') return varsEditable && isStr(d.text) ? { target: 'vars', base: stored.base, text: d.text } : null
  if (d.target !== 'feature' || !isStr(d.name) || !isBool(d.enabled) || !isObj(d.vals)) return null
  const spec = features.find((f) => f.name === d.name)
  if (!spec) return null
  const vals: Record<string, string> = {}
  for (const [k, v] of Object.entries(d.vals)) {
    const s = spec.settings.find((x) => x.name === k)
    if (!s || secretSetting(s) || !isStr(v)) return null
    vals[k] = v
  }
  return { target: 'feature', name: d.name, base: stored.base, enabled: d.enabled, vals }
}
