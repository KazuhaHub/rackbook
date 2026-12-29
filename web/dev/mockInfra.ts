// The infra repository and the hub of the demo (/infra, see the header of dev/mock.ts), kept in memory. A save that is not a preview
// changes the files, lists and membership, moves repo.head and leaves the reporting hosts behind; a few seconds later they report again:
// alpha-host applied, beta-host failed. A save made on an old base is a conflict, and a host_vars text naming a password or a token asks
// for the secret-scan confirmation.
import { createHash } from 'node:crypto'
import { parse, stringify } from 'yaml'
import { everySecond, LONG, LONG_NAME, LONG_TEXT } from './mockLong.ts'

const APPLY_AFTER_MS = 12_000
const sha = (s: string) => createHash('sha1').update(s).digest('hex')

type Reply = { status: number; body: unknown }
type Key = { name: string; key: string; type: string; fingerprint: string; comment?: string; options?: string[]; from?: string }
type Commit = { hash: string; author: string; time: string; subject: string; files: string[]; revertible: boolean; reason?: string; undo?: () => void }
type Host = { name: string; groups: string[]; content: string | null; saved: boolean; secrets: string[]; secretsBase: string }
type Report = { applied: string; result: 'ok' | 'failed'; at: number; applyAt?: number }

/** A whole-file diff, line by line (longest common subsequence). */
function diffOf(path: string, before: string, after: string) {
  const a = before.split('\n').filter((_, i, l) => i < l.length - 1 || l[i])
  const b = after.split('\n').filter((_, i, l) => i < l.length - 1 || l[i])
  const n = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0))
  for (let i = a.length - 1; i >= 0; i--) for (let j = b.length - 1; j >= 0; j--) n[i][j] = a[i] === b[j] ? n[i + 1][j + 1] + 1 : Math.max(n[i + 1][j], n[i][j + 1])
  const out = [`--- a/${path}`, `+++ b/${path}`, `@@ -1,${a.length} +1,${b.length} @@`]
  for (let i = 0, j = 0; i < a.length || j < b.length; ) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      out.push(' ' + a[i++])
      j++
    } else if (i < a.length && (j >= b.length || n[i + 1][j] >= n[i][j + 1])) out.push('-' + a[i++])
    else out.push('+' + b[j++])
  }
  return { path, status: 'modified' as const, diff: out.join('\n') + '\n' }
}

// a plain boolean or empty value is no secret, whatever its key is called
const plainValue = String.raw`(?:true|false|""|''|\[\]|\{\})[ \t]*(?:#.*)?$`
const secretLineRe = new RegExp(String.raw`^([ \t]*(?:- )?[^#:\n]*(?:secret|token|passw|private|credential|api[_-]?key)[^:\n]*: +)(?!${plainValue})\S.*$`, 'gim')

/**
 * The server's masking of a host_vars file, for the demo: only a "key: value" line whose key names a secret. shown has a
 * "(hidden-N)" line in its place, page shows "(hidden)", lines are what the placeholders stand for.
 */
function maskVars(content: string) {
  const lines: { mark: string; line: string }[] = []
  const shown = content.replace(secretLineRe, (line, prefix: string) => {
    const mark = `${prefix}(hidden-${lines.length + 1})`
    lines.push({ mark, line })
    return mark
  })
  return { shown, lines, page: shown.replace(/\(hidden-\d+\)/g, '(hidden)') }
}

/** The edited text with the hidden lines put back; null unless every placeholder is there once, unchanged and in order, and nothing else is hidden. */
function unmaskVars(current: string, edited: string) {
  const { lines } = maskVars(current)
  let next = 0
  const out = edited.split('\n').map((l) => {
    if (!l.includes('(hidden')) return l
    return lines[next]?.mark === l ? lines[next++].line : null
  })
  if (next !== lines.length || out.includes(null)) return null
  const text = out.join('\n')
  const after = maskVars(text)
  return after.shown === edited ? text : null
}

/** The fingerprint ssh-keygen -lf prints for the base64 part of a public key line. */
export const sshFingerprint = (base64: string) => 'SHA256:' + createHash('sha256').update(Buffer.from(base64, 'base64')).digest('base64').replace(/=+$/, '')

/** A made-up ed25519 public key that ssh-keygen reads: the key bytes are a hash of the seed, so it opens nothing. */
function madeUpKey(seed: string) {
  const field = (b: Buffer) => Buffer.concat([Buffer.from([0, 0, 0, b.length]), b])
  return 'ssh-ed25519 ' + Buffer.concat([field(Buffer.from('ssh-ed25519')), field(createHash('sha256').update(seed).digest())]).toString('base64')
}

export function createInfraMock(sshMode: string, hostCount = 0, unmasked = false, proposalCount = 0) {
  const start = Date.now()
  let head = 'a1b2c3d4e5f60718293a4b5c6d7e8f9012345678'
  const oldHead = '0123456789abcdef0123456789abcdef01234567'
  const hosts: Host[] = [
    { name: 'alpha-host', groups: ['hub', 'managed'], content: 'tailscale_ip: 100.64.0.1\nfeatures:\n  beszel-agent:\n    mode: websocket\n    hub_url: https://hub.example.org\n', saved: false, secrets: ['cloudflare_dns_token', 'feature_beszel-agent_token', 'Legacy_Key'], secretsBase: 'c'.repeat(40) },
    { name: 'beta-host', groups: ['managed'], content: 'tailscale_ip: 100.64.0.2\nbackup_token: demo-only-value\nfeatures: {}\n', saved: false, secrets: ['cloudflare_dns_token'], secretsBase: 'e'.repeat(40) },
    { name: 'gamma-host', groups: [], content: null, saved: false, secrets: [], secretsBase: '' },
  ]
  const reports: Record<string, Report> = {
    'alpha-host': { applied: head, result: 'ok', at: start - 299_000 },
    'beta-host': { applied: oldHead, result: 'failed', at: start - 299_000 },
  }
  // MOCK_HOSTS: managed hosts up to that many, in several groups; most applied, some failed, behind, silent or left off the key list
  const roles = ['edge', 'web', 'db', 'worker']
  const extra: string[] = []
  for (let i = 0; hosts.length < hostCount; i++) {
    const role = roles[i % roles.length]
    const name = `${role}-${String(Math.floor(i / roles.length) + 1).padStart(2, '0')}`
    hosts.push({ name, groups: ['managed', role], content: `tailscale_ip: 100.64.${1 + Math.floor(i / 250)}.${1 + (i % 250)}\nfeatures: {}\n`, saved: false, secrets: [], secretsBase: sha(name) })
    if (i % 23 !== 11) reports[name] = { applied: i % 19 === 7 ? oldHead : head, result: i % 29 === 3 ? 'failed' : 'ok', at: start - (i % 37 === 9 ? 2 * 86400_000 : 299_000) }
    if (i % 31 !== 5) extra.push(name)
  }
  // MOCK_LONG: many groups and features on every second host (every fourth has no host_vars file), and a key name too long to fit
  const longGroups = LONG ? ['web', 'database', 'monitoring', 'edge-nodes', 'backup'] : []
  if (LONG) {
    hosts.forEach((h, i) => {
      if (!(i % 2)) return
      h.groups = [...new Set(['managed', ...longGroups])]
      if (i > 2 && i % 4 === 1) h.content = null
      else if (h.content !== null) h.content = h.content.replace('features: {}\n', 'features:\n  beszel-agent: {}\n  fail2ban: {}\n  docker: {}\n  tailscale: {}\n  node-exporter: {}\n')
    })
    hosts[0].secrets.splice(1, 0, ('feature_' + 'long_'.repeat(20)).slice(0, 94) + '_token')
  }
  const fp = (s: string) => 'SHA256:' + s.padEnd(43, 'x').slice(0, 43)
  let ssh: { configured: boolean; keys: Key[]; hosts: string[] } = {
    configured: sshMode !== 'none',
    keys: sshMode === 'none' ? [] : [
      { name: 'alice-laptop', key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockMockMockMockMockMockMockMockMockMockMock alice@laptop', type: 'ssh-ed25519', fingerprint: fp('3q2+7wMockFingerprintAliceLaptop'), comment: 'alice@laptop' },
      { name: 'bob-yubikey', key: 'sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIMockMock', type: 'sk-ssh-ed25519@openssh.com', fingerprint: fp('9fKq1pMockFingerprintYubikey'), options: ['verify-required'], from: '100.64.0.0/10' },
    ],
    hosts: sshMode === 'none' || sshMode === 'hosts-empty' ? [] : ['alpha-host', ...extra],
  }
  if (LONG && ssh.keys[1]) ssh.keys[1] = { ...ssh.keys[1], name: LONG_NAME, options: ['no-touch-required', 'verify-required'], from: '100.64.0.0/10,192.0.2.0/24,198.51.100.0/24' }
  // MOCK_SSH_PROPOSALS: keys an AI client proposed, each for an hour, at most five as the server keeps
  let proposals = ['carol-desktop', 'dave-laptop', 'erin-workstation', 'frank-laptop', 'grace-desktop']
    .slice(0, Math.max(0, proposalCount))
    .map((name, i) => ({ id: `mock-proposal-${i + 1}`, name, key: madeUpKey(name), type: 'ssh-ed25519', client: 'Example Agent', expires: start + 3600_000 }))
  const commits: Commit[] = [
    { hash: head, author: 'Mock Editor', time: new Date(start - 3600_000).toISOString(), subject: 'infra(host_vars/alpha-host): enable beszel-agent', files: ['inventory/host_vars/alpha-host.yml'], revertible: true },
    { hash: oldHead, author: 'Mock Editor', time: new Date(start - 86400_000 * 2).toISOString(), subject: 'certs: add beta.example.org', files: ['roles/hub/files/certs.yml'], revertible: false, reason: 'not_editable' },
  ]

  const sshText = (s = ssh) => stringify({ ntp: 'pool', infra_ssh_admin_keys: s.keys.map(({ name, key, options, from }) => ({ name, key, ...(options ? { options } : {}), ...(from ? { from } : {}) })), infra_ssh_admin_hosts: s.hosts })
  const sshBase = () => (ssh.configured ? sha(sshText()) : '')
  const groupNames = [...new Set(['hub', 'managed', ...(hostCount > 3 ? roles : []), ...longGroups])]
  const inventory = (of = hosts) => stringify({ all: { children: Object.fromEntries(groupNames.map((g) => [g, { hosts: Object.fromEntries(of.filter((h) => h.groups.includes(g)).map((h) => [h.name, {}])) }])) } })
  const varsBase = (h: Host) => sha(h.content ?? '')
  const varsPath = (h: Host) => `inventory/host_vars/${h.name}.yml`
  const features = (h: Host) => {
    try {
      return Object.entries((parse(maskVars(h.content ?? '').page) as { features?: Record<string, Record<string, unknown>> } | null)?.features ?? {})
    } catch {
      return []
    }
  }

  const commit = (subject: string, files: string[], undo?: () => void) => {
    head = sha(head + subject + Date.now())
    commits.unshift({ hash: head, author: 'Mock Editor', time: new Date().toISOString(), subject, files, revertible: !!undo, undo })
    for (const r of Object.values(reports)) r.applyAt = Date.now() + APPLY_AFTER_MS
    return head
  }
  const report = (name: string) => {
    const r = reports[name]
    if (!r) return undefined
    if (r.applyAt && Date.now() >= r.applyAt) {
      if (r.result === 'ok') r.applied = head
      r.at = r.applyAt
      r.applyAt = undefined
    }
    const at = new Date(r.at).toISOString()
    return { appliedCommit: r.applied, result: r.result, message: LONG && hosts.findIndex((h) => h.name === name) % 2 ? LONG_TEXT : r.result === 'ok' ? 'applied' : 'feature beszel-agent failed', time: at, receivedAt: at, features: [{ name: 'beszel-agent', result: r.result }] }
  }
  const row = (h: Host) => {
    const rep = report(h.name)
    return { name: h.name, groups: h.groups, hasVars: h.content !== null, features: features(h).map(([n]) => n), ...(rep ? { report: rep } : {}), behind: !!rep && rep.appliedCommit !== head, managed: h.groups.includes('managed') }
  }

  const conflict = (path: string, before: string, after: string): Reply => ({ status: 409, body: { error: 'conflict', message: 'the file changed', reason: 'changed', later: [], files: [path], diffs: [diffOf(path, maskVars(before).page, maskVars(after).page)] } })
  const invalid = (code: string, message: string): Reply => ({ status: 422, body: { error: 'invalid', message, issues: [{ code, severity: 'error', message }] } })
  const noChange: Reply = { status: 422, body: { error: 'no_change', message: 'nothing changed' } }
  const warning = { code: 'inventory.no_secrets', severity: 'warning', file: 'secrets/gamma-host.sops.yaml', params: { host: 'gamma-host' }, message: 'managed host gamma-host has no secrets file' }

  /** One file's edit: the preview, or the commit that apply() makes. */
  function edit(body: any, path: string, before: string, after: string, subject: string, apply: () => () => void, issues: { severity: string }[] = [warning]): Reply {
    if (before === after) return noChange
    const confirm = issues.some((i) => i.severity === 'confirm')
    const blocked = issues.some((i) => i.severity === 'error') || (confirm && !body.confirmSecretScan)
    const diffs = [diffOf(path, maskVars(before).page, maskVars(after).page)]
    if (body.preview) return { status: 200, body: { diffs, issues, blocked } }
    if (blocked) return { status: 422, body: { error: 'invalid', message: 'the checks refuse this change', issues } }
    const undo = apply()
    return { status: 200, body: { commit: commit(subject, [path], undo), diffs, issues, blocked: false } }
  }

  function setVars(h: Host, body: any, content: string, subject: string): Reply {
    if (body.base !== varsBase(h)) return conflict(varsPath(h), h.content ?? '', content)
    try {
      parse(content)
    } catch {
      return invalid('yaml.invalid', 'not valid YAML')
    }
    const hidden = new Set(maskVars(h.content ?? '').lines.map((l) => l.line))
    const secretish = maskVars(content).lines.some((l) => !hidden.has(l.line))
    return edit(body, varsPath(h), h.content ?? '', content, subject, () => {
      const was = { content: h.content, saved: h.saved }
      h.content = content
      h.saved = true
      return () => Object.assign(h, was)
    }, secretish ? [{ code: 'secret.suspected', severity: 'confirm', file: varsPath(h), message: 'a value may be a secret' } as { severity: string }, warning] : [warning])
  }

  /** POST under /api/infra (parts: the path after it); null when this mock has no answer for it. */
  function post(parts: string[], body: any): Reply | null {
    const [a, name, c, d] = parts
    if (a === 'ssh-keys') {
      const keys: Key[] = (Array.isArray(body.keys) ? body.keys : []).map((k: Key) => {
        const line = k.key.split(/\s+/)
        return ssh.keys.find((x) => x.name === k.name && x.key === k.key) ?? { ...k, type: line[0], fingerprint: sshFingerprint(line[1] ?? ''), ...(line[2] ? { comment: line.slice(2).join(' ') } : {}) }
      })
      const next = { configured: true, keys, hosts: Array.isArray(body.hosts) ? (body.hosts as string[]) : [] }
      const path = 'inventory/group_vars/all.yml'
      if (body.base !== sshBase()) return conflict(path, sshText(), sshText(next))
      const issues = keys.length === 0 ? [{ code: 'ssh.empty', severity: 'error', file: path, message: 'infra_ssh_admin_keys is empty' }] : next.hosts.length === 0 ? [{ code: 'ssh.no_hosts', severity: 'warning', file: path, message: 'no host is listed' }] : []
      return edit(body, path, ssh.configured ? sshText() : 'ntp: pool\n', sshText(next), 'infra(group_vars/all): ssh admin keys', () => {
        const was = ssh
        ssh = next
        return () => (ssh = was)
      }, issues)
    }
    if (a === 'groups') {
      const path = 'inventory/hosts.yml'
      const next = hosts.map((h) => {
        const groups = new Set(h.groups)
        for (const x of body.changes ?? []) if (x.host === h.name) groups[x.member ? 'add' : 'delete'](x.group)
        return { ...h, groups: groupNames.filter((g) => groups.has(g)) }
      })
      if (body.base !== sha(inventory())) return conflict(path, inventory(), inventory(next))
      return edit(body, path, inventory(), inventory(next), 'infra(hosts): groups', () => {
        const was = hosts.map((h) => h.groups)
        next.forEach((n, i) => (hosts[i].groups = n.groups))
        return () => was.forEach((g, i) => (hosts[i].groups = g))
      })
    }
    if (a === 'commits' && c === 'revert') {
      const x = commits.find((k) => k.hash === name)
      if (!x?.revertible) return { status: 409, body: { error: 'revert_refused', message: 'cannot be reverted', reason: 'not_editable', files: [] } }
      if (commits.slice(0, commits.indexOf(x)).some((k) => k.files.some((f) => x.files.includes(f)))) return { status: 409, body: { error: 'revert_refused', message: 'a later commit changed the same files', reason: 'later_commits', files: x.files } }
      const diffs = [diffOf(x.files[0], `# as of ${x.hash.slice(0, 7)}\n`, '# as before it\n')]
      if (body.preview) return { status: 200, body: { diffs, issues: [], blocked: false } }
      x.undo?.()
      return { status: 200, body: { commit: commit(`revert: ${x.subject}`, x.files), diffs, issues: [], blocked: false } }
    }
    if (a !== 'hosts') return null
    const h = hosts.find((x) => x.name === name)
    if (!h) return { status: 404, body: { error: 'not_found', message: 'no such host' } }
    if (c === 'vars') {
      let content = String(body.content ?? '')
      if (body.base === varsBase(h) && maskVars(h.content ?? '').lines.length) {
        const whole = unmaskVars(h.content ?? '', content)
        if (whole === null) return { status: 422, body: { error: 'edit_failed', message: 'keep every "(hidden-N)" line exactly as it is, where it is, once each; change hidden values in Git' } }
        content = whole
      } else if (/\(hidden-\d+\)/.test(content) && body.base === varsBase(h)) {
        return { status: 422, body: { error: 'edit_failed', message: 'the file has no hidden values: take the "(hidden-N)" lines out' } }
      }
      return setVars(h, body, content, `infra(host_vars/${h.name}): edit variables`)
    }
    if (c === 'features' && d) {
      let doc: { features?: Record<string, unknown> }
      try {
        doc = (parse(h.content ?? '') as typeof doc | null) ?? {}
      } catch {
        return invalid('yaml.invalid', 'not valid YAML')
      }
      const { token, ...settings } = body.settings ?? {}
      doc.features = { ...doc.features }
      if (body.enabled) doc.features[d] = settings
      else delete doc.features[d]
      // a secret setting goes to the SOPS file; the demo only notes its key name
      const secret = `feature_${d}_token`
      if (!body.preview && token !== undefined && body.base === varsBase(h) && !h.secrets.includes(secret)) h.secrets.push(secret)
      return setVars(h, body, stringify(doc), `infra(host_vars/${h.name}): ${body.enabled ? 'set' : 'disable'} ${d}`)
    }
    if (c === 'secrets' && (d === 'set' || d === 'unset' || d === 'reencrypt')) {
      if (body.base !== h.secretsBase) return { status: 409, body: { error: 'conflict', message: 'the file changed', reason: 'changed', later: [], diffs: [] } }
      if (d === 'set' && !h.secrets.includes(body.key)) h.secrets.push(body.key)
      if (d === 'unset') h.secrets = h.secrets.filter((k) => k !== body.key)
      const path = `secrets/${h.name}.sops.yaml`
      h.secretsBase = sha(h.secretsBase + d + Date.now())
      return { status: 200, body: { commit: commit(`infra(secrets/${h.name}): ${d} ${body.key ?? ''}`.trim(), [path]), diffs: [], issues: [], blocked: false } }
    }
    return null
  }

  return {
    post,
    repo: () => ({ branch: 'main', head, syncedAt: new Date(Date.now() - 40_000).toISOString() }),
    hosts: () => hosts.map(row),
    /** GET /api/infra/hosts/{name} without hub and repo; null for an unknown host. */
    host(name: string) {
      const h = hosts.find((x) => x.name === name)
      if (!h) return null
      const r = row(h)
      // the file as seeded shows a hidden value on the host page; once saved it is shown as written
      const masked = maskVars(h.content ?? '')
      const demo = !h.saved && h.content !== null && !masked.lines.length
      return {
        behind: r.behind,
        ...(r.report ? { report: r.report } : {}),
        host: {
          name: h.name, groups: h.groups, hasVars: r.hasVars,
          vars: h.content === null || (unmasked && masked.lines.length) ? undefined : demo ? h.content + '    token: (hidden)\n' : masked.page,
          hidden: demo ? 1 : masked.lines.length,
          features: features(h).map(([n, settings]) => ({ name: n, enabled: true, settings })).concat([{ name: 'old-feature', enabled: false, settings: {} }]),
        },
      }
    },
    vars(name: string) {
      const h = hosts.find((x) => x.name === name)
      if (!h) return null
      const masked = maskVars(h.content ?? '')
      // as the server answers when it cannot give each hidden value a line of its own: no text at all
      if (unmasked && masked.lines.length) return { path: varsPath(h), exists: true, base: varsBase(h), hidden: masked.lines.length, content: '' }
      return { path: varsPath(h), exists: h.content !== null, base: varsBase(h), hidden: masked.lines.length, content: masked.shown, ...(masked.lines.length ? { masked: true } : {}) }
    },
    secrets(name: string) {
      const h = hosts.find((x) => x.name === name)
      return { base: h?.secretsBase ?? '', keys: (h?.secrets ?? []).map((k) => ({ name: k, editable: k !== 'Legacy_Key' })) }
    },
    sshProposals: () => proposals.filter((p) => p.expires > Date.now()).map(({ expires, ...p }) => ({ ...p, expiresInSeconds: Math.round((expires - Date.now()) / 1000) })),
    /** false for one that is unknown or has expired */
    dismissProposal(id: string) {
      const before = proposals.length
      proposals = proposals.filter((p) => p.id !== id || p.expires <= Date.now())
      return proposals.length < before
    },
    ssh: () => ({ base: sshBase(), configured: ssh.configured, keys: ssh.keys, hosts: ssh.hosts, managed: hosts.filter((h) => h.groups.includes('managed')).map((h) => h.name), problems: [] }),
    groups: () => ({ base: sha(inventory()), membership: { groups: groupNames, hosts: hosts.filter((h) => h.name !== 'gamma-host' || h.groups.length).map((h) => h.name), direct: Object.fromEntries(hosts.filter((h) => h.groups.length).map((h) => [h.name, h.groups])) } }),
    commits: () =>
      everySecond(
        commits.map((c) => ({ ...c, undo: undefined })),
        (c) => ({ ...c, subject: `${c.subject}: ${LONG_TEXT}`, files: Array.from({ length: 12 }, (_, i) => `inventory/host_vars/host-${i + 1}.yml`) }),
      ),
  }
}
