// The remote console of /infra/hosts/{name} for the demo (MOCK_CONSOLE, see the header of dev/mock.ts): the state answer, and a run
// answered as the server does, as a text/event-stream with timers, with sample output for each action.
import type { ServerResponse } from 'node:http'
import { everySecond } from './mockLong.ts'

const FRESH_SECONDS = 43200
const NON_CANCELLABLE = new Set(['apt.upgrade', 'packages.repair', 'system.reboot'])
const NEEDS_LOCK = new Set(['unit.restart', 'apt.update', 'apt.upgrade', 'packages.repair', 'system.reboot'])
const CATALOG = ['unit.status', 'unit.restart', 'journal.tail', 'apt.update', 'apt.upgradable', 'apt.upgrade', 'packages.repair', 'system.reboot']
const UNIT = /^[A-Za-z0-9][A-Za-z0-9@_.:-]{0,199}\.(service|socket|timer|mount|target|path)$/
const PRIORITIES = ['emerg', 'alert', 'crit', 'err', 'warning', 'notice', 'info', 'debug']

type Step = { at: number; ev: Record<string, unknown> }

// what apt would upgrade on a Debian machine
const PACKAGES = [
  { name: 'libssl3', current: '3.0.11-1~deb12u1', candidate: '3.0.15-1~deb12u1', origin: 'Debian-Security:12/stable-security' },
  { name: 'openssl', current: '3.0.11-1~deb12u1', candidate: '3.0.15-1~deb12u1', origin: 'Debian-Security:12/stable-security' },
  { name: 'openssh-server', current: '1:9.2p1-2+deb12u2', candidate: '1:9.2p1-2+deb12u3', origin: 'Debian-Security:12/stable-security' },
  { name: 'openssh-client', current: '1:9.2p1-2+deb12u2', candidate: '1:9.2p1-2+deb12u3', origin: 'Debian-Security:12/stable-security' },
  { name: 'linux-image-6.1.0-25-amd64', current: '', candidate: '6.1.106-3', origin: 'Debian-Security:12/stable-security' },
  { name: 'linux-image-amd64', current: '6.1.99-1', candidate: '6.1.106-3', origin: 'Debian-Security:12/stable-security' },
  { name: 'libc6', current: '2.36-9+deb12u7', candidate: '2.36-9+deb12u8', origin: 'Debian:12.7/stable' },
  { name: 'libc-bin', current: '2.36-9+deb12u7', candidate: '2.36-9+deb12u8', origin: 'Debian:12.7/stable' },
  { name: 'tzdata', current: '2024a-0+deb12u1', candidate: '2024b-0+deb12u1', origin: 'Debian:12.7/stable' },
  { name: 'curl', current: '7.88.1-10+deb12u5', candidate: '7.88.1-10+deb12u8', origin: 'Debian-Security:12/stable-security' },
  { name: 'libcurl4', current: '7.88.1-10+deb12u5', candidate: '7.88.1-10+deb12u8', origin: 'Debian-Security:12/stable-security' },
  { name: 'systemd', current: '252.26-1~deb12u2', candidate: '252.30-1~deb12u2', origin: 'Debian:12.7/stable' },
]

// MOCK_LONG: versions too long to fit
const longVersion = (v: string) => v && `${v}+really-long-rebuild-suffix.20261201.g0123456789abcdef~bpo12+1`
const LISTED = everySecond(PACKAGES, (p) => ({ ...p, current: longVersion(p.current), candidate: longVersion(p.candidate) }))

const iso = (t: number) => new Date(t).toISOString().replace(/\.\d+Z$/, '+0000')

function journal(n: number, host: string, unit: string): string[] {
  const units = unit ? [unit.replace(/\.service$/, '')] : ['sshd', 'systemd', 'nginx', 'CRON', 'kernel', 'infra-agent']
  const text: Record<string, string[]> = {
    sshd: ['Accepted publickey for deploy from 100.64.0.7 port 51234 ssh2: ED25519 SHA256:abcd', 'pam_unix(sshd:session): session opened for user deploy(uid=1000) by (uid=0)', 'Received disconnect from 100.64.0.7 port 51234:11: disconnected by user'],
    systemd: ['Started Session 412 of User deploy.', 'Starting Daily apt download activities...', 'apt-daily.service: Deactivated successfully.', 'Finished Daily apt download activities.'],
    nginx: ['10.0.0.12 - - "GET /healthz HTTP/1.1" 200 2 "-" "kube-probe/1.29"', 'signal process started', 'worker process 2210 exited with code 0'],
    CRON: ['pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)', '(root) CMD (   cd / && run-parts --report /etc/cron.hourly)'],
    kernel: ['IPv4: martian source 10.0.0.9 from 10.0.0.1, on dev eth0', 'EXT4-fs (sda1): re-mounted. Quota mode: none.'],
    'infra-agent': ['console listening hub=https://100.88.32.2:11883', 'configuration run finished result=ok commit=a1b2c3d'],
  }
  const t0 = Date.now() - n * 7000
  return Array.from({ length: n }, (_, i) => {
    const u = units[i % units.length]
    const msgs = text[u] ?? ['started', 'reloaded configuration', 'stopped']
    return `${iso(t0 + i * 7000)} ${host} ${u}[${1000 + ((i * 37) % 900)}]: ${msgs[i % msgs.length]}\n`
  })
}

/** The fresh sign-in of MOCK_FRESH (dev/mockFresh.ts), when it is on it decides what the console says about it. */
type FreshGate = { kind?: string; isFresh(): boolean; refusal(): Record<string, unknown> | null; state(): Record<string, unknown> }

export function createConsoleMock(scenarios: Set<string>, gate?: FreshGate) {
  const enabled = !scenarios.has('off')
  // a sign-in is fresh for 12 hours; with "stale" it is not until the person signs in again (the link goes through /auth/oidc/start)
  const alwaysFresh = !scenarios.has('stale')
  let freshAt = Date.now() - 60_000
  let rebootUntil = 0
  let seq = 1200
  let running = false

  const fresh = () => (gate?.kind ? gate.isFresh() : alwaysFresh || Date.now() - freshAt < FRESH_SECONDS * 1000)
  const json = (res: ServerResponse, status: number, body: unknown) => {
    res.statusCode = status
    res.setHeader('Content-Type', 'application/json; charset=utf-8')
    res.end(JSON.stringify(body))
  }

  function state() {
    if (scenarios.has('hubdown')) return 'hub_unavailable'
    if (scenarios.has('notlistening') || Date.now() < rebootUntil) return 'not_listening'
    return 'listening'
  }

  function info() {
    const ok = fresh()
    if (gate?.kind) return { state: state(), ...gate.state(), actions: CATALOG.map((name) => ({ name, cancellable: !NON_CANCELLABLE.has(name) })) }
    return {
      state: state(),
      fresh: ok,
      ...(ok ? {} : { method: 'sso', signin: '/auth/oidc/start?fresh=1&return=/' }),
      ...(ok ? { freshUntil: new Date((alwaysFresh ? Date.now() : freshAt) + FRESH_SECONDS * 1000).toISOString() } : {}),
      ...(ok ? { signedInAt: new Date(alwaysFresh ? Date.now() - 60_000 : freshAt).toISOString() } : {}),
      maxAgeSeconds: FRESH_SECONDS,
      actions: CATALOG.map((name) => ({ name, cancellable: !NON_CANCELLABLE.has(name) })),
    }
  }

  /** The steps of an action: output over time, then done. */
  function plan(action: string, args: Record<string, any>, host: string): { steps: Step[]; end: number; after?: () => void } {
    const steps: Step[] = []
    let t = 150
    const out = (data: string, dt = 0) => steps.push({ at: (t += dt), ev: { type: 'output', data } })
    const done = (extra: Record<string, unknown> = {}, ok = true) => {
      steps.push({ at: t + 100, ev: { type: 'done', ok, exit: ok ? 0 : 1, tookMs: t, truncated: false, ...extra } })
      return t + 100
    }
    const refused = (message: string, reason: string) => {
      steps.push({ at: 250, ev: { type: 'done', ok: false, exit: 0, tookMs: 4, truncated: false, error: { code: 'refused', message, reason } } })
      return 250
    }
    if (NEEDS_LOCK.has(action) && scenarios.has('locked')) return { steps, end: refused('a configuration run is in progress', 'config_run') }
    if (NEEDS_LOCK.has(action) && scenarios.has('cooldown')) {
      return { steps, end: refused('the infra lock was let go a moment ago; a configuration run may be waiting for it, try again in a few seconds', 'cooldown') }
    }
    switch (action) {
      case 'unit.status': {
        const u = args.unit as string
        out(`● ${u} - ${u.replace(/\.\w+$/, '')} server\n`)
        out(`     Loaded: loaded (/lib/systemd/system/${u}; enabled; preset: enabled)\n`, 40)
        out('     Active: active (running) since Thu 2026-12-10 09:12:44 UTC; 1 day 1h ago\n', 40)
        out('   Main PID: 2210 (nginx)\n      Tasks: 3 (limit: 4620)\n     Memory: 6.1M\n        CPU: 1.204s\n', 40)
        out(`\n${iso(Date.now() - 60000)} ${host} ${u.replace(/\.\w+$/, '')}[2210]: worker process started\n`, 40)
        return { steps, end: done() }
      }
      case 'unit.restart':
        t = 900
        return { steps, end: done() }
      case 'journal.tail': {
        const lines = journal(Number(args.lines) || 200, host, args.unit ?? '')
        for (let i = 0; i < lines.length; i += 10) out(lines.slice(i, i + 10).join(''), 100)
        const end = scenarios.has('lost') ? t + 100 : done()
        if (scenarios.has('lost')) steps.push({ at: end, ev: { type: 'lost' } })
        return { steps, end }
      }
      case 'apt.update':
        for (const l of ['Hit:1 https://deb.debian.org/debian bookworm InRelease\n', 'Get:2 https://deb.debian.org/debian bookworm-updates InRelease [55.4 kB]\n', 'Get:3 https://security.debian.org/debian-security bookworm-security InRelease [48.0 kB]\n', 'Fetched 103 kB in 1s (118 kB/s)\n', 'Reading package lists...\n']) out(l, 450)
        if (scenarios.has('lost')) return { steps, end: t + 100 } // the stream is cut: no done, no lost
        return { steps, end: done() }
      case 'apt.upgradable': {
        out('Reading package lists...\nBuilding dependency tree...\nReading state information...\n', 300)
        out('Calculating upgrade...\n', 300)
        for (const p of LISTED) out(`Inst ${p.name} [${p.current}] (${p.candidate} ${p.origin} [amd64])\n`, 60)
        const more = scenarios.has('more')
        return { steps, end: done({ result: { packages: LISTED, total: more ? 342 : LISTED.length, more } }) }
      }
      case 'apt.upgrade': {
        out('Reading package lists...\nBuilding dependency tree...\nCalculating upgrade...\n', 400)
        out(`The following packages will be upgraded:\n  ${PACKAGES.map((p) => p.name).join(' ')}\n${PACKAGES.length} upgraded, 1 newly installed, 0 to remove and 0 not upgraded.\n`, 600)
        for (const p of PACKAGES) {
          out(`Preparing to unpack .../${p.name}_${p.candidate}_amd64.deb ...\n`, 250)
          steps.push({ at: t + 120, ev: { type: 'wait' } })
          out(`Unpacking ${p.name} (${p.candidate}) over (${p.current || 'new'}) ...\n`, 200)
        }
        for (const p of PACKAGES) out(`Setting up ${p.name} (${p.candidate}) ...\n`, 120)
        out('Processing triggers for libc-bin (2.36-9+deb12u8) ...\n', 300)
        return { steps, end: done() }
      }
      case 'packages.repair':
        for (const l of ['Setting up nginx (1.22.1-9+deb12u1) ...\n', 'Setting up openssh-server (1:9.2p1-2+deb12u3) ...\n', 'Processing triggers for man-db (2.11.2-2) ...\n']) out(l, 900)
        return { steps, end: done() }
      default: // system.reboot: done first, then the connection ends
        t = 600
        return { steps, end: done({ result: { note: 'rebooting' } }), after: () => (rebootUntil = Date.now() + 20_000) }
    }
  }

  function argsError(action: string, args: Record<string, any>): string {
    if (action === 'unit.status' || action === 'unit.restart') {
      if (typeof args.unit !== 'string' || !UNIT.test(args.unit)) return 'unit is not a unit name'
      if (action === 'unit.restart' && !args.unit.endsWith('.service')) return 'only a service can be restarted'
    } else if (action === 'journal.tail') {
      if (args.lines !== undefined && !(Number.isInteger(args.lines) && args.lines >= 1 && args.lines <= 1000)) return 'lines must be 1 to 1000'
      if (args.unit !== undefined && (typeof args.unit !== 'string' || !UNIT.test(args.unit))) return 'unit is not a unit name'
      if (args.priority !== undefined && !PRIORITIES.includes(args.priority) && !/^[0-7]$/.test(String(args.priority))) return 'unknown priority'
    } else if (Object.keys(args).length) return 'this action takes no arguments'
    return ''
  }

  return {
    enabled,
    /** The person signed in again for the console (GET /auth/oidc/start?fresh=1). */
    signedInAgain() {
      freshAt = Date.now()
    },
    /** GET …/console and POST …/console/run of one machine. */
    async handle(method: string, host: string, sub: string[], body: any, res: ServerResponse): Promise<void> {
      if (!enabled) return json(res, 404, { error: 'not_found', message: 'no such route' })
      if (sub[0] === undefined && method === 'GET') return json(res, 200, info())
      if (sub[0] !== 'run' || method !== 'POST') return json(res, 404, { error: 'not_found', message: 'no such route' })

      const action = String(body?.action ?? '')
      const args = body?.args && typeof body.args === 'object' ? body.args : {}
      if (!fresh()) {
        if (gate?.kind) return json(res, 403, gate.refusal())
        return json(res, 403, { error: 'fresh_signin_required', message: 'sign in again to use the console', method: 'sso', signin: '/auth/oidc/start?fresh=1&return=/', maxAgeSeconds: FRESH_SECONDS })
      }
      if (!CATALOG.includes(action)) return json(res, 400, { error: 'bad_request', message: `unknown action ${action}` })
      const bad = argsError(action, args)
      if (bad) return json(res, 400, { error: 'bad_request', message: bad })
      if (['system.reboot', 'apt.upgrade', 'packages.repair'].includes(action) && body.confirm !== true) {
        return json(res, 400, { error: 'confirm_required', message: `${action} needs confirm: true` })
      }
      if (scenarios.has('toomany')) return json(res, 503, { error: 'too_many', message: 'too many console sessions are open' })
      if (state() === 'hub_unavailable') return json(res, 503, { error: 'hub_unavailable', detail: 'missing', message: 'the console hub cannot be reached' })
      if (state() === 'not_listening') return json(res, 409, { error: 'not_listening', hub: 'not_listening', message: 'the host is not listening' })
      if (scenarios.has('busy') || running) return json(res, 409, { error: 'busy', scope: 'host', message: 'another console session is open on this host' })

      running = true
      res.statusCode = 200
      res.setHeader('Content-Type', 'text/event-stream')
      res.setHeader('Cache-Control', 'no-store')
      res.setHeader('X-Accel-Buffering', 'no')
      res.flushHeaders()
      const emit = (ev: Record<string, unknown>) => res.write(`data: ${JSON.stringify(ev)}\n\n`)
      emit({ type: 'started', ref: `rb-${++seq}`, session: 'mock-hub-session' })
      const { steps, end, after } = plan(action, args, host)
      const timers: NodeJS.Timeout[] = []
      let closed = false
      res.on('close', () => {
        closed = true
        running = false
        timers.forEach(clearTimeout)
      })
      for (const s of steps) timers.push(setTimeout(() => !closed && emit(s.ev), s.at))
      // a "wait" now and then while nothing else is sent, as the server does every 15 seconds
      if (end > 3000) for (let at = 1500; at < end; at += 1500) timers.push(setTimeout(() => !closed && emit({ type: 'wait' }), at))
      timers.push(
        setTimeout(() => {
          after?.()
          running = false
          if (!closed) res.end()
        }, end + 80),
      )
    },
  }
}
