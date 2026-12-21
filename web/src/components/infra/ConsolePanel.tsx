import { useEffect, useId, useRef, useState } from 'react'
import { Link } from 'react-router'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { NativeSelect } from '@/components/ui/native-select'
import { Skeleton } from '@/components/ui/skeleton'
import { t } from '@/i18n'
import { ApiError, errorMessage } from '@/lib/api'
import { confirmWithPasskey, freshNeed, freshWindow, goRenew, renewsInPlace, type FreshNeed } from '@/lib/freshSignIn'
import {
  ACTION_GROUPS,
  ACTION_INFO,
  DEFAULT_LINES,
  PRIORITIES,
  appendOutput,
  errorDetail,
  errorKey,
  failureKey,
  isCancellable,
  journalArgs,
  linesError,
  offeredActions,
  readPackages,
  runAction,
  secondsText,
  stillFresh,
  unitError,
  useInfraConsole,
  type ArgError,
  type ConsoleEvent,
  type DoneEvent,
} from '@/lib/infraConsole'

/** What is kept of the output in the page; the machine's own cap is larger. */
const MAX_OUTPUT = 400_000

type Run = {
  action: string
  phase: 'running' | 'done' | 'lost' | 'ended' | 'stopped' | 'error'
  done?: DoneEvent
  reason?: string
  truncated?: boolean
  error?: ApiError
}

const alertBox = 'rounded-lg border px-3 py-2 text-sm'
const amberBox = `${alertBox} border-amber-500/40 bg-amber-500/10`
const redBox = `${alertBox} border-destructive/30 bg-destructive/10 text-destructive`

function Detail({ children }: { children: React.ReactNode }) {
  return <p className="mt-1 text-xs break-words text-muted-foreground">{children}</p>
}

/** The prompt for a recent sign-in, renewed the way the person signed in: at the provider or the password page, or by passkey here. */
function SignInNotice({ span, alert, need, reason, onRenewed }: { span: string; alert: boolean; need: FreshNeed | null; reason?: string; onRenewed: () => void }) {
  const [failed, setFailed] = useState(false)
  const n = need
  const renew = async () => {
    if (!n) return
    setFailed(false)
    if (!renewsInPlace(n)) return goRenew(n)
    try {
      if (await confirmWithPasskey(n)) onRenewed()
    } catch {
      setFailed(true)
    }
  }
  return (
    <div role={alert ? 'alert' : 'status'} className={amberBox}>
      <p className="font-medium">{t.infra.console.signin.title}</p>
      <p className="mt-1 text-muted-foreground">{t.infra.console.signin.body(span)}</p>
      <p className="mt-1 text-muted-foreground">{n ? t.infra.edit.reauth.how[n.method] : reason === 'no_second_factor' ? t.errors.freshNoSecondFactor : t.errors.freshUnavailable}</p>
      {!n && reason === 'no_second_factor' && (
        <Link className="mt-2 inline-block" to="/account">
          <Button size="sm" variant="outline">
            {t.errors.freshAddFactor}
          </Button>
        </Link>
      )}
      {failed && <p className="mt-1 text-destructive">{t.infra.edit.reauth.passkeyFailed}</p>}
      {n && (
        <Button className="mt-2" size="sm" variant="outline" onClick={renew}>
          {t.infra.console.signin.action}
        </Button>
      )}
    </div>
  )
}

function Group({ id, children }: { id: string; children: React.ReactNode }) {
  const g = t.infra.console.groups[id]
  return (
    <div className="rounded-xl border bg-card p-4 shadow-xs">
      <h3 className="text-sm font-semibold">{g.title}</h3>
      <p className="mb-3 text-xs text-muted-foreground">{g.hint}</p>
      {children}
    </div>
  )
}

function Field({ label, error, children }: { label: string; error: ArgError; children: (p: { id: string; 'aria-invalid'?: boolean; 'aria-describedby'?: string }) => React.ReactNode }) {
  const id = useId()
  const errId = `${id}-err`
  return (
    <div className="mb-3">
      <Label htmlFor={id} className="mb-1 block text-xs text-muted-foreground">
        {label}
      </Label>
      {children({ id, ...(error ? { 'aria-invalid': true, 'aria-describedby': errId } : {}) })}
      {error && (
        <p id={errId} className="mt-1 text-xs text-destructive">
          {t.infra.console.argError[error]}
        </p>
      )}
    </div>
  )
}

function PackageTable({ result }: { result: Record<string, unknown> | undefined }) {
  const c = t.infra.console.packages
  const list = readPackages(result)
  if (!list) return null
  return (
    <div className="mb-3">
      {list.rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">{c.none}</p>
      ) : (
        <div className="max-h-72 overflow-auto rounded-xl border bg-card shadow-xs">
          <table className="w-full border-collapse text-sm">
            <thead className="bg-muted/60">
              <tr className="border-b text-left text-xs text-muted-foreground">
                {[c.name, c.current, c.candidate, c.origin].map((h) => (
                  <th key={h} scope="col" className="h-9 px-3 font-semibold whitespace-nowrap">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {list.rows.map((p) => (
                <tr key={p.name} className="border-b align-top last:border-0">
                  <td className="px-3 py-1.5 font-mono text-xs break-all">{p.name}</td>
                  <td className="px-3 py-1.5 font-mono text-xs break-all">{p.current || <span className="font-sans text-muted-foreground">{c.isNew}</span>}</td>
                  <td className="px-3 py-1.5 font-mono text-xs break-all">{p.candidate}</td>
                  <td className="px-3 py-1.5 text-xs break-words text-muted-foreground">{p.origin}</td>
                </tr>
              ))}
              {list.more && (
                <tr>
                  <td colSpan={4} className="px-3 py-1.5 text-xs text-muted-foreground">
                    {c.more(list.total ?? 0)}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

/** The remote console of one machine: a few fixed actions, their output as it arrives, and what each result means. */
export function ConsolePanel({ name, canWrite }: { name: string; canWrite: boolean }) {
  const c = t.infra.console
  const q = useInfraConsole(name)
  const [run, setRun] = useState<Run | null>(null)
  const [out, setOut] = useState({ text: '', cut: false })
  const [unit, setUnit] = useState('')
  const [lines, setLines] = useState('')
  const [logUnit, setLogUnit] = useState('')
  const [priority, setPriority] = useState('')
  const [errors, setErrors] = useState<{ unit?: ArgError; lines?: ArgError; logUnit?: ArgError }>({})
  const [pending, setPending] = useState<string | null>(null)
  const [forceStale, setForceStale] = useState(false)
  const [now, setNow] = useState(() => Date.now())
  const abort = useRef<AbortController | null>(null)
  const buf = useRef({ text: '', cut: false })
  const dirty = useRef(false)
  const logRef = useRef<HTMLPreElement>(null)
  const follow = useRef(true)
  const priorityId = useId()

  // the output arrives in many small pieces: the page is updated a few times a second
  useEffect(() => {
    const timer = setInterval(() => {
      if (dirty.current) {
        dirty.current = false
        setOut({ ...buf.current })
      }
    }, 100)
    return () => clearInterval(timer)
  }, [])
  // the sign-in can run out while the page is open
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 10_000)
    return () => clearInterval(timer)
  }, [])
  // leaving the page lets go of the stream; an action that cannot be stopped carries on on the machine
  useEffect(() => () => abort.current?.abort(), [])
  // the output follows the end, unless the person scrolled up to read
  useEffect(() => {
    const el = logRef.current
    if (el && follow.current) el.scrollTop = el.scrollHeight
  }, [out])

  if (q.isPending) return <Skeleton className="h-24 w-full" />
  if (q.isError) {
    return (
      <p role="alert" className={redBox}>
        {c.loadFailed}
        {t.common.colon}
        {errorMessage(q.error)}
      </p>
    )
  }

  const info = q.data
  const running = run?.phase === 'running'
  const offered = offeredActions(info)
  const fresh = stillFresh(info, now) && !forceStale
  const runKey = run?.phase === 'error' && run.error ? errorKey(run.error) : ''
  // a refusal before the stream that says something about the machine is shown in the availability line
  const stateKey = runKey === 'busy' || runKey === 'not_listening' || runKey === 'hub_unavailable' ? runKey : info.state
  const listening = info.state === 'listening'
  const blocked = !listening || !fresh || running
  const can = (a: string) => !offered || offered.has(a)
  const label = (a: string) => c.actions[a] ?? a
  const span = t.infra.freshWindow(freshWindow(info))
  const stale = !fresh && runKey !== 'fresh_signin_unavailable'

  const flush = () => {
    dirty.current = false
    setOut({ ...buf.current })
  }

  const start = async (action: string, args?: Record<string, unknown>, confirm?: boolean) => {
    if (abort.current) return
    const ctl = new AbortController()
    abort.current = ctl
    buf.current = { text: '', cut: false }
    follow.current = true
    flush()
    setRun({ action, phase: 'running' })
    const onEvent = (ev: ConsoleEvent) => {
      if (ev.type === 'output') {
        buf.current = appendOutput(buf.current, ev.data, MAX_OUTPUT)
        dirty.current = true
      } else if (ev.type === 'done') {
        flush()
        setRun({ action, phase: 'done', done: ev })
      } else if (ev.type === 'lost') {
        flush()
        setRun({ action, phase: 'lost', truncated: ev.truncated })
      } else if (ev.type === 'ended') {
        flush()
        setRun({ action, phase: 'ended', reason: ev.reason, truncated: ev.truncated })
      }
    }
    try {
      const finished = await runAction(name, { action, ...(args && Object.keys(args).length ? { args } : {}), ...(confirm ? { confirm: true } : {}) }, onEvent, ctl.signal)
      if (!finished) setRun((r) => (r && r.phase === 'running' ? { action, phase: 'lost' } : r))
    } catch (e) {
      flush()
      if (ctl.signal.aborted) setRun({ action, phase: 'stopped' })
      else if (e instanceof ApiError) {
        if (e.code === 'fresh_signin_required') setForceStale(true)
        setRun({ action, phase: 'error', error: e })
      } else setRun({ action, phase: 'lost' })
    } finally {
      abort.current = null
      void q.refetch()
    }
  }

  const unitOf = (u: string) => u.trim()
  const status = () => {
    const err = unitError(unit)
    setErrors({ unit: err })
    if (!err) void start('unit.status', { unit: unitOf(unit) })
  }
  const restart = () => {
    const err = unitError(unit, { serviceOnly: true })
    setErrors({ unit: err })
    if (!err) void start('unit.restart', { unit: unitOf(unit) })
  }
  const showLogs = () => {
    const e = { lines: linesError(lines), logUnit: unitError(logUnit, { optional: true }) }
    setErrors(e)
    if (!e.lines && !e.logUnit) void start('journal.tail', journalArgs({ lines, unit: logUnit, priority }))
  }
  const ask = (action: string) => (ACTION_INFO[action]?.confirm ? setPending(action) : void start(action))

  const cancellable = run ? isCancellable(info, run.action) : false
  const done = run?.done
  const failedKey = done && !done.ok ? failureKey(done.error) : ''
  const changed = run?.phase === 'done' && done?.ok && ACTION_INFO[run.action]?.changesMachine
  const dotColor = stateKey === 'listening' ? 'bg-emerald-500' : 'bg-amber-500'

  return (
    <div>
      <p className="mb-3 text-xs text-muted-foreground">{c.hint}</p>
      <p role="status" className="mb-4 flex items-start gap-2 text-sm">
        <span aria-hidden className={`mt-1.5 size-2 shrink-0 rounded-full ${dotColor}`} />
        <span>{c.state[stateKey] ?? stateKey}</span>
      </p>
      {stale && <div className="mb-4"><SignInNotice span={span} alert={runKey === 'fresh_signin_required'} need={freshNeed(run?.error?.body ?? info)} reason={String((run?.error?.body ?? info).reason ?? '')} onRenewed={() => { setForceStale(false); void q.refetch() }} /></div>}
      {run?.phase === 'error' && run.error && !['busy', 'not_listening', 'hub_unavailable', 'fresh_signin_required'].includes(runKey) && (
        <div role="alert" className={`mb-4 ${redBox}`}>
          <p>{c.errors[runKey] ?? c.errors.other}</p>
          {errorDetail(run.error) && <Detail>{errorDetail(run.error)}</Detail>}
        </div>
      )}

      <div className="grid gap-4 md:grid-cols-2">
        <Group id="service">
          <form
            onSubmit={(e) => {
              e.preventDefault()
              status()
            }}
          >
            <Field label={c.fields.unit} error={errors.unit ?? null}>
              {(p) => <Input {...p} value={unit} onChange={(e) => setUnit(e.target.value)} placeholder={c.fields.unitPlaceholder} autoComplete="off" spellCheck={false} className="font-mono" />}
            </Field>
            <div className="flex flex-wrap gap-2">
              <Button type="submit" size="sm" variant="outline" disabled={blocked || !can('unit.status')}>
                {label('unit.status')}
              </Button>
              <Button type="button" size="sm" variant="outline" disabled={blocked || !can('unit.restart')} onClick={restart}>
                {label('unit.restart')}
              </Button>
            </div>
          </form>
        </Group>

        <Group id="logs">
          <form
            onSubmit={(e) => {
              e.preventDefault()
              showLogs()
            }}
          >
            <div className="grid gap-x-3 sm:grid-cols-2">
              <Field label={c.fields.lines} error={errors.lines ?? null}>
                {(p) => <Input {...p} inputMode="numeric" value={lines} onChange={(e) => setLines(e.target.value)} placeholder={String(DEFAULT_LINES)} autoComplete="off" />}
              </Field>
              <div className="mb-3">
                <Label htmlFor={priorityId} className="mb-1 block text-xs text-muted-foreground">
                  {c.fields.priority}
                </Label>
                <NativeSelect id={priorityId} value={priority} onChange={(e) => setPriority(e.target.value)}>
                  <option value="">{c.fields.anyPriority}</option>
                  {PRIORITIES.map((p) => (
                    <option key={p} value={p}>
                      {c.priorities[p] ?? p}
                    </option>
                  ))}
                </NativeSelect>
              </div>
            </div>
            <Field label={c.fields.logUnit} error={errors.logUnit ?? null}>
              {(p) => <Input {...p} value={logUnit} onChange={(e) => setLogUnit(e.target.value)} placeholder={c.fields.unitPlaceholder} autoComplete="off" spellCheck={false} className="font-mono" />}
            </Field>
            <Button type="submit" size="sm" variant="outline" disabled={blocked || !can('journal.tail')}>
              {label('journal.tail')}
            </Button>
          </form>
        </Group>

        <Group id="packages">
          <div className="flex flex-wrap gap-2">
            {ACTION_GROUPS.find((g) => g.id === 'packages')!.actions.map((a) => (
              <Button key={a} type="button" size="sm" variant="outline" disabled={blocked || !can(a)} onClick={() => ask(a)}>
                {label(a)}
              </Button>
            ))}
          </div>
        </Group>

        <Group id="power">
          <Button type="button" size="sm" variant="destructive" disabled={blocked || !can('system.reboot')} onClick={() => ask('system.reboot')}>
            {label('system.reboot')}
          </Button>
        </Group>
      </div>

      {run && run.phase !== 'error' && (
        <div className="mt-6">
          <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1">
            <h3 className="text-sm font-semibold">{running ? c.running(label(run.action)) : label(run.action)}</h3>
            {running && (
              <Button type="button" size="sm" variant="outline" disabled={!cancellable} onClick={() => abort.current?.abort()}>
                {c.stop}
              </Button>
            )}
            {running && !cancellable && <span className="text-xs text-muted-foreground">{c.cannotStop}</span>}
          </div>
          {run.action === 'apt.upgradable' && done?.ok && <PackageTable result={done.result} />}
          <pre
            ref={logRef}
            role="log"
            aria-label={c.outputLabel}
            aria-live="off"
            tabIndex={0}
            onScroll={(e) => {
              const el = e.currentTarget
              follow.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24
            }}
            className="max-h-80 min-h-12 overflow-auto rounded-xl border bg-muted/40 p-4 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap"
          >
            {out.text || (running ? '' : c.outputEmpty)}
          </pre>
          {out.cut && <Detail>{c.outputClipped}</Detail>}

          <div role="status" className="mt-3 space-y-2 text-sm">
            {run.phase === 'done' && done && (
              <>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <Badge variant={done.ok ? 'secondary' : 'destructive'}>{done.ok ? c.result.ok : c.result.failed}</Badge>
                  {typeof done.exit === 'number' && <span className="text-xs text-muted-foreground">{c.result.exit(done.exit)}</span>}
                  {typeof done.tookMs === 'number' && <span className="text-xs text-muted-foreground">{c.result.took(secondsText(done.tookMs))}</span>}
                  {done.truncated && <span className="text-xs text-muted-foreground">{c.result.truncated}</span>}
                </div>
                {done.ok && run.action === 'system.reboot' && <p>{c.result.rebooting}</p>}
                {failedKey && (
                  <div className={redBox}>
                    <p>{c.failure[failedKey] ?? c.failure.other}</p>
                    {done.error?.message && <Detail>{done.error.message}</Detail>}
                  </div>
                )}
              </>
            )}
            {run.phase === 'lost' && <p className={redBox}>{c.lost}</p>}
            {run.phase === 'ended' && <p className={redBox}>{c.ended(run.reason ?? '')}</p>}
            {(run.phase === 'lost' || run.phase === 'ended') && run.truncated && <span className="text-xs text-muted-foreground">{c.result.truncated}</span>}
            {run.phase === 'stopped' && <p className="text-muted-foreground">{c.stopped}</p>}
            {changed && (
              <p className={`${alertBox} bg-muted/40`}>
                {c.notInRepo.text}
                {canWrite && (
                  <>
                    {' '}
                    <Link to={`/infra/hosts/${encodeURIComponent(name)}/edit`} className="text-primary underline-offset-4 hover:underline">
                      {c.notInRepo.edit}
                    </Link>
                  </>
                )}
              </p>
            )}
          </div>
        </div>
      )}

      {pending && (
        <AlertDialog open onOpenChange={(o) => !o && setPending(null)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{c.confirm[pending].title}</AlertDialogTitle>
              <AlertDialogDescription>{c.confirm[pending].body(name)}</AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>{c.confirmCancel}</AlertDialogCancel>
              <AlertDialogAction
                variant="destructive"
                onClick={() => {
                  const a = pending
                  setPending(null)
                  void start(a, undefined, true)
                }}
              >
                {c.confirm[pending].action}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
    </div>
  )
}
