import { Fragment, useEffect, useId, useRef, useState, useSyncExternalStore } from 'react'
import { Link } from 'react-router'
import { DataTable, DetailsTd, DetailsTh, Facts, PanelRow, ROW_DENSE, Td, Th, Thead, rowToggle, useOpenRows } from '@/components/DataTable'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { NativeSelect } from '@/components/ui/native-select'
import { Skeleton } from '@/components/ui/skeleton'
import { t } from '@/i18n'
import { errorMessage } from '@/lib/api'
import { confirmWithPasskey, freshNeed, freshWindow, goRenew, renewsInPlace, type FreshNeed } from '@/lib/freshSignIn'
import {
  ACTION_GROUPS,
  ACTION_INFO,
  DEFAULT_LINES,
  PRIORITIES,
  errorDetail,
  errorKey,
  failureKey,
  isCancellable,
  journalArgs,
  linesError,
  offeredActions,
  readPackages,
  secondsText,
  stillFresh,
  unitError,
  useInfraConsole,
  type ArgError,
  type ConsoleInfo,
} from '@/lib/infraConsole'
import type { ConsoleRun, ConsoleSnapshot, Run } from '@/lib/consoleRun'
import { refusalHolds, refusedSignInStands } from '@/lib/hostPage'
import { hostTabPath } from '@/lib/navPages'
import { cn } from '@/lib/utils'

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

/** One group of buttons; below them the run that one of them started. */
function Group({ id, output, children }: { id: string; output?: React.ReactNode; children: React.ReactNode }) {
  const g = t.infra.console.groups[id]
  return (
    <div className="min-w-0 rounded-xl border bg-card p-4 shadow-xs">
      <h3 className="text-sm font-semibold">{g.title}</h3>
      <p className="mb-3 text-xs text-muted-foreground">{g.hint}</p>
      {children}
      {output}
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

function PackageTable({ result, label }: { result: Record<string, unknown> | undefined; label: string }) {
  const c = t.infra.console.packages
  const rows = useOpenRows()
  const list = readPackages(result)
  if (!list) return null
  return (
    <div className="mb-3">
      {list.rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">{c.none}</p>
      ) : (
        <DataTable label={label} boxClassName="max-h-72 overflow-auto">
          <Thead>
            <Th>{c.name}</Th>
            <Th from="2xl" className="w-44">{c.current}</Th>
            <Th className="w-32 @2xl:w-44">{c.candidate}</Th>
            <Th from="4xl" className="w-32">{c.origin}</Th>
            <DetailsTh />
          </Thead>
          <tbody>
            {list.rows.map((p) => {
              const open = rows.isOpen(p.name)
              const panel = `package-${encodeURIComponent(p.name)}`
              const toggle = () => rows.toggle(p.name)
              const current = p.current || <span className="font-sans text-muted-foreground">{c.isNew}</span>
              return (
                <Fragment key={p.name}>
                  <tr {...rowToggle(toggle)} className={cn(ROW_DENSE, 'cursor-pointer hover:bg-muted/50')}>
                    <Td className="font-mono text-xs" title={p.name}>
                      {p.name}
                    </Td>
                    <Td from="2xl" className="font-mono text-xs" title={p.current || c.isNew}>
                      {current}
                    </Td>
                    <Td className="font-mono text-xs" title={p.candidate}>
                      {p.candidate}
                    </Td>
                    <Td from="4xl" className="text-xs text-muted-foreground" title={p.origin}>
                      {p.origin}
                    </Td>
                    <DetailsTd open={open} panel={panel} name={p.name} onToggle={toggle} size="xs" />
                  </tr>
                  <PanelRow id={panel} open={open} colSpan={5}>
                    <Facts
                      items={[
                        [c.name, <span className="font-mono break-all">{p.name}</span>],
                        [c.current, <span className="font-mono break-all">{current}</span>],
                        [c.candidate, <span className="font-mono break-all">{p.candidate}</span>],
                        [c.origin, p.origin],
                      ]}
                    />
                  </PanelRow>
                </Fragment>
              )
            })}
            {list.more && (
              <tr className="border-t">
                <td colSpan={5} className="px-3 py-1.5 text-xs text-muted-foreground">
                  {c.more(list.total ?? 0)}
                </td>
              </tr>
            )}
          </tbody>
        </DataTable>
      )}
    </div>
  )
}

/** A run: its output as it arrives, the stop button, and what the result means or why it was refused. */
function RunOutput({ run, out, info, name, canWrite, onStop }: { run: Run; out: ConsoleSnapshot['out']; info: ConsoleInfo; name: string; canWrite: boolean; onStop: () => void }) {
  const c = t.infra.console
  const label = (a: string) => c.actions[a] ?? a
  const logRef = useRef<HTMLPreElement>(null)
  const follow = useRef(true)
  // the output follows the end, unless the person scrolled up to read
  useEffect(() => {
    const el = logRef.current
    if (el && follow.current) el.scrollTop = el.scrollHeight
  }, [out])

  if (run.phase === 'error') {
    const key = run.error ? errorKey(run.error) : ''
    // what says something about the machine or the sign-in is shown above the groups
    if (!run.error || ['busy', 'not_listening', 'hub_unavailable', 'fresh_signin_required'].includes(key)) return null
    return (
      <div role="alert" className={`mt-4 ${redBox}`}>
        <p>{c.errors[key] ?? c.errors.other}</p>
        {errorDetail(run.error) && <Detail>{errorDetail(run.error)}</Detail>}
      </div>
    )
  }

  const running = run.phase === 'running'
  const cancellable = isCancellable(info, run.action)
  const done = run.done
  const failedKey = done && !done.ok ? failureKey(done.error) : ''
  const changed = run.phase === 'done' && done?.ok && ACTION_INFO[run.action]?.changesMachine
  return (
    <div className="mt-4 border-t pt-4">
      <div className="mb-2 flex flex-wrap items-center gap-x-3 gap-y-1">
        <h4 className="text-sm font-semibold">{running ? c.running(label(run.action)) : label(run.action)}</h4>
        {running && (
          <Button type="button" size="sm" variant="outline" disabled={!cancellable} onClick={onStop}>
            {c.stop}
          </Button>
        )}
        {running && !cancellable && <span className="text-xs text-muted-foreground">{c.cannotStop}</span>}
      </div>
      {run.action === 'apt.upgradable' && done?.ok && <PackageTable result={done.result} label={label(run.action)} />}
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
                <Link to={hostTabPath(name, 'config')} className="text-primary underline-offset-4 hover:underline">
                  {c.notInRepo.edit}
                </Link>
              </>
            )}
          </p>
        )}
      </div>
    </div>
  )
}

/**
 * The remote console of one machine: a few fixed actions, their output as it arrives, and what each result means. The run and what was
 * typed are in the store, which outlives the panel.
 */
export function ConsolePanel({ name, canWrite, store }: { name: string; canWrite: boolean; store: ConsoleRun }) {
  const c = t.infra.console
  const q = useInfraConsole(name)
  const { run, out, fields, refusedSignIn } = useSyncExternalStore(store.subscribe, store.get)
  const { unit, lines, logUnit, priority } = fields
  const [errors, setErrors] = useState<{ unit?: ArgError; lines?: ArgError; logUnit?: ArgError }>({})
  const [pending, setPending] = useState<string | null>(null)
  const [now, setNow] = useState(() => Date.now())
  const priorityId = useId()

  // the sign-in can run out while the page is open
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 10_000)
    return () => clearInterval(timer)
  }, [])

  if (q.isPending) return <Skeleton className="h-24 w-full" />
  const loadError = q.isError && (
    <p role="alert" className={`mb-4 ${redBox}`}>
      {c.loadFailed}
      {t.common.colon}
      {errorMessage(q.error)}
    </p>
  )
  // a poll that fails later keeps the output and the Stop button
  if (!q.data) return loadError

  const info = q.data
  const running = run?.phase === 'running'
  const offered = offeredActions(info)
  const fresh = stillFresh(info, now) && !refusedSignInStands(refusedSignIn, info, q.dataUpdatedAt)
  const runKey = run?.phase === 'error' && run.error ? errorKey(run.error) : ''
  // a refusal before the stream that says something about the machine is shown in the availability line
  const stateKey = (runKey === 'busy' || runKey === 'not_listening' || runKey === 'hub_unavailable') && refusalHolds(run?.refusedAt ?? 0, q.dataUpdatedAt) ? runKey : info.state
  const listening = info.state === 'listening'
  const blocked = !listening || !fresh || running
  const can = (a: string) => !offered || offered.has(a)
  const label = (a: string) => c.actions[a] ?? a
  const span = t.infra.freshWindow(freshWindow(info))
  // only a refusal about the sign-in says how to renew it; any other refusal leaves that to the console state
  const signInState = (runKey === 'fresh_signin_required' && run?.error?.body) || info
  const stale = !fresh && runKey !== 'fresh_signin_unavailable'

  const start = (action: string, args?: Record<string, unknown>, confirm?: boolean) =>
    void store.start({ action, ...(args && Object.keys(args).length ? { args } : {}), ...(confirm ? { confirm: true } : {}) })

  const unitOf = (u: string) => u.trim()
  const status = () => {
    const err = unitError(unit)
    setErrors({ unit: err })
    if (!err) start('unit.status', { unit: unitOf(unit) })
  }
  const restart = () => {
    const err = unitError(unit, { serviceOnly: true })
    setErrors({ unit: err })
    if (!err) start('unit.restart', { unit: unitOf(unit) })
  }
  const showLogs = () => {
    const e = { lines: linesError(lines), logUnit: unitError(logUnit, { optional: true }) }
    setErrors(e)
    if (!e.lines && !e.logUnit) start('journal.tail', journalArgs({ lines, unit: logUnit, priority }))
  }
  const ask = (action: string) => (ACTION_INFO[action]?.confirm ? setPending(action) : start(action))

  const dotColor = stateKey === 'listening' ? 'bg-emerald-500' : 'bg-amber-500'
  const runGroup = run ? ACTION_GROUPS.find((g) => g.actions.includes(run.action))?.id : undefined
  const outputOf = (group: string) => run && group === runGroup && <RunOutput key={run.seq} run={run} out={out} info={info} name={name} canWrite={canWrite} onStop={store.stop} />

  return (
    <div>
      {loadError}
      <p className="mb-3 text-xs text-muted-foreground">{c.hint}</p>
      <p role="status" className="mb-4 flex items-start gap-2 text-sm">
        <span aria-hidden className={`mt-1.5 size-2 shrink-0 rounded-full ${dotColor}`} />
        <span>{c.state[stateKey] ?? stateKey}</span>
      </p>
      {stale && <div className="mb-4"><SignInNotice span={span} alert={runKey === 'fresh_signin_required'} need={freshNeed(signInState)} reason={String(signInState.reason ?? '')} onRenewed={() => { store.signedInAgain(); void q.refetch() }} /></div>}
      <div className="space-y-4">
        <Group id="service" output={outputOf('service')}>
          <form
            className="max-w-xl"
            onSubmit={(e) => {
              e.preventDefault()
              status()
            }}
          >
            <Field label={c.fields.unit} error={errors.unit ?? null}>
              {(p) => <Input {...p} value={unit} onChange={(e) => store.setFields({ unit: e.target.value })} placeholder={c.fields.unitPlaceholder} autoComplete="off" spellCheck={false} className="font-mono" />}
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

        <Group id="logs" output={outputOf('logs')}>
          <form
            className="max-w-xl"
            onSubmit={(e) => {
              e.preventDefault()
              showLogs()
            }}
          >
            <div className="grid gap-x-3 sm:grid-cols-2">
              <Field label={c.fields.lines} error={errors.lines ?? null}>
                {(p) => <Input {...p} inputMode="numeric" value={lines} onChange={(e) => store.setFields({ lines: e.target.value })} placeholder={String(DEFAULT_LINES)} autoComplete="off" />}
              </Field>
              <div className="mb-3">
                <Label htmlFor={priorityId} className="mb-1 block text-xs text-muted-foreground">
                  {c.fields.priority}
                </Label>
                <NativeSelect id={priorityId} value={priority} onChange={(e) => store.setFields({ priority: e.target.value })}>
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
              {(p) => <Input {...p} value={logUnit} onChange={(e) => store.setFields({ logUnit: e.target.value })} placeholder={c.fields.unitPlaceholder} autoComplete="off" spellCheck={false} className="font-mono" />}
            </Field>
            <Button type="submit" size="sm" variant="outline" disabled={blocked || !can('journal.tail')}>
              {label('journal.tail')}
            </Button>
          </form>
        </Group>

        <Group id="packages" output={outputOf('packages')}>
          <div className="flex flex-wrap gap-2">
            {ACTION_GROUPS.find((g) => g.id === 'packages')!.actions.map((a) => (
              <Button key={a} type="button" size="sm" variant="outline" disabled={blocked || !can(a)} onClick={() => ask(a)}>
                {label(a)}
              </Button>
            ))}
          </div>
        </Group>

        <Group id="power" output={outputOf('power')}>
          <Button type="button" size="sm" variant="destructive" disabled={blocked || !can('system.reboot')} onClick={() => ask('system.reboot')}>
            {label('system.reboot')}
          </Button>
        </Group>
      </div>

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
                  start(a, undefined, true)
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
