import { useCallback, useEffect, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router'
import { X } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import { t } from '@/i18n'
import { applyState, type ApplyState } from '@/lib/applyState'
import { manyHosts, tally } from '@/lib/hostFilter'
import { issueText, type EditProblem, type FileDiff, type Issue, type Saved, type useEditFlow } from '@/lib/infraEdit'
import { shortHash, useInfraHosts } from '@/lib/infra'
import { confirmWithPasskey, freshWindow, goRenew, renewsInPlace, type FreshNeed } from '@/lib/freshSignIn'

export function DiffView({ diffs }: { diffs: FileDiff[] }) {
  return (
    <div className="space-y-3">
      {diffs.map((d) => (
        <div key={d.path} className="overflow-x-auto rounded-xl border bg-muted/30">
          <div className="border-b px-3 py-1.5 font-mono text-xs text-muted-foreground">{d.path}</div>
          <pre className="p-3 font-mono text-xs leading-relaxed">
            {d.diff.split('\n').map((l, i) => (
              <div
                key={i}
                className={
                  l.startsWith('@@')
                    ? 'text-muted-foreground'
                    : l.startsWith('+') && !l.startsWith('+++')
                      ? 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                      : l.startsWith('-') && !l.startsWith('---')
                        ? 'bg-destructive/10 text-destructive'
                        : ''
                }
              >
                {l || ' '}
              </div>
            ))}
          </pre>
        </div>
      ))}
    </div>
  )
}

const sevLabel = (s: Issue['severity']) => (s === 'error' ? t.infra.edit.issue.error : s === 'confirm' ? t.infra.edit.issue.confirm : t.infra.edit.issue.warning)

export function IssueList({ issues }: { issues: Issue[] }) {
  if (issues.length === 0) return null
  return (
    <ul className="space-y-1 text-sm">
      {issues.map((i, n) => (
        <li key={n} className="flex flex-wrap items-baseline gap-x-2">
          <span className={`rounded px-1.5 py-0.5 text-xs ${i.severity === 'warning' ? 'bg-muted text-muted-foreground' : i.severity === 'confirm' ? 'bg-amber-500/15 text-amber-700 dark:text-amber-400' : 'bg-destructive/10 text-destructive'}`}>
            {sevLabel(i.severity)}
          </span>
          <span className="break-words">{issueText(i)}</span>
          {i.file && <span className="font-mono text-xs text-muted-foreground">{t.infra.edit.issue.at(i.file)}</span>}
        </li>
      ))}
    </ul>
  )
}

/** What signing in again does to what was typed: kept for the way back, partly lost, or (secrets) never kept. */
export type Keep = 'kept' | 'lost' | 'secrets'

/**
 * A fresh sign-in to edit, renewed the way the person signed in: single sign-on and a local account go to their page and come back to
 * this one; a passkey is asked for here, and the page keeps what was typed.
 */
export function ReauthNotice({ need, reason, keep, onRenewed }: { need: FreshNeed | null; reason?: string; keep?: Keep; onRenewed?: () => void }) {
  const qc = useQueryClient()
  const [failed, setFailed] = useState(false)
  if (!need) {
    // the server did not say how this sign-in can be renewed: do not guess
    return (
      <div role="alert" className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">
        <p className="font-medium">{t.infra.edit.reauth.title}</p>
        <p className="mt-1 text-muted-foreground">{reason === 'no_second_factor' ? t.errors.freshNoSecondFactor : t.errors.freshUnavailable}</p>
        {reason === 'no_second_factor' && (
          <Link className="mt-2 inline-block" to="/account">
            <Button size="sm" variant="outline">
              {t.errors.freshAddFactor}
            </Button>
          </Link>
        )}
      </div>
    )
  }
  const n = need
  const how = t.infra.edit.reauth.how[n.method]
  const renew = async () => {
    setFailed(false)
    if (!renewsInPlace(n)) return goRenew(n)
    try {
      if (await confirmWithPasskey(n)) {
        await qc.invalidateQueries({ queryKey: ['rb', 'infra', 'write'] })
        onRenewed?.()
      }
    } catch {
      setFailed(true)
    }
  }
  return (
    <div role="alert" className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">
      <p className="font-medium">{t.infra.edit.reauth.title}</p>
      <p className="mt-1 text-muted-foreground">{t.infra.edit.reauth.body(t.infra.freshWindow(freshWindow(n)), how)}</p>
      {keep && <p className={`mt-1 ${keep !== 'kept' && !renewsInPlace(n) ? 'font-medium' : 'text-muted-foreground'}`}>{t.infra.edit.reauth.keep[renewsInPlace(n) ? 'stays' : keep]}</p>}
      {failed && <p className="mt-1 text-destructive">{t.infra.edit.reauth.passkeyFailed}</p>}
      <Button className="mt-2" size="sm" variant="outline" onClick={renew}>
        {t.infra.edit.reauth.action}
      </Button>
    </div>
  )
}

/** Why a change was not saved, in the dialog or next to the control. */
export function ProblemView({ problem: p, keep, onReload, onRenewed, reloadLabel }: { problem: EditProblem; keep?: Keep; onReload?: () => void; onRenewed?: () => void; reloadLabel?: string }) {
  if (p.kind === 'reauth') return <ReauthNotice need={p.need} keep={keep} onRenewed={onRenewed} />
  if (p.kind === 'message') {
    return (
      <p role="alert" className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm break-words text-destructive">
        {t.infra.edit.failed}
        {t.common.colon}
        {p.message}
      </p>
    )
  }
  if (p.kind === 'invalid') {
    return (
      <div role="alert" className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2">
        <p className="mb-2 text-sm font-medium text-destructive">{t.infra.edit.blocked}</p>
        <IssueList issues={p.issues} />
      </div>
    )
  }
  return (
    <div role="alert" className="rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2">
      <p className="text-sm font-medium text-destructive">{p.reason === 'later_commits' ? t.infra.edit.conflict.later(p.later.length) : t.infra.edit.conflict.title}</p>
      {p.reason !== 'later_commits' && <p className="mt-1 text-sm text-muted-foreground">{t.infra.edit.conflict.body}</p>}
      {p.diffs.length > 0 && (
        <div className="mt-2">
          <DiffView diffs={p.diffs} />
        </div>
      )}
      {onReload && p.reason !== 'later_commits' && (
        <Button size="sm" variant="outline" className="mt-2" onClick={onReload}>
          {reloadLabel ?? t.infra.edit.conflict.reload}
        </Button>
      )}
    </div>
  )
}

type Flow = ReturnType<typeof useEditFlow>

/** The diff and the checks of one review, with the secret-scan tick, which starts unticked for every review. */
function ReviewBody({ flow, commitLabel, closeLabel }: { flow: Flow; commitLabel: string; closeLabel: string }) {
  const [confirm, setConfirm] = useState(false)
  const { phase, outcome: o } = flow.state
  const busy = phase === 'committing'
  return (
    <>
      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto">
        {o && (
          <>
            <DiffView diffs={o.diffs} />
            <p className={`text-sm font-medium ${o.blocked ? 'text-destructive' : 'text-emerald-700 dark:text-emerald-400'}`}>{o.blocked ? t.infra.edit.blocked : t.infra.edit.allowed}</p>
            <IssueList issues={o.issues.filter((i) => i.severity !== 'warning')} />
            {o.issues.some((i) => i.severity === 'warning') && (
              <details className="text-sm">
                <summary className="cursor-pointer text-muted-foreground">{t.infra.edit.warnings}</summary>
                <div className="mt-2">
                  <IssueList issues={o.issues.filter((i) => i.severity === 'warning')} />
                </div>
              </details>
            )}
            {o.issues.some((i) => i.severity === 'confirm') && (
              <div className="flex items-center gap-2">
                <Checkbox id="confirm-secrets" checked={confirm} disabled={busy} onCheckedChange={(v) => setConfirm(!!v)} />
                <Label htmlFor="confirm-secrets">{t.infra.edit.confirmSecrets}</Label>
              </div>
            )}
          </>
        )}
      </div>
      <DialogFooter className="shrink-0">
        <Button variant="outline" disabled={busy} onClick={flow.close}>
          {closeLabel}
        </Button>
        {o && (
          <Button focusableWhenDisabled={busy} disabled={busy || (o.blocked && !(confirm && o.issues.every((i) => i.severity !== 'error')))} onClick={() => void flow.commit(confirm)}>
            {busy ? t.infra.edit.committing : commitLabel}
          </Button>
        )}
      </DialogFooter>
    </>
  )
}

/** The id of the saved notice, which gets the focus when a dialog closes after a save made in it. */
const SAVED_ID = 'rb-saved'

/** The notice may be far above or below what was used to save. */
const showSaved = () => document.getElementById(SAVED_ID)?.closest('[data-saved]')?.scrollIntoView({ block: 'nearest' })

/** Where the focus goes when the control that had it is gone. */
export function focusPage(): HTMLElement | true {
  const main = document.querySelector('main')
  if (!main) return true
  main.tabIndex = -1
  main.style.outline = 'none'
  return main
}

/**
 * The review of a change, in a dialog: the form behind it cannot be edited, so what is shown is what is committed. It cannot be closed
 * while committing.
 */
export function ReviewDialog({
  flow,
  title,
  description,
  commitLabel = t.infra.edit.commit,
  closeLabel = t.infra.edit.back2,
  keep,
  onReload,
}: {
  flow: Flow
  title: string
  description?: string
  commitLabel?: string
  closeLabel?: string
  keep?: Keep
  onReload?: () => void
}) {
  const { state, saved } = flow
  const open = state.key !== undefined
  // the notice of an earlier save may still be on the page: only a save made in this dialog leads to it
  const savedAtOpen = useRef(saved)
  const reloading = useRef(false)
  useEffect(() => {
    if (!open) return
    savedAtOpen.current = saved
    reloading.current = false
  }, [open, saved])
  const savedHere = () => saved !== null && saved !== savedAtOpen.current
  // the button that had the focus is disabled while committing: the error takes it
  const focusProblem = useCallback((el: HTMLDivElement | null) => el?.focus(), [])
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => !next && flow.close()}
      // after the scroll lock of the dialog is gone
      onOpenChangeComplete={(next) => !next && savedHere() && showSaved()}
    >
      <DialogContent showCloseButton={false} finalFocus={() => (savedHere() ? (document.getElementById(SAVED_ID) ?? focusPage()) : reloading.current ? focusPage() : true)} className="flex max-h-[calc(100dvh-2rem)] flex-col sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          {description && <DialogDescription>{description}</DialogDescription>}
        </DialogHeader>
        <p className="text-xs text-muted-foreground">{t.infra.edit.commitNote}</p>
        {state.phase === 'checking' && (
          <p role="status" className="text-sm text-muted-foreground">
            {t.infra.edit.checking}
          </p>
        )}
        {state.problem && (
          <div ref={focusProblem} tabIndex={-1} className="min-h-0 overflow-y-auto outline-none">
            <ProblemView
              problem={state.problem}
              keep={keep}
              onRenewed={flow.again}
              onReload={
                onReload &&
                (() => {
                  reloading.current = true // the button that opened the dialog goes away with the changes
                  flow.close()
                  onReload()
                })
              }
            />
          </div>
        )}
        <ReviewBody key={state.seq} flow={flow} commitLabel={commitLabel} closeLabel={closeLabel} />
      </DialogContent>
    </Dialog>
  )
}

/** The bar at the bottom of an editor, only there while something is unsaved. */
export function SaveBar({ text, note, onDiscard, onSave, canSave }: { text: string; note?: React.ReactNode; onDiscard: () => void; onSave: () => void; canSave: boolean }) {
  return (
    <div role="region" aria-label={t.infra.edit.bar.label} className="sticky bottom-0 z-20 -mx-4 mt-6 flex flex-wrap items-center gap-x-4 gap-y-2 border-t bg-background/95 px-4 py-3 backdrop-blur sm:-mx-8 sm:px-8">
      <div role="status" className="min-w-0 flex-1 text-sm">
        <p className="font-medium">{text}</p>
        {note && <p className="text-xs text-muted-foreground">{note}</p>}
      </div>
      <div className="flex gap-2">
        <Button
          variant="outline"
          onClick={() => {
            // the bar goes away with its buttons
            const page = focusPage()
            onDiscard()
            if (page !== true) page.focus({ preventScroll: true })
          }}
        >
          {t.infra.edit.bar.discard}
        </Button>
        <Button disabled={!canSave} onClick={onSave}>
          {t.infra.edit.bar.save}
        </Button>
      </div>
    </div>
  )
}

/** Says that unsaved changes came back after signing in again. */
export function RestoredNote({ partly, onDismiss }: { partly?: boolean; onDismiss: () => void }) {
  return (
    <div role="status" className="mb-4 flex items-center gap-3 rounded-lg border bg-muted/40 px-3 py-2 text-sm">
      <span className="min-w-0 flex-1">{partly ? t.infra.edit.restoredPartly : t.infra.edit.restored}</span>
      <Button size="icon-sm" variant="ghost" aria-label={t.infra.edit.dismiss} onClick={onDismiss}>
        <X />
      </Button>
    </div>
  )
}

/** The states in the order a long list is counted in. */
const STATE_ORDER: ApplyState[] = ['applied', 'waiting', 'failed', 'no_report', 'unavailable']

function HostStates({ saved, hosts }: { saved: Saved; hosts: string[] }) {
  // polled only while a notice is on screen
  const q = useInfraHosts(true)
  const status = q.data ? { hub: q.data.hub.state, head: q.data.repo.head, repoError: q.data.repo.error } : q.isError ? ('error' as const) : ('loading' as const)
  const variant = (s: ApplyState) => (s === 'failed' ? 'destructive' : s === 'applied' ? 'secondary' : 'outline')
  const reported = new Map(q.data?.hosts.map((h) => [h.name, h]))
  const states = new Map(
    hosts.map((name) => [name, applyState({ commit: saved.commit, savedAt: saved.savedAt, headBefore: saved.headBefore, receivedBefore: saved.receivedBefore[name] }, status, reported.get(name))]),
  )
  const list = (names: string[]) => (
    <ul className="space-y-1">
      {names.map((name) => {
        const s = states.get(name)!
        return (
          <li key={name} className="flex flex-wrap items-center gap-2">
            <Link to={`/infra/hosts/${encodeURIComponent(name)}`} className="font-mono text-xs break-all underline-offset-4 hover:underline">
              {name}
            </Link>
            <Badge variant={variant(s)}>{t.infra.edit.apply.state[s]}</Badge>
          </li>
        )
      })}
    </ul>
  )
  const hint = <p className="text-xs text-muted-foreground">{t.infra.edit.apply.hint}</p>
  if (!manyHosts(hosts.length)) {
    return (
      <div className="mt-2">
        {hint}
        <div className="mt-1">{list(hosts)}</div>
      </div>
    )
  }
  const failed = hosts.filter((name) => states.get(name) === 'failed')
  return (
    <div className="mt-2 space-y-2">
      {hint}
      {/* only the counts are read out again as the hosts report */}
      <div role="status">
        {tally([...states.values()], STATE_ORDER)
          .map(([s, n]) => `${t.infra.edit.apply.state[s]} ${n}`)
          .join(' · ')}
      </div>
      {failed.length > 0 && <div className="max-h-40 overflow-y-auto">{list(failed)}</div>}
      <details>
        <summary className="cursor-pointer text-muted-foreground">{t.infra.edit.apply.all(hosts.length)}</summary>
        <div className="mt-1 max-h-64 overflow-y-auto">{list(hosts)}</div>
      </details>
    </div>
  )
}

/** A save that worked, and how far the hosts it affects have got. It stays until dismissed, the next save or leaving the page. */
export function SavedNotice({ saved, onDismiss, className = 'mb-4' }: { saved: Saved; onDismiss: () => void; className?: string }) {
  const warnings = saved.issues.filter((i) => i.severity === 'warning')
  // without a dialog (the secrets page), bring the notice into view and give it the focus the form lost
  useEffect(() => {
    if (document.querySelector('[role=dialog]')) return
    if (document.activeElement === document.body) document.getElementById(SAVED_ID)?.focus({ preventScroll: true })
    showSaved()
  }, [saved])
  // with many hosts the notice is not one live region, which every poll would read out whole
  const many = manyHosts(saved.hosts?.length ?? 0)
  return (
    <div role={many ? undefined : 'status'} data-saved className={`${className} scroll-mt-20 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-sm`}>
      <div role={many ? 'status' : undefined} className="flex items-start gap-3">
        <p id={SAVED_ID} tabIndex={-1} className="min-w-0 flex-1 font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring">{saved.hosts === null ? t.infra.edit.revert.done(shortHash(saved.commit)) : t.infra.edit.saved(shortHash(saved.commit))}</p>
        <Button size="icon-sm" variant="ghost" aria-label={t.infra.edit.dismiss} onClick={onDismiss}>
          <X />
        </Button>
      </div>
      {warnings.length > 0 && (
        <div className="mt-2">
          <IssueList issues={warnings} />
        </div>
      )}
      {saved.hosts === null ? (
        <p className="mt-2 text-xs text-muted-foreground">
          {t.infra.edit.apply.hint}{' '}
          <Link to="/infra" className="text-primary underline underline-offset-4">
            {t.infra.edit.apply.hostsPage}
          </Link>
        </p>
      ) : saved.hosts.length === 0 ? (
        <p className="mt-2 text-xs text-muted-foreground">{t.infra.edit.apply.none}</p>
      ) : (
        <HostStates saved={saved} hosts={saved.hosts} />
      )}
    </div>
  )
}

export function EditLink({ to, children }: { to: string; children: React.ReactNode }) {
  return (
    <Link to={to} className="text-sm text-primary underline-offset-4 hover:underline">
      {children}
    </Link>
  )
}
