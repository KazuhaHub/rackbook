import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Plus, ShieldAlert } from 'lucide-react'
import { Link } from 'react-router'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Textarea } from '@/components/ui/textarea'
import { EmptyState } from '@/components/common'
import { DataTable, DetailsTd, DetailsTh, Facts, PanelRow, ROW, Td, Th, Thead, Values, rowToggle, useOpenRows } from '@/components/DataTable'
import { InfraFrame, LoadError } from '@/components/infra/InfraFrame'
import { HostToolbar, NoHostMatch } from '@/components/infra/HostFilter'
import { HostPeek } from '@/components/infra/HostPeek'
import { IssueList, ReauthNotice, RestoredNote, ReviewDialog, SaveBar, SavedNotice } from '@/components/infra/EditReview'
import { UnsavedGuard, useStoredDraft, writeStoredDraft } from '@/components/UnsavedGuard'
import { useHostFilter, useScrollTop } from '@/hooks/use-host-filter'
import { t } from '@/i18n'
import { ApiError, apiFetch } from '@/lib/api'
import { hostState } from '@/lib/applyState'
import { bulkTargets, setTicked } from '@/lib/hostFilter'
import { useInfraHosts } from '@/lib/infra'
import { addPending, emptyAdd, keepSSH, keyKind, parseSSH, partlyLost, sshChanges, type SSHAdd, type SSHList, type SSHRow as Row } from '@/lib/draftStore'
import { sshProposalsKey, useEditFlow, writeNeed, useInfraSSHKeys, useSSHProposals, useWriteState, type SSHAdminKey, type SSHAdminState, type SSHKeyInfo, type SSHProposal, type Saved } from '@/lib/infraEdit'
import { fingerprintIn, isProposed, keyFile, proposalState, sameKey } from '@/lib/sshProposals'
import { cn } from '@/lib/utils'
import { useMeta } from '@/providers/meta'

// The rules are the role's (docs/ssh-admin-keys.md of the infra repository); the server checks them all, these only guide typing.
const nameRe = /^[a-z0-9][a-z0-9-]{0,63}$/
const skTypes = ['sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com']
const skOptions = ['no-touch-required', 'verify-required']

/** The name a key line suggests: its comment (user@host) in the form names take. */
const suggestName = (comment?: string) =>
  (comment ?? '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64)

/** The form in the dialog. What is typed lives on the page, so closing the dialog keeps it. */
function AddKey({ rows, value, onChange, onAdd, onClose }: { rows: Row[]; value: SSHAdd; onChange: (f: (a: SSHAdd) => SSHAdd) => void; onAdd: (r: Row) => void; onClose: () => void }) {
  const { name, line, from, options } = value
  // what the server says of the pasted line; an answer counts only while the text is still the one it was asked about
  const [answer, setAnswer] = useState<{ line: string; info?: SSHKeyInfo; problem?: string } | null>(null)
  // the fingerprint the person pasted for a proposed key; not kept: it is pasted again when the dialog is opened again
  const [printed, setPrinted] = useState('')
  const current = answer && answer.line === line ? answer : null
  const info = current?.info ?? null
  const problem = current?.problem ?? ''
  const checking = !!line.trim() && !current

  // asked of the server after the typing stops
  useEffect(() => {
    if (!line.trim()) return
    let cancelled = false
    const timer = setTimeout(() => {
      apiFetch<SSHKeyInfo>('/infra/ssh-keys/inspect', { method: 'POST', body: JSON.stringify({ key: line }) })
        .then((r) => {
          if (cancelled) return
          setAnswer({ line, info: r })
          onChange((a) => (a.line === line ? { ...a, name: a.name || suggestName(r.comment) } : a))
        })
        .catch((e) => {
          if (cancelled) return
          const code = e instanceof ApiError ? (e.body?.issues?.[0]?.code as string | undefined) : undefined
          setAnswer({
            line,
            problem:
              code === 'ssh.key_rsa'
                ? t.infra.edit.issue.codes['ssh.key_rsa']({})
                : code === 'ssh.key_decode'
                  ? t.infra.edit.ssh.keyDecode
                  : code === 'ssh.key_format'
                    ? t.infra.edit.ssh.keyFormat
                    : e instanceof Error
                      ? e.message
                      : t.infra.edit.failed,
          })
        })
    }, 350)
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [line, onChange])

  const live = rows.filter((r) => !r.removed)
  const nameTaken = live.some((r) => r.name === name)
  const dup = info ? live.find((r) => sameKey(r.key, info.key)) : undefined
  const isSK = !!info && skTypes.includes(info.type)
  // a key an AI client proposed is added only with the fingerprint from its own computer, also when its line was pasted here by hand;
  // another key put in its place is the person's own
  const waiting = useSSHProposals(true).data
  const mustMatch = !!info && isProposed(info.key, value.proposed, waiting ?? [])
  // the mark stays in the form, so the check holds after the proposal has expired
  const toMark = info && mustMatch && !(value.proposed && sameKey(info.key, value.proposed)) ? info.key : ''
  useEffect(() => {
    if (toMark) onChange((a) => ({ ...a, proposed: toMark }))
  }, [toMark, onChange])
  const pasted = fingerprintIn(printed)
  const matches = !!info && pasted === info.fingerprint
  const wrong = !!pasted && !matches
  const ready = !!info && nameRe.test(name) && !nameTaken && !dup && (!mustMatch || matches)
  const add = () => {
    if (!info || !ready) return
    onAdd({
      name,
      key: info.key,
      type: info.type,
      fingerprint: info.fingerprint,
      comment: info.comment,
      ...(isSK && options.length > 0 ? { options } : {}),
      ...(from.trim() ? { from: from.trim() } : {}),
      ...(mustMatch ? { proposed: true } : {}),
      fresh: true,
      removed: false,
    })
  }
  return (
    <>
      <div className="grid min-h-0 grid-cols-1 gap-4 overflow-y-auto p-1 md:grid-cols-2">
        <div className="space-y-1.5 md:col-span-2">
          <Label htmlFor="ssh-key">{t.infra.edit.ssh.keyLabel}</Label>
          <Textarea
            id="ssh-key"
            rows={3}
            spellCheck={false}
            autoComplete="off"
            value={line}
            placeholder={t.infra.edit.ssh.keyPlaceholder}
            onChange={(e) => onChange((a) => ({ ...a, line: e.target.value }))}
            className="font-mono text-xs"
          />
          <p className="text-xs text-muted-foreground">{t.infra.edit.ssh.keyHint}</p>
          {checking && <p className="text-xs text-muted-foreground">{t.infra.edit.ssh.checking}</p>}
          {problem && (
            <p role="alert" className="text-sm text-destructive">
              {problem}
            </p>
          )}
          {info && (
            <div role="status" className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-2 text-sm">
              <p>{t.infra.edit.ssh.keyOk(info.type)}</p>
              {(!mustMatch || matches) && (
                <p className="mt-1 break-all">
                  {t.infra.edit.ssh.fingerprintIs}
                  {t.common.colon}
                  <span className="font-mono text-xs">{info.fingerprint}</span>
                </p>
              )}
              {info.comment && (
                <p className="mt-1 break-all text-muted-foreground">
                  {t.infra.edit.ssh.commentIs}
                  {t.common.colon}
                  {info.comment}
                </p>
              )}
            </div>
          )}
          {dup && <p className="text-sm text-destructive">{t.infra.edit.ssh.keyTaken(dup.name)}</p>}
        </div>
        {mustMatch && (
          <div className="space-y-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 md:col-span-2">
            <p id="ssh-printed-hint" className="text-sm">
              {t.infra.edit.ssh.proposals.checkHint}
            </p>
            <code id="ssh-printed-command" className="block rounded bg-muted px-2 py-1 font-mono text-xs break-all">{`ssh-keygen -lf ${keyFile(info.type)}`}</code>
            <p id="ssh-printed-own" className="text-sm font-medium">
              {t.infra.edit.ssh.proposals.checkOwn}
            </p>
            <Label htmlFor="ssh-printed">{t.infra.edit.ssh.proposals.checkLabel}</Label>
            <Input id="ssh-printed" required aria-describedby="ssh-printed-hint ssh-printed-command ssh-printed-own ssh-printed-result" aria-invalid={wrong || undefined} value={printed} autoComplete="off" spellCheck={false} onChange={(e) => setPrinted(e.target.value)} className="bg-background font-mono text-xs" />
            <div id="ssh-printed-result">
              {/* on the page before it has something to say, so what appears in it is announced */}
              <div role="status">
                {matches ? (
                  <p className="text-sm text-emerald-700 dark:text-emerald-400">{t.infra.edit.ssh.proposals.checkOk}</p>
                ) : (
                  !pasted && printed.trim() && <p className="text-sm text-muted-foreground">{t.infra.edit.ssh.proposals.checkMissing}</p>
                )}
              </div>
              {wrong && (
                <p role="alert" className="text-sm text-destructive">
                  {t.infra.edit.ssh.proposals.checkWrong}
                </p>
              )}
            </div>
          </div>
        )}
        <div className="space-y-1.5">
          <Label htmlFor="ssh-name">{t.infra.edit.ssh.nameLabel}</Label>
          <Input id="ssh-name" value={name} autoComplete="off" spellCheck={false} onChange={(e) => onChange((a) => ({ ...a, name: e.target.value }))} className="font-mono" />
          <p className="text-xs text-muted-foreground">{t.infra.edit.ssh.nameHint}</p>
          {name && !nameRe.test(name) && <p className="text-sm text-destructive">{t.infra.edit.ssh.nameBad}</p>}
          {nameTaken && <p className="text-sm text-destructive">{t.infra.edit.ssh.nameTaken}</p>}
        </div>
        <div className="space-y-1.5">
          <Label htmlFor="ssh-from">{t.infra.edit.ssh.fromLabel}</Label>
          <Input id="ssh-from" value={from} autoComplete="off" spellCheck={false} onChange={(e) => onChange((a) => ({ ...a, from: e.target.value }))} className="font-mono" placeholder="100.64.0.0/10" />
          <p className="text-xs text-muted-foreground">{t.infra.edit.ssh.fromHint}</p>
        </div>
        {isSK && (
          <fieldset className="space-y-1.5 md:col-span-2">
            <legend className="text-sm font-medium">{t.infra.edit.ssh.optionsLabel}</legend>
            <div className="flex flex-wrap gap-4">
              {skOptions.map((o) => (
                <div key={o} className="flex items-center gap-2">
                  <Checkbox id={`ssh-opt-${o}`} checked={options.includes(o)} onCheckedChange={(v) => onChange((a) => ({ ...a, options: v ? [...a.options, o] : a.options.filter((x) => x !== o) }))} />
                  <Label htmlFor={`ssh-opt-${o}`} className="font-mono text-xs">
                    {o}
                  </Label>
                </div>
              ))}
            </div>
          </fieldset>
        )}
      </div>
      <DialogFooter className="shrink-0">
        <Button variant="outline" onClick={onClose}>
          {t.infra.edit.close}
        </Button>
        <Button disabled={!ready} onClick={add}>
          {t.infra.edit.ssh.add}
        </Button>
      </DialogFooter>
    </>
  )
}

const NotSaved = ({ className }: { className?: string }) => <span className={cn('shrink-0 rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] whitespace-nowrap text-amber-700 dark:text-amber-400', className)}>{t.infra.edit.ssh.badgeNew}</span>

const ProposedBadge = ({ className }: { className?: string }) => <span className={cn('shrink-0 rounded border border-amber-500/50 px-1.5 py-0.5 text-[11px] whitespace-nowrap text-amber-700 dark:text-amber-400', className)}>{t.infra.edit.ssh.proposals.proposedBadge}</span>

const RemovedBadge = () => <span className="shrink-0 rounded bg-destructive/10 px-1.5 py-0.5 text-[11px] whitespace-nowrap text-destructive">{t.infra.edit.ssh.badgeRemoved}</span>

/** A key type in short, as the lists show it. */
const shortType = (type: string) => {
  const kind = keyKind(type)
  return kind === 'sk' ? t.infra.edit.ssh.securityKey : (kind ?? type)
}

const NO_TOUCH = 'no-touch-required'
const touchLook = 'border-amber-500/50 bg-amber-500/15 text-amber-700 dark:text-amber-400'

/** What a key may do and from where, the option that weakens it first. */
function accessOf(r: Row) {
  const option = (o: string) => ({ text: o, node: <span className={cn('rounded border px-1.5 font-mono', o === NO_TOUCH ? touchLook : 'border-foreground/30')}>{o}</span> })
  const from = r.from
    ? {
        text: `${t.infra.edit.ssh.from}${t.common.colon}${r.from}`,
        node: (
          <span className="rounded border border-foreground/30 px-1.5">
            {t.infra.edit.ssh.from}
            {t.common.colon}
            <span className="font-mono">{r.from}</span>
          </span>
        ),
      }
    : { text: t.infra.edit.ssh.anyAddress, node: <span className="text-muted-foreground">{t.infra.edit.ssh.anyAddress}</span> }
  const options = r.options ?? []
  return [...options.filter((o) => o === NO_TOUCH).map(option), from, ...options.filter((o) => o !== NO_TOUCH).map(option)]
}

function KeyRow({ r, id, open, onOpen, onToggle, canRemove, readOnly }: { r: Row; id: string; open: boolean; onOpen: () => void; onToggle: () => void; canRemove: boolean; readOnly: boolean }) {
  const details: [string, string | undefined][] = [
    [t.infra.edit.ssh.name, r.name],
    [t.infra.edit.ssh.fingerprint, r.fingerprint],
    [t.infra.edit.ssh.type, r.type],
    [t.infra.edit.ssh.commentIs, r.comment],
    [t.infra.edit.ssh.options, r.options?.join(', ')],
    [t.infra.edit.ssh.from, r.from || t.infra.edit.ssh.anyAddress],
    [t.infra.edit.ssh.keyLabel, r.key],
  ]
  const panel = `ssh-key-${id}`
  return (
    <>
      <tr {...rowToggle(onOpen)} className={cn(ROW, 'cursor-pointer hover:bg-muted/50', r.removed && 'bg-destructive/5')}>
        <Td plain className="text-xs">
          <span className={cn('min-w-0 truncate font-mono font-medium', r.removed && 'text-muted-foreground line-through')} title={r.name}>
            {r.name}
          </span>
          {r.options?.includes(NO_TOUCH) && (
            <span className="shrink-0" title={t.infra.edit.ssh.needsNoTouch}>
              <ShieldAlert aria-hidden className="size-4 text-amber-600 dark:text-amber-400" />
              <span className="sr-only">{t.infra.edit.ssh.needsNoTouch}</span>
            </span>
          )}
          {/* a narrow table has room for one: removed, else not saved, else proposed; the panel says all */}
          {r.removed && <RemovedBadge />}
          {r.fresh && <NotSaved className={r.removed ? '@max-4xl:hidden' : undefined} />}
          {r.proposed && <ProposedBadge className={r.removed || r.fresh ? '@max-4xl:hidden' : undefined} />}
        </Td>
        <Td from="2xl" className="text-xs text-muted-foreground" title={r.type}>
          {shortType(r.type)}
        </Td>
        <Td from="2xl" plain className="text-xs">
          <Values label={`${r.name}${t.common.colon}${t.infra.edit.ssh.access}`} budget={26} items={accessOf(r)} />
        </Td>
        {!readOnly && (
          <td className="px-1.5">
            <div className="flex justify-end">
              <Button size="sm" variant="outline" className="px-2" disabled={!canRemove} aria-describedby={canRemove ? undefined : LAST_KEY_ID} aria-label={`${r.fresh || r.removed ? t.infra.edit.ssh.undo : t.infra.edit.ssh.remove}${t.common.colon}${r.name}`} onClick={onToggle}>
                {r.fresh || r.removed ? t.infra.edit.ssh.undo : t.infra.edit.ssh.remove}
              </Button>
            </div>
          </td>
        )}
        <DetailsTd open={open} panel={panel} name={r.name} onToggle={onOpen} />
      </tr>
      <PanelRow id={panel} open={open} colSpan={readOnly ? 4 : 5}>
        {r.options?.includes(NO_TOUCH) && (
          <p className="flex items-start gap-1.5 text-amber-700 dark:text-amber-400">
            <ShieldAlert aria-hidden className="size-4 shrink-0" />
            {t.infra.edit.ssh.needsNoTouch}
          </p>
        )}
        {(r.fresh || r.proposed || r.removed) && (
          <p className="flex flex-wrap gap-1">
            {r.removed && <RemovedBadge />}
            {r.fresh && <NotSaved />}
            {r.proposed && <ProposedBadge />}
          </p>
        )}
        <Facts items={details.map(([label, v]) => [label, <span className="font-mono break-all">{v || t.infra.edit.ssh.none}</span>])} />
      </PanelRow>
    </>
  )
}

/** A button that stays focusable while off has aria-disabled, not disabled. */
const OFF = 'aria-disabled:pointer-events-none aria-disabled:opacity-50'

/** The hosts the list is written to: each with whether its tick is saved, else how far the saved list has got there. */
function Hosts({
  all,
  managed,
  head,
  saved,
  ticked,
  lastSave,
  readOnly,
  onTick,
}: {
  all: string[]
  managed: string[]
  /** the head the list on screen is of */
  head?: string
  saved: string[]
  ticked: string[]
  /** the save whose notice is on the page */
  lastSave: Saved | null
  readOnly: boolean
  onTick: (hosts: string[], on: boolean) => void
}) {
  const q = useInfraHosts(true)
  const status = q.data && !q.isError ? { hub: q.data.hub.state, head: q.data.repo.head, repoError: q.data.repo.error } : null
  const reported = new Map(q.data?.hosts.map((h) => [h.name, h]))
  const on = new Set(ticked)
  const was = new Set(saved)
  const known = new Set(managed)
  const rows = new Map(
    all.map((h) => {
      const changed = on.has(h) !== was.has(h)
      const mark = lastSave ? { ...lastSave, receivedBefore: lastSave.receivedBefore[h] } : undefined
      const state = !changed && on.has(h) && status ? hostState(status, reported.get(h), { head, managed: known.has(h) }, mark) : null
      return [h, { name: h, groups: reported.get(h)?.groups ?? [], changed, state }]
    }),
  )
  const filter = useHostFilter(
    [...rows.values()],
    [
      { key: 'ticked', label: t.infra.hostFilter.status.ticked, is: (h) => on.has(h) },
      { key: 'unticked', label: t.infra.hostFilter.status.unticked, is: (h) => !on.has(h) },
      { key: 'failed', label: t.infra.hostFilter.status.failed, optional: true, bad: true, is: (h) => rows.get(h)?.state === 'failed' || rows.get(h)?.state === 'last_failed' },
      { key: 'waiting', label: t.infra.hostFilter.status.waiting, optional: true, is: (h) => rows.get(h)?.state === 'waiting' },
      { key: 'unsaved', label: t.infra.hostFilter.status.unsaved, optional: true, is: (h) => !!rows.get(h)?.changed },
    ],
  )
  const box = useScrollTop(filter.choiceKey)
  const tick = (hosts: string[], value: boolean) => {
    filter.keep(hosts)
    onTick(hosts, value)
  }
  const names = filter.shown.map((h) => h.name)
  const toTick = bulkTargets(names, ticked, true)
  const toUntick = bulkTargets(names, ticked, false)
  return (
    <>
      <HostToolbar filter={filter} />
      {!readOnly && filter.toolbar && (
        <div className="mb-2 flex flex-wrap gap-2">
          <Button size="sm" variant="outline" className={OFF} focusableWhenDisabled disabled={toTick.length === 0} onClick={() => tick(toTick, true)}>
            {t.infra.edit.ssh.tickShown(toTick.length)}
          </Button>
          <Button size="sm" variant="outline" className={OFF} focusableWhenDisabled disabled={toUntick.length === 0} onClick={() => tick(toUntick, false)}>
            {t.infra.edit.ssh.untickShown(toUntick.length)}
          </Button>
        </div>
      )}
      {filter.shown.length === 0 ? (
        <NoHostMatch filter={filter} />
      ) : (
        <div
          ref={box}
          role="group"
          aria-label={t.infra.edit.ssh.hostsTitle}
          // a long list scrolls in its box, which the keyboard must reach also when no tick can be changed
          tabIndex={filter.toolbar ? 0 : undefined}
          className={`overflow-y-auto rounded-xl border bg-card shadow-xs outline-none focus-visible:ring-3 focus-visible:ring-ring/50 ${filter.toolbar ? 'max-h-[min(26rem,65dvh)]' : ''}`}
        >
          <ul className="divide-y">
            {filter.shown.map(({ name: h, groups, changed, state }) => {
              const label = state === 'last_failed' ? t.infra.edit.ssh.lastFailed : state && t.infra.edit.apply.state[state]
              return (
                <li key={h} className="flex h-9 items-center gap-3 px-3">
                  <Checkbox id={`ssh-host-${h}`} checked={on.has(h)} disabled={readOnly} onCheckedChange={(v) => tick([h], !!v)} />
                  <Label htmlFor={`ssh-host-${h}`} title={h} className="block min-w-0 flex-1 truncate font-mono text-xs leading-snug sm:grow-0 sm:basis-80">
                    {h}
                  </Label>
                  <span className="hidden min-w-0 flex-1 basis-0 truncate text-xs text-muted-foreground sm:block" title={groups.join(', ')}>
                    {groups.join(', ')}
                  </span>
                  {changed && <NotSaved />}
                  {state && (
                    <Link to={`/infra/hosts/${encodeURIComponent(h)}`} className="shrink-0" aria-label={`${h}${t.common.colon}${label}`}>
                      <Badge variant={state === 'failed' || state === 'last_failed' ? 'destructive' : state === 'applied' ? 'secondary' : 'outline'}>{label}</Badge>
                    </Link>
                  )}
                  <HostPeek name={h} groups={groups} className="-mr-1.5 ml-auto" />
                </li>
              )
            })}
          </ul>
        </div>
      )}
    </>
  )
}

const dismissId = (id: string) => `ssh-dismiss-${id}`
const dropProposal = (id: string) => apiFetch(`/infra/ssh-keys/proposals/${encodeURIComponent(id)}`, { method: 'DELETE' })

/** The keys an AI client proposed with this account. Their fingerprints are not shown: the person brings them from the key's computer. */
function Proposals({ rows, add, onOpen }: { rows: Row[]; add: SSHAdd; onOpen: (p: SSHProposal, opener: HTMLElement) => void }) {
  const q = useSSHProposals(true)
  /** the key that could not be dismissed */
  const [failed, setFailed] = useState('')
  const P = t.infra.edit.ssh.proposals
  if (!q.data) {
    return q.isError ? (
      <p role="alert" className="mb-4 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
        {P.loadFailed}
      </p>
    ) : null
  }
  const list = q.data
  if (list.length === 0) return null
  const dismiss = async (i: number) => {
    const { id } = list[i]
    setFailed('')
    try {
      await dropProposal(id)
    } catch (e) {
      // one that is gone already only leaves the page
      if (!(e instanceof ApiError && e.statusCode === 404)) return setFailed(id)
    }
    // the card goes away with its button, so the focus moves first
    const next = list[i + 1]
    document.getElementById(next ? dismissId(next.id) : ADD_ID)?.focus()
    await q.refetch()
  }
  return (
    <section className="mb-6">
      <h2 className="text-base font-semibold">{P.title}</h2>
      <p className="mt-1 text-sm text-muted-foreground">{P.intro}</p>
      <Link to="/account" className="text-sm text-primary underline underline-offset-4">
        {P.clients}
      </Link>
      <ul className="mt-2 space-y-2">
        {list.map((p, i) => {
          const state = proposalState(p.key, rows, add, addPending(add))
          const row = state === 'saved' ? rows.find((r) => !r.fresh && sameKey(r.key, p.key)) : undefined
          const noteId = `ssh-proposal-note-${p.id}`
          return (
            <li key={p.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-xl border border-amber-500/40 bg-card px-3 py-2 shadow-xs sm:px-4">
              <div className="min-w-0 flex-1 basis-60 text-xs">
                <p className="flex flex-wrap items-center gap-x-3">
                  <span className="font-mono font-medium break-all">{p.name}</span>
                  <span className="text-muted-foreground">{shortType(p.type)}</span>
                </p>
                {p.client && <p className="mt-1 break-words text-muted-foreground">{P.client(p.client)}</p>}
                <p className="mt-1 text-muted-foreground">{P.expires(Math.ceil(p.expiresInSeconds / 60))}</p>
                {state !== 'ready' && (
                  <p id={noteId} className="mt-1 break-words text-amber-700 dark:text-amber-400">
                    {state === 'draft' ? P.inDraft : state === 'busy' ? P.formBusy : t.infra.edit.ssh.keyTaken(row!.name)}
                  </p>
                )}
                {failed === p.id && (
                  <p role="alert" className="mt-1 text-destructive">
                    {P.dismissFailed}
                  </p>
                )}
              </div>
              <div className="flex shrink-0 flex-wrap gap-2">
                {(state === 'ready' || state === 'busy') && (
                  <Button size="sm" disabled={state === 'busy'} aria-describedby={state === 'busy' ? noteId : undefined} aria-label={`${P.open} ${p.name}`} onClick={(e) => onOpen(p, e.currentTarget)}>
                    {P.open}
                  </Button>
                )}
                <Button id={dismissId(p.id)} size="sm" variant="outline" aria-label={`${P.dismiss} ${p.name}`} onClick={() => void dismiss(i)}>
                  {P.dismiss}
                </Button>
              </div>
            </li>
          )
        })}
      </ul>
    </section>
  )
}

/** What saving means, above the diff: the new keys, who gets root where, and the hosts that are new. */
function ReviewSummary({ list }: { list: SSHList }) {
  const R = t.infra.edit.ssh.review
  const fresh = list.rows.filter((r) => r.fresh)
  const keys = list.rows.filter((r) => !r.removed).length
  const newHosts = list.hosts.filter((h) => !list.was.includes(h)).length
  return (
    <div className="space-y-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">
      {fresh.length > 0 && (
        <div>
          <p className="font-medium">{R.newKeys}</p>
          <ul className="mt-1 space-y-1.5">
            {fresh.map((r) => (
              <li key={r.name} className="text-xs">
                <p className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span className="font-mono font-medium break-all">{r.name}</span>
                  {r.from ? (
                    <span className="break-all">
                      {t.infra.edit.ssh.from}
                      {t.common.colon}
                      <span className="font-mono">{r.from}</span>
                    </span>
                  ) : (
                    <span>{t.infra.edit.ssh.anyAddress}</span>
                  )}
                  {r.proposed && <ProposedBadge />}
                </p>
                <p className="font-mono break-all">{r.fingerprint}</p>
              </li>
            ))}
          </ul>
        </div>
      )}
      <p>{list.hosts.length > 0 ? R.access(keys, list.hosts.length) : R.noHosts}</p>
      {newHosts > 0 && <p className="font-medium">{R.newHosts(newHosts)}</p>}
    </div>
  )
}

type Draft = { list: SSHList | null; add: SSHAdd }
const untouched: Draft = { list: null, add: emptyAdd }

const listOf = (data: SSHAdminState): SSHList => ({ base: data.base, rows: data.keys.map((k) => ({ ...k, fresh: false, removed: false })), hosts: data.hosts, was: data.hosts })

/** The managed hosts first, in their order; a listed host that is no longer managed stays, so it can be unticked. */
const ordered = (managed: string[], hosts: string[]) => [...managed.filter((h) => hosts.includes(h)), ...hosts.filter((h) => !managed.includes(h))]

const ADD_ID = 'ssh-add-open'
const LAST_KEY_ID = 'ssh-last-key'

function SSHEditor({
  data,
  list,
  pending,
  lastSave,
  readOnly,
  onList,
  onOpenAdd,
}: {
  data: SSHAdminState & { head?: string }
  list: SSHList
  /** the add form holds something that is not in the list */
  pending: boolean
  lastSave: Saved | null
  readOnly: boolean
  onList: (f: (l: SSHList) => SSHList) => void
  onOpenAdd: (opener: HTMLElement) => void
}) {
  const openRows = useOpenRows()
  const rows = list.rows
  const live = rows.filter((r) => !r.removed)
  const unticked = data.hosts.some((h) => !list.hosts.includes(h))
  // undoing a removal is always fine; a new key can go unless it is all that is left of a list that had one
  const canRemove = (r: Row) => r.removed || live.length > 1 || (r.fresh && rows.every((x) => x.fresh))
  const lastKept = !readOnly && !rows.every(canRemove)
  const allHosts = [...data.managed, ...[...new Set([...data.hosts, ...list.was, ...list.hosts])].filter((h) => !data.managed.includes(h))]
  return (
    <>
      {!data.configured ? (
        <p className="mb-4 rounded-lg border bg-muted/40 px-3 py-2 text-sm">{t.infra.edit.ssh.notConfigured}</p>
      ) : (
        data.hosts.length === 0 && <p className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">{t.infra.edit.ssh.notEnabled}</p>
      )}
      {data.problems.some((p) => p.severity !== 'warning') && (
        <div role="alert" className="mb-4 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2">
          <p className="mb-2 text-sm font-medium text-destructive">{t.infra.edit.ssh.problems}</p>
          <IssueList issues={data.problems.filter((p) => p.severity !== 'warning')} />
        </div>
      )}
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-base font-semibold">{t.infra.edit.ssh.keysTitle}</h2>
        {!readOnly && (
          <Button id={ADD_ID} size="sm" variant="outline" onClick={(e) => onOpenAdd(e.currentTarget)}>
            <Plus />
            {pending ? t.infra.edit.ssh.addContinue : t.infra.edit.ssh.addTitle}
          </Button>
        )}
      </div>
      {rows.length === 0 ? (
        <EmptyState title={t.infra.edit.ssh.keysNone} />
      ) : (
        <DataTable label={t.infra.edit.ssh.keysTitle}>
          <Thead>
            <Th>{t.infra.edit.ssh.name}</Th>
            <Th from="2xl" className="w-28">{t.infra.edit.ssh.type}</Th>
            <Th from="2xl" className="w-64">{t.infra.edit.ssh.access}</Th>
            {!readOnly && (
              <Th className="w-20 px-1.5 @2xl:w-24" srOnly>
                {t.infra.edit.ssh.remove}
              </Th>
            )}
            <DetailsTh />
          </Thead>
          <tbody>
            {rows.map((r, i) => {
              const key = `${r.name}-${r.fingerprint}-${i}`
              return (
                <Fragment key={key}>
                  <KeyRow
                    r={r}
                    id={String(i)}
                    open={openRows.isOpen(key)}
                    onOpen={() => openRows.toggle(key)}
                    canRemove={canRemove(r)}
                    readOnly={readOnly}
                    onToggle={() => {
                      // the row of a new key goes away with its button, so the focus moves first
                      if (r.fresh) document.getElementById(ADD_ID)?.focus()
                      onList((l) => ({ ...l, rows: r.fresh ? l.rows.filter((_, j) => j !== i) : l.rows.map((x, j) => (j === i ? { ...x, removed: !x.removed } : x)) }))
                    }}
                  />
                </Fragment>
              )
            })}
          </tbody>
        </DataTable>
      )}
      {lastKept && (
        <p id={LAST_KEY_ID} className="mt-2 text-xs text-muted-foreground">
          {t.infra.edit.ssh.lastKey}
        </p>
      )}
      {rows.some((r) => r.removed) && <p className="mt-2 text-xs text-amber-700 dark:text-amber-400">{t.infra.edit.ssh.removedNote}</p>}

      <section className="mt-6">
        <div className="mb-2 flex flex-wrap items-baseline justify-between gap-x-3">
          <h2 className="text-base font-semibold">{t.infra.edit.ssh.hostsTitle}</h2>
          {allHosts.length > 0 && <span className="text-xs text-muted-foreground">{t.infra.edit.ssh.tickedCount(allHosts.filter((h) => list.hosts.includes(h)).length, allHosts.length)}</span>}
        </div>
        {allHosts.length === 0 ? (
          <EmptyState title={t.infra.edit.ssh.hostsNone} />
        ) : (
          <Hosts
            all={allHosts}
            managed={data.managed}
            // a draft kept from an older list is not the one the hosts applied
            head={list.base === data.base ? data.head : undefined}
            lastSave={lastSave}
            saved={data.hosts}
            ticked={list.hosts}
            readOnly={readOnly}
            onTick={(hosts, on) => onList((l) => ({ ...l, hosts: setTicked(l.hosts, hosts, on) }))}
          />
        )}
        {!readOnly && unticked && <p className="mt-2 text-xs text-amber-700 dark:text-amber-400">{t.infra.edit.ssh.hostsLoseAccess}</p>}
      </section>
    </>
  )
}

export default function InfraSSHKeys() {
  const { meta } = useMeta()
  const canWrite = !!meta.user?.canInfraWrite
  const user = meta.user?.id ?? ''
  // infra auditors read the list too; only administrators edit it
  const q = useInfraSSHKeys(!!meta.user?.canInfra)
  const write = useWriteState(canWrite)
  const flow = useEditFlow()
  const qc = useQueryClient()
  const data = q.data
  const stored = useStoredDraft(user, !!data)
  const restored = useMemo(() => (stored && data && canWrite ? parseSSH(stored, [...data.managed, ...data.hosts]) : null), [stored, data, canWrite])
  const [edited, setEdited] = useState<Draft>()
  const [noteClosed, setNoteClosed] = useState(false)
  const draft = edited ?? restored ?? untouched
  const [adding, setAdding] = useState(false)
  /** what opened the add dialog, to give the focus back to */
  const opener = useRef<HTMLElement | null>(null)
  const openAdd = (from: HTMLElement) => {
    opener.current = from
    setAdding(true)
  }
  const update = useCallback((f: (d: Draft) => Draft) => setEdited((prev) => f(prev ?? restored ?? untouched)), [restored])
  const setAdd = useCallback((f: (a: SSHAdd) => SSHAdd) => update((d) => ({ ...d, add: f(d.add) })), [update])

  const list = data ? (draft.list ?? listOf(data)) : null
  const setList = (f: (l: SSHList) => SSHList) =>
    update((d) => {
      const next = f(d.list ?? listOf(data!))
      return { ...d, list: sshChanges(next) > 0 ? next : null }
    })
  const changes = draft.list ? sshChanges(draft.list) : 0
  const pending = addPending(draft.add)
  const dirty = canWrite && (changes > 0 || pending)
  // when the branch has moved, read the list again; an open draft keeps the list it was made on, and no host state is shown
  const hostsHead = useInfraHosts(!!meta.user?.canInfra).data?.repo.head
  const listHead = data?.head
  const loaded = !!data
  const { refetch } = q
  useEffect(() => {
    if (!dirty && loaded && hostsHead && hostsHead !== listHead) void refetch()
  }, [dirty, loaded, hostsHead, listHead, refetch])
  const kept = keepSSH(draft.list, draft.add)
  const discard = () => {
    setEdited(untouched)
    setNoteClosed(true)
  }
  const save = () => {
    if (!data || !list) return
    const keys: SSHAdminKey[] = list.rows.filter((r) => !r.removed).map((r) => ({ name: r.name, key: r.key, ...(r.options?.length ? { options: r.options } : {}), ...(r.from ? { from: r.from } : {}) }))
    const hosts = ordered(data.managed, list.hosts)
    void flow.review(
      'ssh',
      '/infra/ssh-keys',
      { base: list.base, keys, hosts },
      {
        hosts: [...new Set([...data.hosts, ...hosts])],
        // a half-filled "add key" form was not part of the save and stays
        onSaved: () => {
          update((d) => ({ ...d, list: null }))
          setNoteClosed(true)
          // the proposals whose keys are in the list now; one that stays says so on its card
          const done = (qc.getQueryData<SSHProposal[]>(sshProposalsKey) ?? []).filter((p) => keys.some((k) => sameKey(k.key, p.key)))
          if (done.length > 0) void Promise.allSettled(done.map((p) => dropProposal(p.id))).then(() => qc.invalidateQueries({ queryKey: sshProposalsKey }))
        },
      },
    )
  }
  const reload = () => {
    discard()
    void q.refetch()
  }
  const keep = dirty ? (kept.lost ? 'lost' : 'kept') : undefined
  const onRenew = () => writeStoredDraft(user, draft.list?.base ?? data?.base ?? '', dirty ? kept.data : null)
  return (
    <InfraFrame page="sshKeys">
      {q.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : !data || !list ? (
        <LoadError error={q.error} />
      ) : (
        <>
          {!canWrite && <p className="mb-4 text-xs text-muted-foreground">{t.infra.edit.ssh.readOnly}</p>}
          {flow.saved && <SavedNotice saved={flow.saved} onDismiss={flow.dismiss} />}
          {restored && dirty && !noteClosed && <RestoredNote partly={!!stored && partlyLost(stored)} onDismiss={() => setNoteClosed(true)} />}
          {canWrite && write.data && !write.data.fresh && <ReauthNotice need={writeNeed(write.data)} reason={write.data?.reason} keep={keep} />}
          {canWrite && (
            <Proposals
              rows={list.rows}
              add={draft.add}
              onOpen={(p, from) => {
                // what is in the form for this key already (a name typed, addresses) stays
                setAdd((a) => (sameKey(a.line, p.key) ? { ...a, proposed: p.key } : { line: p.key, name: p.name, from: '', options: [], proposed: p.key }))
                openAdd(from)
              }}
            />
          )}
          <SSHEditor
            data={data}
            list={list}
            pending={pending}
            lastSave={flow.saved}
            readOnly={!canWrite}
            onList={setList}
            onOpenAdd={openAdd}
          />
          <Dialog open={adding} onOpenChange={setAdding}>
            <DialogContent
              showCloseButton={false}
              // the button in the save bar goes away once nothing is left in the form, and a proposal's is off while the form holds another key
              finalFocus={() => (opener.current?.isConnected && !opener.current.matches(':disabled') ? opener.current : (document.getElementById(ADD_ID) ?? true))}
              className="flex max-h-[calc(100dvh-2rem)] flex-col sm:max-w-2xl"
            >
              <DialogHeader>
                <DialogTitle>{t.infra.edit.ssh.addTitle}</DialogTitle>
              </DialogHeader>
              <AddKey
                rows={list.rows}
                value={draft.add}
                onChange={setAdd}
                onClose={() => setAdding(false)}
                onAdd={(r) => {
                  update((d) => ({ list: { ...(d.list ?? listOf(data)), rows: [...(d.list ?? listOf(data)).rows, r] }, add: emptyAdd }))
                  opener.current = document.getElementById(ADD_ID)
                  setAdding(false)
                }}
              />
            </DialogContent>
          </Dialog>
          {dirty && (
            <SaveBar text={t.infra.edit.bar.unsaved(changes + (pending ? 1 : 0))} note={
                pending ? (
                  <>
                    {t.infra.edit.ssh.addPending}{' '}
                    <Button variant="link" size="xs" className="h-auto px-0 underline" onClick={(e) => openAdd(e.currentTarget)}>
                      {t.infra.edit.ssh.openForm}
                    </Button>
                  </>
                ) : undefined
              } onDiscard={discard} onSave={save} canSave={changes > 0} />
          )}
          <ReviewDialog
            flow={flow}
            title={t.infra.edit.reviewTitle}
            description={data.hosts.some((h) => !list.hosts.includes(h)) ? t.infra.edit.ssh.hostsLoseAccess : undefined}
            summary={<ReviewSummary list={list} />}
            keep={keep}
            onReload={reload}
          />
        </>
      )}
      <UnsavedGuard dirty={dirty} lost={kept.lost} committing={flow.state.phase === 'committing'} onRenew={onRenew} />
    </InfraFrame>
  )
}
