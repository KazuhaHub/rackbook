import { useCallback, useEffect, useMemo, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Textarea } from '@/components/ui/textarea'
import { EmptyState } from '@/components/common'
import { InfraFrame, LoadError } from '@/components/infra/InfraFrame'
import { IssueList, ReauthNotice, RestoredNote, ReviewDialog, SaveBar, SavedNotice } from '@/components/infra/EditReview'
import { UnsavedGuard, useStoredDraft, writeStoredDraft } from '@/components/UnsavedGuard'
import { t } from '@/i18n'
import { ApiError, apiFetch } from '@/lib/api'
import { addPending, emptyAdd, keepSSH, parseSSH, partlyLost, sshChanges, type SSHAdd, type SSHList, type SSHRow as Row } from '@/lib/draftStore'
import { useEditFlow, writeNeed, useInfraSSHKeys, useWriteState, type SSHAdminKey, type SSHAdminState, type SSHKeyInfo } from '@/lib/infraEdit'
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

const sameKey = (a: string, b: string) => a.split(' ').slice(0, 2).join(' ') === b.split(' ').slice(0, 2).join(' ')

function AddKey({ rows, value, onChange, onAdd }: { rows: Row[]; value: SSHAdd; onChange: (f: (a: SSHAdd) => SSHAdd) => void; onAdd: (r: Row) => void }) {
  const { name, line, from, options } = value
  // what the server says of the pasted line; an answer counts only while the text is still the one it was asked about
  const [answer, setAnswer] = useState<{ line: string; info?: SSHKeyInfo; problem?: string } | null>(null)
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
  const ready = !!info && nameRe.test(name) && !nameTaken && !dup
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
      fresh: true,
      removed: false,
    })
  }
  return (
    <section className="mt-6 rounded-xl border bg-card p-4 shadow-xs">
      <h2 className="mb-3 text-base font-semibold">{t.infra.edit.ssh.addTitle}</h2>
      <div className="grid gap-4 md:grid-cols-2">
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
              <p className="mt-1 break-all">
                {t.infra.edit.ssh.fingerprintIs}
                {t.common.colon}
                <span className="font-mono text-xs">{info.fingerprint}</span>
              </p>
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
      <Button variant="outline" className="mt-4" disabled={!ready} onClick={add}>
        {t.infra.edit.ssh.add}
      </Button>
    </section>
  )
}

function KeyRow({ r, onToggle, canRemove, readOnly }: { r: Row; onToggle: () => void; canRemove: boolean; readOnly: boolean }) {
  const [show, setShow] = useState(false)
  return (
    <tr className={`border-b align-top last:border-0 ${r.removed ? 'bg-destructive/5 text-muted-foreground line-through decoration-destructive/40' : ''}`}>
      <td className="px-4 py-2 font-mono text-xs whitespace-nowrap">
        {r.name}
        {r.fresh && <span className="ml-2 rounded bg-emerald-500/15 px-1.5 py-0.5 font-sans text-[10px] text-emerald-700 no-underline dark:text-emerald-400">{t.infra.edit.ssh.badgeNew}</span>}
        {r.removed && <span className="ml-2 rounded bg-destructive/10 px-1.5 py-0.5 font-sans text-[10px] text-destructive">{t.infra.edit.ssh.badgeRemoved}</span>}
      </td>
      <td className="px-3 py-2 font-mono text-xs break-all">{r.type || t.infra.edit.ssh.none}</td>
      <td className="px-3 py-2 font-mono text-xs break-all">
        {r.fingerprint || t.infra.edit.ssh.none}
        <div className="mt-1 font-sans">
          <button type="button" className="text-xs text-primary underline-offset-4 hover:underline" onClick={() => setShow((v) => !v)} aria-expanded={show}>
            {t.infra.edit.ssh.showKey}
          </button>
        </div>
        {show && <pre className="mt-1 max-w-md overflow-x-auto rounded border bg-muted/30 p-2 text-[11px] break-all whitespace-pre-wrap">{r.key}</pre>}
      </td>
      <td className="px-3 py-2 font-mono text-xs whitespace-nowrap">{r.from ? r.from : <span className="font-sans text-muted-foreground">{t.infra.edit.ssh.anyAddress}</span>}</td>
      <td className="px-3 py-2 font-mono text-xs">{r.options?.length ? r.options.join(', ') : t.infra.edit.ssh.none}</td>
      <td className="px-3 py-2 text-right">
        {readOnly ? null : r.removed ? (
          <Button size="sm" variant="outline" onClick={onToggle}>
            {t.infra.edit.ssh.undo}
          </Button>
        ) : (
          <Button size="sm" variant="outline" disabled={!canRemove} title={canRemove ? undefined : t.infra.edit.ssh.lastKey} onClick={onToggle}>
            {t.infra.edit.ssh.remove}
          </Button>
        )}
      </td>
    </tr>
  )
}

type Draft = { list: SSHList | null; add: SSHAdd }
const untouched: Draft = { list: null, add: emptyAdd }

const listOf = (data: SSHAdminState): SSHList => ({ base: data.base, rows: data.keys.map((k) => ({ ...k, fresh: false, removed: false })), hosts: data.hosts, was: data.hosts })

/** The managed hosts first, in their order; a listed host that is no longer managed stays, so it can be unticked. */
const ordered = (managed: string[], hosts: string[]) => [...managed.filter((h) => hosts.includes(h)), ...hosts.filter((h) => !managed.includes(h))]

function SSHEditor({
  data,
  list,
  add,
  readOnly,
  onList,
  onAddChange,
  onAdd,
}: {
  data: SSHAdminState
  list: SSHList
  add: SSHAdd
  readOnly: boolean
  onList: (f: (l: SSHList) => SSHList) => void
  onAddChange: (f: (a: SSHAdd) => SSHAdd) => void
  onAdd: (r: Row) => void
}) {
  const rows = list.rows
  const live = rows.filter((r) => !r.removed)
  const unticked = data.hosts.some((h) => !list.hosts.includes(h))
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
      <h2 className="mb-2 text-base font-semibold">{t.infra.edit.ssh.keysTitle}</h2>
      {rows.length === 0 ? (
        <EmptyState title={t.infra.edit.ssh.keysNone} />
      ) : (
        <div className="overflow-x-auto rounded-xl border bg-card shadow-xs">
          <table className="w-full border-collapse text-sm">
            <thead className="bg-muted/60">
              <tr className="border-b text-left text-xs text-muted-foreground">
                <th className="h-10 px-4 font-semibold">{t.infra.edit.ssh.name}</th>
                <th className="h-10 px-3 font-semibold">{t.infra.edit.ssh.type}</th>
                <th className="h-10 px-3 font-semibold">{t.infra.edit.ssh.fingerprint}</th>
                <th className="h-10 px-3 font-semibold">{t.infra.edit.ssh.from}</th>
                <th className="h-10 px-3 font-semibold">{t.infra.edit.ssh.options}</th>
                <th className="h-10 px-3" />
              </tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <KeyRow
                  key={`${r.name}-${r.fingerprint}-${i}`}
                  r={r}
                  canRemove={live.length > 1}
                  readOnly={readOnly}
                  onToggle={() => onList((l) => ({ ...l, rows: r.fresh ? l.rows.filter((_, j) => j !== i) : l.rows.map((x, j) => (j === i ? { ...x, removed: !x.removed } : x)) }))}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
      {!readOnly && live.length <= 1 && rows.length > 0 && <p className="mt-2 text-xs text-muted-foreground">{t.infra.edit.ssh.lastKey}</p>}
      {!readOnly && <AddKey rows={rows} value={add} onChange={onAddChange} onAdd={onAdd} />}

      <section className="mt-6">
        <h2 className="mb-1 text-base font-semibold">{t.infra.edit.ssh.hostsTitle}</h2>
        <p className="mb-3 text-xs text-muted-foreground">{t.infra.edit.ssh.hostsHint}</p>
        {allHosts.length === 0 ? (
          <EmptyState title={t.infra.edit.ssh.hostsNone} />
        ) : (
          <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
            {allHosts.map((h) => (
              <li key={h} className="flex items-center gap-2 rounded-lg border bg-card px-3 py-2">
                <Checkbox
                  id={`ssh-host-${h}`}
                  checked={list.hosts.includes(h)}
                  disabled={readOnly}
                  onCheckedChange={(v) => onList((l) => ({ ...l, hosts: v ? [...l.hosts, h] : l.hosts.filter((x) => x !== h) }))}
                />
                <Label htmlFor={`ssh-host-${h}`} className="font-mono text-xs break-all">
                  {h}
                </Label>
              </li>
            ))}
          </ul>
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
  const data = q.data
  const stored = useStoredDraft(user, !!data)
  const restored = useMemo(() => (stored && data && canWrite ? parseSSH(stored, [...data.managed, ...data.hosts]) : null), [stored, data, canWrite])
  const [edited, setEdited] = useState<Draft>()
  const [noteClosed, setNoteClosed] = useState(false)
  const draft = edited ?? restored ?? untouched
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
    <InfraFrame>
      {q.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : !data || !list ? (
        <LoadError error={q.error} />
      ) : (
        <>
          <h2 className="sr-only">{t.infra.edit.ssh.title}</h2>
          <p className="mb-1 text-sm text-muted-foreground">{t.infra.edit.ssh.hint}</p>
          <p className="mb-4 text-xs text-muted-foreground">{canWrite ? t.infra.edit.commitNote : t.infra.edit.ssh.readOnly}</p>
          {flow.saved && <SavedNotice saved={flow.saved} onDismiss={flow.dismiss} />}
          {restored && dirty && !noteClosed && <RestoredNote partly={!!stored && partlyLost(stored)} onDismiss={() => setNoteClosed(true)} />}
          {canWrite && write.data && !write.data.fresh && <ReauthNotice need={writeNeed(write.data)} reason={write.data?.reason} keep={keep} />}
          <SSHEditor
            data={data}
            list={list}
            add={draft.add}
            readOnly={!canWrite}
            onList={setList}
            onAddChange={setAdd}
            onAdd={(r) => update((d) => ({ list: { ...(d.list ?? listOf(data)), rows: [...(d.list ?? listOf(data)).rows, r] }, add: emptyAdd }))}
          />
          {dirty && (
            <SaveBar text={t.infra.edit.bar.unsaved(changes + (pending ? 1 : 0))} note={pending ? t.infra.edit.ssh.addPending : undefined} onDiscard={discard} onSave={save} canSave={changes > 0} />
          )}
          <ReviewDialog
            flow={flow}
            title={t.infra.edit.reviewTitle}
            description={data.hosts.some((h) => !list.hosts.includes(h)) ? t.infra.edit.ssh.hostsLoseAccess : undefined}
            keep={keep}
            onReload={reload}
          />
        </>
      )}
      <UnsavedGuard dirty={dirty} lost={kept.lost} committing={flow.state.phase === 'committing'} onRenew={onRenew} />
    </InfraFrame>
  )
}
