import { Fragment, useEffect, useRef, useState } from 'react'
import { useParams } from 'react-router'
import { useQueryClient } from '@tanstack/react-query'
import { Eye, EyeOff, KeyRound, RefreshCw, Trash2 } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Textarea } from '@/components/ui/textarea'
import { EmptyState } from '@/components/common'
import { LoadError } from '@/components/infra/InfraFrame'
import { Section } from '@/components/infra/Section'
import { ProblemView, ReauthNotice, SavedNotice } from '@/components/infra/EditReview'
import { UnsavedGuard } from '@/components/UnsavedGuard'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import { ApiError, apiFetch } from '@/lib/api'
import { problemOf, savedOf, writeNeed, useHostsBefore, useSecrets, useWriteState, type EditProblem, type Outcome, type Saved, type SecretKey } from '@/lib/infraEdit'
import { revealOffered } from '@/lib/hostPage'
import { hostTabAllowed } from '@/lib/navPages'
import { useMeta } from '@/providers/meta'

/** A shown value goes away after this long, and with the page. */
const REVEAL_MS = 30_000
const keyRe = /^[a-z0-9_-]{1,128}$/

const keyOk = (k: string) => keyRe.test(k) && k !== 'sops' && !k.endsWith('_unencrypted')

/** What came of the last save, delete or re-encrypt, shown next to the control used. */
type Result = { at: 'row' | 'add' | 'reencrypt'; key: string; saved?: Saved; problem?: EditProblem }

export default function HostSecrets() {
  const { name = '' } = useParams()
  const { meta } = useMeta()
  if (!hostTabAllowed(meta, 'secrets')) return <EmptyState title={t.infra.host.noAccess} />
  return <Secrets name={name} />
}

function Secrets({ name }: { name: string }) {
  const { meta } = useMeta()
  const canWrite = !!meta.user?.canInfraWrite
  const qc = useQueryClient()
  // revealing needs a fresh sign-in too, also where nothing can be written
  const write = useWriteState(hostTabAllowed(meta, 'secrets'))
  const canReveal = revealOffered(meta)
  const q = useSecrets(name, !!meta.user?.canInfra)
  const hostsBefore = useHostsBefore()
  const [result, setResult] = useState<Result | null>(null)
  const [busy, setBusy] = useState(false)
  // a commit has been sent and not yet answered
  const [sending, setSending] = useState(false)
  // the value on screen: held in this component only, never in the query cache
  const [shown, setShown] = useState<{ key: string; value: string } | null>(null)
  const [revealProblem, setRevealProblem] = useState<{ key: string; message: string } | null>(null)
  const [editing, setEditing] = useState<string | null>(null)
  const [value, setValue] = useState('')
  const [newKey, setNewKey] = useState('')
  const [newValue, setNewValue] = useState('')
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)

  const hide = () => {
    clearTimeout(timer.current)
    setShown(null)
  }
  // a reveal not yet answered when the tab is left
  const revealing = useRef<AbortController | null>(null)
  useEffect(
    () => () => {
      clearTimeout(timer.current)
      revealing.current?.abort()
    },
    [],
  )

  const base = '/infra/hosts/' + encodeURIComponent(name) + '/secrets'
  const stale = !meta.readOnly && write.data && !write.data.fresh
  const notFound = q.error instanceof ApiError && q.error.statusCode === 404
  const file = q.data?.file
  const writable = !!q.data?.canWrite && !!file && (file.canDecrypt || !file.exists)
  // re-encrypting needs the file, a rule to follow and this server's key to read it
  const canReencrypt = !!q.data?.canWrite && !!file && file.exists && !file.problem && file.canDecrypt && !!file.rule && file.rule.length > 0
  const ownKeyInRule = !!file?.rule && !!q.data?.publicKey && file.rule.includes(q.data.publicKey)
  const recipientsDiffer = !!file?.rule && [...file.recipients].sort().join(',') !== [...file.rule].sort().join(',')

  const reveal = async (key: string) => {
    hide()
    setRevealProblem(null)
    setBusy(true)
    const ctl = new AbortController()
    revealing.current = ctl
    try {
      const r = await apiFetch<{ key: string; value: string }>(`${base}/reveal`, { method: 'POST', body: JSON.stringify({ key }), signal: ctl.signal })
      if (ctl.signal.aborted) return
      setShown({ key: r.key, value: r.value })
      timer.current = setTimeout(() => setShown(null), REVEAL_MS)
    } catch (e) {
      if (ctl.signal.aborted) return
      const p = problemOf(e)
      // the sign-in ran out since the page was opened: show how to renew it
      if (p.kind === 'reauth') void write.refetch()
      setRevealProblem({ key, message: p.kind === 'message' ? p.message : p.kind === 'reauth' ? t.infra.edit.reauth.title : t.infra.edit.failed })
    } finally {
      setBusy(false)
    }
  }

  // one commit: the values go to the server and nowhere else
  const commit = async (at: Result['at'], key: string, action: string, body: Record<string, unknown>, done?: () => void) => {
    hide()
    setBusy(true)
    setSending(true)
    setResult(null)
    try {
      const before = await hostsBefore()
      const o = await apiFetch<Outcome>(`${base}/${action}`, { method: 'POST', body: JSON.stringify(body) })
      setResult({ at, key, saved: savedOf(o, [name], before) })
      done?.()
      await qc.invalidateQueries({ queryKey: ['rb', 'infra'] })
    } catch (e) {
      setResult({ at, key, problem: problemOf(e) })
    } finally {
      setBusy(false)
      setSending(false)
    }
  }

  const change = (at: 'row' | 'add', action: 'set' | 'unset', key: string, val: string) => {
    if (!file) return
    void commit(at, key, action, { base: file.base, key, value: val }, () => {
      if (at === 'add') {
        setNewKey('')
        setNewValue('')
      } else if (editing === key) {
        // deleting another key leaves what is typed in this one
        setEditing(null)
        setValue('')
      }
    })
  }

  const replace = (key: string) => {
    if (editing === key) return
    if (value !== '' && editing && !window.confirm(t.infra.secrets.confirmDrop(editing))) return
    hide()
    setEditing(key)
    setValue('')
  }
  // a value whose row is gone has no box to show it in
  const typed = (value !== '' && !!file?.keys.some((k) => k.name === editing)) || newKey !== '' || newValue !== ''

  const reload = () => {
    setResult(null)
    void q.refetch()
  }

  const outcome = (r: Result) => (
    <div className="mt-3 max-w-xl">
      {r.saved && <SavedNotice className="" saved={r.saved} onDismiss={() => setResult(null)} />}
      {r.problem && <ProblemView problem={r.problem} keep="secrets" onRenewed={() => setResult(null)} onReload={reload} reloadLabel={t.infra.edit.conflict.reloadFile} />}
    </div>
  )

  const row = (k: SecretKey) => (
    <Fragment key={k.name}>
      <tr className="border-b align-top last:border-0">
        <td className="px-4 py-2.5 font-mono text-xs break-all">{k.name}</td>
        <td className="px-4 py-2.5">
          {shown?.key === k.name && (
            <div className="flex flex-wrap items-center gap-2">
              <code className="rounded bg-muted px-2 py-1 font-mono text-xs break-all whitespace-pre-wrap">{shown.value}</code>
              <Button size="xs" variant="outline" onClick={hide}>
                <EyeOff /> {t.infra.secrets.hide}
              </Button>
            </div>
          )}
          {revealProblem?.key === k.name && (
            <p role="alert" className="text-xs text-destructive">
              {revealProblem.message}
            </p>
          )}
          {editing === k.name && (
            <form
              className="flex flex-wrap items-center gap-2"
              onSubmit={(e) => {
                e.preventDefault()
                change('row', 'set', k.name, value)
              }}
            >
              <Textarea autoComplete="off" spellCheck={false} rows={4} aria-label={t.infra.secrets.newValueFor(k.name)} value={value} onChange={(e) => setValue(e.target.value)} className="w-full max-w-md font-mono text-xs" />
              <Button size="xs" type="submit" disabled={busy || value === ''}>
                {t.infra.secrets.save}
              </Button>
              <Button size="xs" type="button" variant="outline" onClick={() => (setEditing(null), setValue(''))}>
                {t.infra.secrets.cancel}
              </Button>
            </form>
          )}
        </td>
        <td className="px-4 py-2.5 text-right whitespace-nowrap">
          {k.editable ? (
            <div className="flex justify-end gap-2">
              {canReveal && file?.canDecrypt && (
                <Button size="xs" variant="outline" disabled={busy || !!stale} onClick={() => void reveal(k.name)}>
                  <Eye /> {t.infra.secrets.reveal}
                </Button>
              )}
              {writable && (
                <>
                  <Button size="xs" variant="outline" disabled={busy || !!stale} onClick={() => replace(k.name)}>
                    {t.infra.secrets.replace}
                  </Button>
                  <Button
                    size="xs"
                    variant="outline"
                    disabled={busy || !!stale}
                    onClick={() => {
                      if (window.confirm(t.infra.secrets.confirmDelete(k.name))) change('row', 'unset', k.name, '')
                    }}
                  >
                    <Trash2 /> {t.infra.secrets.delete}
                  </Button>
                </>
              )}
            </div>
          ) : (
            <span className="text-xs text-muted-foreground">{t.infra.secrets.notEditable}</span>
          )}
        </td>
      </tr>
      {result?.at === 'row' && result.key === k.name && (
        <tr className="border-b last:border-0">
          <td colSpan={3} className="px-4 pb-3">
            {outcome(result)}
          </td>
        </tr>
      )}
    </Fragment>
  )

  return (
    <>
      {q.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : notFound && !q.data ? (
        <EmptyState title={t.infra.host.notFound} />
      ) : !q.data ? (
        <LoadError error={q.error} />
      ) : !q.data.enabled || !file ? (
        <EmptyState icon={<KeyRound />} title={t.infra.secrets.off} body={t.infra.secrets.offBody} />
      ) : (
        <>
          <p className="mb-4 text-xs text-muted-foreground">{t.infra.secrets.note}</p>
          {stale && <ReauthNotice need={writeNeed(write.data)} reason={write.data?.reason} keep={canWrite ? 'secrets' : undefined} onRenewed={() => setRevealProblem(null)} />}

          <Section title={t.infra.secrets.fileTitle} hint={file.path}>
            <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <div>
                <dt className="text-xs text-muted-foreground">{t.infra.secrets.status}</dt>
                <dd className="mt-0.5 text-sm">
                  {!file.exists ? (
                    <Badge variant="outline">{t.infra.secrets.noFile}</Badge>
                  ) : file.problem ? (
                    <Badge variant="destructive">{t.infra.secrets.unreadable}</Badge>
                  ) : file.canDecrypt ? (
                    <Badge variant="secondary">{t.infra.secrets.canDecrypt}</Badge>
                  ) : (
                    <Badge variant="destructive">{t.infra.secrets.cannotDecrypt}</Badge>
                  )}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-muted-foreground">{t.infra.secrets.recipients}</dt>
                <dd className="mt-0.5 text-sm">{file.recipients.length}</dd>
              </div>
              {file.lastModified && (
                <div>
                  <dt className="text-xs text-muted-foreground">{t.infra.secrets.modified}</dt>
                  <dd className="mt-0.5 text-sm">{formatDateTime(file.lastModified)}</dd>
                </div>
              )}
            </dl>
            {file.exists && !file.canDecrypt && !file.problem && <p className="mt-3 text-sm text-muted-foreground">{t.infra.secrets.cannotDecryptHelp}</p>}
            <div className="mt-4 rounded-lg border bg-muted/30 px-3 py-2">
              <p className="text-xs text-muted-foreground">{t.infra.secrets.publicKey}</p>
              <p className="mt-1 font-mono text-xs break-all select-all">{q.data.publicKey}</p>
              <p className="mt-1 text-xs text-muted-foreground">{t.infra.secrets.publicKeyHelp}</p>
            </div>
          </Section>

          <Section title={t.infra.secrets.keysTitle} hint={canReveal ? t.infra.secrets.keysHint : undefined}>
            {!canReveal && <p className="mb-3 text-sm text-muted-foreground">{t.infra.secrets.revealOff}</p>}
            {file.keys.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t.infra.secrets.noKeys}</p>
            ) : (
              <div className="overflow-x-auto rounded-xl border bg-card shadow-xs">
                <table className="w-full border-collapse text-sm">
                  <thead className="bg-muted/60">
                    <tr className="border-b text-left text-xs text-muted-foreground">
                      <th className="h-10 px-4 font-semibold">{t.infra.secrets.columns.key}</th>
                      <th className="h-10 px-4 font-semibold">{t.infra.secrets.columns.value}</th>
                      <th className="h-10 px-4" />
                    </tr>
                  </thead>
                  <tbody>{file.keys.map(row)}</tbody>
                </table>
              </div>
            )}
            {/* a deleted key has no row left to say it under */}
            {result?.at === 'row' && !file.keys.some((k) => k.name === result.key) && outcome(result)}
          </Section>

          {canReencrypt && (
            <Section title={t.infra.secrets.reencryptTitle}>
              {!ownKeyInRule ? (
                <p role="status" className="text-sm text-muted-foreground">
                  {t.infra.secrets.reencryptNoOwnKey}
                </p>
              ) : recipientsDiffer ? (
                <p role="status" className="mb-3 rounded-lg border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm">
                  {t.infra.secrets.reencryptDiffer}
                </p>
              ) : (
                <p className="mb-3 text-sm text-muted-foreground">{t.infra.secrets.reencryptSame}</p>
              )}
              {ownKeyInRule && (
                <Button
                  variant={recipientsDiffer ? 'default' : 'outline'}
                  disabled={busy || !!stale}
                  onClick={() => {
                    if (window.confirm(t.infra.secrets.confirmReencrypt)) void commit('reencrypt', 'reencrypt', 'reencrypt', { base: file.base })
                  }}
                >
                  <RefreshCw /> {t.infra.secrets.reencrypt}
                </Button>
              )}
              {result?.at === 'reencrypt' && outcome(result)}
            </Section>
          )}

          {writable && (
            <Section title={t.infra.secrets.addTitle} hint={t.infra.secrets.addHint}>
              <form
                className="grid max-w-xl gap-3"
                onSubmit={(e) => {
                  e.preventDefault()
                  change('add', 'set', newKey, newValue)
                }}
              >
                <div className="space-y-1">
                  <Label htmlFor="secret-key">{t.infra.secrets.columns.key}</Label>
                  <Input id="secret-key" value={newKey} onChange={(e) => setNewKey(e.target.value)} placeholder="feature_name_setting" className="font-mono" autoComplete="off" spellCheck={false} />
                  {newKey !== '' && !keyOk(newKey) && <p className="text-xs text-destructive">{t.infra.secrets.keyRule}</p>}
                </div>
                <div className="space-y-1">
                  <Label htmlFor="secret-value">{t.infra.secrets.columns.value}</Label>
                  <Textarea id="secret-value" autoComplete="off" spellCheck={false} rows={4} value={newValue} onChange={(e) => setNewValue(e.target.value)} className="font-mono text-xs" />
                </div>
                <div>
                  <Button type="submit" disabled={busy || !!stale || !keyOk(newKey) || newValue === ''}>
                    {t.infra.secrets.save}
                  </Button>
                </div>
              </form>
              {result?.at === 'add' && outcome(result)}
            </Section>
          )}
        </>
      )}
      {/* asked before a typed value is lost; a value is never stored */}
      <UnsavedGuard dirty={typed} committing={sending} />
    </>
  )
}
