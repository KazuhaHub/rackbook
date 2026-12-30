import { Fragment, useCallback, useState } from 'react'
import { Link, useParams } from 'react-router'
import { ArrowLeft, KeyRound, Pause, Play, PlayCircle, ShieldAlert } from 'lucide-react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { CertMonitors } from '@/components/modules/CertMonitors'
import { ImpactDialog } from '@/components/modules/ImpactDialog'
import { ModuleStatus, RunStatusBadge } from '@/components/modules/ModuleStatus'
import { SettingsForm } from '@/components/modules/SettingsForm'
import { doneText, took, when } from '@/components/modules/format'
import { EmptyState, PageHeader } from '@/components/common'
import { DataTable, DetailsTd, DetailsTh, Facts, PanelRow, ROW, rowToggle, Td, Th, Thead, useOpenRows } from '@/components/DataTable'
import { t } from '@/i18n'
import { ApiError, errorMessage } from '@/lib/api'
import { changedElsewhere, cleanSettings, editBase, isRiskyChange, pinAfterLoadLatest, pinAfterSave, type EditBase, type Impact, type ModuleSettings, type ModuleView } from '@/lib/modules'
import { modulesKey, previewSettings, saveSettings, useModules, useRequestRun } from '@/lib/modulesApi'
import { useMeta } from '@/providers/meta'
import { nextText, typeLabel } from './Modules'
import { collectionTitleOf } from '@/lib/labels'
import { cn } from '@/lib/utils'

function Item({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="mt-0.5 text-sm break-words">{children}</dd>
    </div>
  )
}

function Section({ title, hint, children }: { title: string; hint?: string; children: React.ReactNode }) {
  return (
    <section className="mb-8">
      <div className="mb-3 flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h2 className="text-base font-semibold">{title}</h2>
        {hint && <span className="text-xs text-muted-foreground">{hint}</span>}
      </div>
      {children}
    </section>
  )
}

type Dialog = { settings: ModuleSettings; impact?: Impact; error?: string }

// Keyed by module name, so moving to another module never carries over
// unsaved edits or the version they started from.
export default function ModuleDetail() {
  const { name = '' } = useParams()
  return <ModuleDetailPage key={name} name={name} />
}

function ModuleDetailPage({ name }: { name: string }) {
  const { meta } = useMeta()
  const admin = !!meta.user?.canAdmin
  const q = useModules(admin, 30_000)
  const qc = useQueryClient()
  const run = useRequestRun(name)
  const [dialog, setDialog] = useState<Dialog | null>(null)
  const [conflict, setConflict] = useState(false)
  // the version and settings the unsaved edits started from (null: no edits)
  const [pin, setPin] = useState<EditBase | null>(null)
  // whether the form has unsaved edits, as the form itself says
  const [dirty, setDirty] = useState(false)
  const m = q.data?.modules.find((x) => x.name === name)

  const save = useMutation({
    mutationFn: ({ settings, confirm, version }: { settings: ModuleSettings; confirm?: boolean; version: string }) => saveSettings(name, version, settings, confirm),
    onSuccess: async (r) => {
      setDialog(null)
      setConflict(false)
      toast.success(!r.changed ? t.modules.settings.nothingChanged : r.pullRequest ? t.modules.settings.savedPr : t.modules.settings.saved)
      qc.invalidateQueries({ queryKey: ['rb'] })
      // the form follows the server again once the new settings have arrived
      if (pinAfterSave(pin, r) === null) await qc.refetchQueries({ queryKey: modulesKey })
      setPin((p) => pinAfterSave(p, r))
    },
    onError: (e, vars) => {
      if (e instanceof ApiError && e.code === 'conflict') {
        setDialog(null)
        setConflict(true)
        qc.invalidateQueries({ queryKey: modulesKey })
      } else if (e instanceof ApiError && e.code === 'confirm_required') {
        setDialog({ settings: vars.settings, impact: e.body?.impact })
      } else if (dialog) {
        setDialog({ ...dialog, error: errorMessage(e) })
      } else {
        toast.error(errorMessage(e))
      }
    },
  })

  const onDirtyChange = useCallback(
    (d: boolean) => {
      setDirty(d)
      // pinned when the form first becomes dirty, dropped when it is clean again
      setPin(d ? (cur) => cur ?? (m ? { version: m.version, settings: m.settings } : null) : null)
    },
    [m],
  )

  if (!admin) return <EmptyState icon={<ShieldAlert />} title={t.modules.adminOnly} />
  if (q.isPending) return <Skeleton className="h-64 w-full" />
  // a failed refresh keeps the page, and with it an open dialog and what was typed into it
  if (q.isError && !q.data) {
    return (
      <EmptyState
        title={t.errors.generic}
        body={errorMessage(q.error)}
        action={
          <Button variant="outline" onClick={() => void q.refetch()}>
            {t.errors.retry}
          </Button>
        }
      />
    )
  }
  if (!m) {
    return (
      <EmptyState
        title={t.modules.notFound}
        action={
          <Button variant="outline" render={<Link to="/modules" />}>
            <ArrowLeft /> {t.modules.back}
          </Button>
        }
      />
    )
  }

  const latest: EditBase = { version: m.version, settings: m.settings }
  const base = editBase(pin, latest)
  const stale = changedElsewhere(pin, latest)
  // pause and resume save the settings too; with unsaved edits they would drop them
  const editing = dirty
  const loadLatest = async () => {
    await q.refetch()
    setConflict(false)
    setPin((p) => pinAfterLoadLatest(p, true))
  }
  const onSave = (settings: ModuleSettings) => {
    if (m.type === 'entra' && isRiskyChange(base.settings, settings)) {
      setDialog({ settings })
      previewSettings(name, settings).then(
        (impact) => setDialog((d) => (d ? { ...d, impact } : d)),
        (e) => setDialog((d) => (d ? { ...d, error: errorMessage(e) } : d)),
      )
      return
    }
    save.mutate({ settings, version: base.version })
  }
  const togglePause = () => save.mutate({ settings: cleanSettings({ ...m.settings, paused: m.paused ? undefined : true }), version: m.version })
  const colTitle = collectionTitleOf(meta.collections.find((c) => c.name === m.collection), m.collection ?? '')

  return (
    <div>
      <PageHeader
        eyebrow={
          <Link to="/modules" className="inline-flex items-center gap-1 hover:underline">
            <ArrowLeft className="size-3" /> {t.modules.back}
          </Link>
        }
        title={
          <span className="flex flex-wrap items-center gap-3">
            {m.name}
            <ModuleStatus module={m} />
          </span>
        }
        description={typeLabel(m.type)}
        actions={
          m.type !== '' && (
            <>
              {editing && <span className="text-xs text-muted-foreground">{t.modules.settings.finishEditing}</span>}
              <Button variant="outline" size="sm" disabled={save.isPending || meta.readOnly || !!m.runRequest || m.paused || editing} onClick={() => run.mutate(undefined, { onSuccess: () => toast.success(t.modules.runRequested), onError: (e) => toast.error(errorMessage(e)) })} title={editing ? t.modules.settings.finishEditing : m.paused ? t.modules.runNowPaused : undefined}>
                <PlayCircle /> {m.type === 'certs' ? t.modules.certs.checkNow : t.modules.runNow}
              </Button>
              <Button variant="outline" size="sm" disabled={save.isPending || meta.readOnly || editing} onClick={togglePause} title={editing ? t.modules.settings.finishEditing : undefined}>
                {m.paused ? <Play /> : <Pause />}
                {save.isPending ? (m.paused ? t.modules.resuming : t.modules.pausing) : m.paused ? t.modules.resume : t.modules.pause}
              </Button>
            </>
          )
        }
      />

      {q.isError && !(m.type === 'certs' && !m.readOnly) && (
        <p role="status" className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">
          {t.modules.certs.refreshFailed}
        </p>
      )}
      {m.runRequest && (
        <p role="status" className="mb-4 rounded-lg border bg-muted/40 px-3 py-2 text-sm">
          {t.modules.runPending(when(m.runRequest.requested))}
        </p>
      )}
      {m.status === 'failed' && m.lastRun && (
        <p role="alert" className="mb-4 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
          {t.modules.statusHint.failed}{t.common.colon}{m.lastRun.error || '—'}
        </p>
      )}

      <Section title={t.modules.overview}>
        <dl className="grid gap-x-6 gap-y-4 rounded-xl border bg-card p-4 shadow-xs sm:grid-cols-2 lg:grid-cols-4">
          <Item label={t.modules.lastRun}>{m.lastRun ? `${when(m.lastRun.finished)}` : t.modules.never}</Item>
          <Item label={t.modules.lastOk}>{m.lastOk ? when(m.lastOk) : '—'}</Item>
          <Item label={t.modules.columns.next}>{nextText(m)}</Item>
          <Item label={t.modules.schedule}>
            <span className="font-mono text-xs">{m.schedule.times.join(', ')}</span> <span className="text-xs text-muted-foreground">{m.schedule.timezone}</span>
            {m.schedule.default && <Badge variant="outline" className="ml-2">{t.modules.scheduleDefault}</Badge>}
          </Item>
          <Item label={t.modules.columns.token}>
            {m.tokenStatus === 'host' ? (
              t.modules.hostCredential
            ) : (
              <>
                <Link to="/admin/tokens" className="inline-flex items-center gap-1 font-mono text-xs hover:underline">
                  <KeyRound className="size-3 text-muted-foreground" /> {m.token}
                </Link>
                {m.tokenStatus !== 'active' && (
                  <Badge variant="destructive" className="ml-2">
                    {t.modules.tokenState[m.tokenStatus]}
                  </Badge>
                )}
              </>
            )}
          </Item>
          <Item label={t.modules.columns.target}>{m.readOnly ? t.modules.noCollection : t.modules.writesTo(colTitle ?? '')}</Item>
        </dl>
      </Section>

      {m.type === 'certs' && !m.readOnly && <CertMonitors module={m} writeMode={q.data.writeMode} locked={editing} />}

      <Section title={t.modules.settings.title} hint={t.modules.settings.subtitle}>
        {conflict && (
          <div role="alert" className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">
            <div className="font-medium">{t.modules.settings.conflictTitle}</div>
            <p className="text-muted-foreground">{t.modules.settings.conflictBody}</p>
            <Button size="sm" variant="outline" className="mt-2" onClick={loadLatest}>
              {t.modules.settings.conflictLoad}
            </Button>
          </div>
        )}
        {stale && !conflict && (
          <div role="status" className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">
            <div className="font-medium">{t.modules.settings.changedElsewhereTitle}</div>
            <p className="text-muted-foreground">{t.modules.settings.changedElsewhereBody}</p>
            <Button size="sm" variant="outline" className="mt-2" onClick={loadLatest}>
              {t.modules.settings.conflictLoad}
            </Button>
          </div>
        )}
        {m.type === '' ? (
          <p className="rounded-xl border bg-card p-4 text-sm text-muted-foreground shadow-xs">{t.modules.settings.noSettings}</p>
        ) : (
          <div className="rounded-xl border bg-card p-4 shadow-xs sm:p-5">
            <SettingsForm key={base.version} module={{ ...m, version: base.version, settings: base.settings }} onDirtyChange={onDirtyChange} saving={save.isPending && !dialog} readOnly={meta.readOnly} onSave={onSave} />
            <p className="mt-4 text-xs text-muted-foreground">{m.type === 'certs' ? t.modules.certs.localOnly : t.modules.settings.localOnly}</p>
          </div>
        )}
      </Section>

      <Section title={t.modules.runs} hint={t.modules.runsHint(m.runs.length)}>
        {m.runs.length === 0 ? (
          <p className="rounded-xl border border-dashed px-4 py-8 text-center text-sm text-muted-foreground">{t.modules.noRuns}</p>
        ) : (
          <RunsTable m={m} />
        )}
      </Section>

      <ImpactDialog
        open={dialog !== null}
        impact={dialog?.impact}
        error={dialog?.error}
        saving={save.isPending}
        onCancel={() => setDialog(null)}
        onConfirm={() => dialog && save.mutate({ settings: dialog.settings, confirm: true, version: base.version })}
      />
    </div>
  )
}

function RunsTable({ m }: { m: ModuleView }) {
  const rows = useOpenRows()
  return (
    <DataTable label={t.modules.runs}>
      <Thead>
        <Th className="@lg:w-44">{t.modules.runCols.finished}</Th>
        <Th className="w-28">{t.modules.runCols.status}</Th>
        <Th from="lg">{t.modules.runCols.result}</Th>
        <Th from="2xl" className="w-24">
          {t.modules.runCols.took}
        </Th>
        <DetailsTh />
      </Thead>
      <tbody>
        {m.runs.map((r, i) => {
          const id = `${r.started}/${r.finished}`
          const open = rows.isOpen(id)
          const panel = `run-${i}`
          const failed = r.status === 'failed'
          const done = r.status === 'skipped' ? '—' : doneText(r, m.type)
          const duration = r.status === 'skipped' ? '—' : took(r)
          const what = failed ? r.error || done : done
          return (
            <Fragment key={id}>
              <tr className={cn(ROW, 'cursor-pointer hover:bg-muted/50')} {...rowToggle(() => rows.toggle(id))}>
                <Td>{when(r.finished)}</Td>
                <Td>
                  <RunStatusBadge status={r.status} />
                </Td>
                <Td from="lg" title={what} className={failed ? 'text-destructive' : undefined}>
                  {what}
                </Td>
                <Td from="2xl" className="tabular-nums">
                  {duration}
                </Td>
                <DetailsTd open={open} panel={panel} name={when(r.finished)} onToggle={() => rows.toggle(id)} />
              </tr>
              <PanelRow id={panel} open={open} colSpan={5}>
                <Facts
                  items={[
                    [t.modules.runCols.finished, when(r.finished)],
                    [t.modules.runCols.status, <RunStatusBadge status={r.status} />],
                    [t.modules.runCols.trigger, r.run_request ? t.modules.requestedRun : t.modules.scheduledRun],
                    [t.modules.runCols.result, done],
                    [t.modules.runCols.took, duration],
                    ...(failed && r.error ? [[t.modules.runCols.error, <span className="break-words text-destructive">{r.error}</span>] as [string, React.ReactNode]] : []),
                  ]}
                />
              </PanelRow>
            </Fragment>
          )
        })}
      </tbody>
    </DataTable>
  )
}
