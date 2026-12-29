import { useEffect, useRef, useState } from 'react'
import { useSearchParams } from 'react-router'
import { useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { Plus, Search, ShieldCheck, X } from 'lucide-react'
import { AlertDialog, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/common'
import { PageSizeSelect, Pager } from '@/components/Pager'
import { usePageSize } from '@/hooks/use-page-size'
import { t } from '@/i18n'
import { errorMessage } from '@/lib/api'
import {
  CERT_FILTERS,
  certCounts,
  certRows,
  draftOf,
  filterCertRows,
  handoverCandidates,
  isManual,
  monitorsOf,
  orphanRecords,
  parseCertFilter,
  removeFile,
  removeMonitor,
  resultsOutdated,
  unmonitoredFound,
  type CertFilter,
  type CertRecord,
  type CertRow,
  type FoundRow,
} from '@/lib/certMonitors'
import { paginate } from '@/lib/tableView'
import type { ModuleView } from '@/lib/modules'
import { modulesKey, useCertChecks, useCertRecords, useModules } from '@/lib/modulesApi'
import { useMeta } from '@/providers/meta'
import { ApplyDialog, HandoverAllDialog } from './ApplyDialog'
import { useCertActions } from './certActions'
import { Found, Orphans } from './CertExtras'
import { CertTable, type RowActions } from './CertList'
import { CertMonitorDialog, type MonitorEdit } from './CertMonitorDialog'

const FILTER_TEXT: Record<CertFilter, 'filterAll' | 'filterProblem' | 'filterManual' | 'filterFileOnly' | 'filterOk'> = {
  all: 'filterAll',
  problem: 'filterProblem',
  manual: 'filterManual',
  fileOnly: 'filterFileOnly',
  ok: 'filterOk',
}

/** The search and filter of the list, kept in the address (?q=, ?filter=) so that a link can open it filtered. */
function useListQuery() {
  const [params, setParams] = useSearchParams()
  const q = params.get('q') ?? ''
  const filter = parseCertFilter(params.get('filter'))
  // the box has its own state: the address follows a render later, which would move the cursor
  const [text, setText] = useState(q)
  const [seen, setSeen] = useState(q)
  if (q !== seen) {
    setSeen(q)
    setText(q)
  }
  const set = (key: string, value: string) =>
    setParams(
      (p) => {
        if (value) p.set(key, value)
        else p.delete(key)
        return p
      },
      { replace: true },
    )
  return {
    text,
    filter,
    setText: (v: string) => {
      setText(v)
      setSeen(v)
      set('q', v)
    },
    setFilter: (f: CertFilter) => set('filter', f === 'all' ? '' : f),
  }
}

type Dialog =
  | { kind: 'monitor'; edit: MonitorEdit }
  | { kind: 'apply'; row: CertRow; records: CertRecord[]; accept: boolean }
  | { kind: 'all'; rows: CertRow[]; records: CertRecord[] }
  | { kind: 'remove'; row: CertRow }

/** The monitored certificates of a certs module (docs/modules.md, section 8). */
export function CertMonitors({ module: m, writeMode, locked }: { module: ModuleView; writeMode?: string; locked: boolean }) {
  const c = t.modules.certs
  const { meta, byName } = useMeta()
  const qc = useQueryClient()
  const col = byName.get(m.collection ?? '')
  const pending = !!m.runRequest && !m.paused
  // a requested check is looked for often, until it has answered
  const modules = useModules(true, pending ? 3000 : undefined)
  const checks = useCertChecks(m.name, true, pending ? 3000 : 30_000)
  const records = useCertRecords(col?.name)
  const actions = useCertActions(m)
  const list = useListQuery()
  const [dialog, setDialog] = useState<Dialog | null>(null)
  const search = useRef<HTMLInputElement>(null)
  const heading = useRef<HTMLHeadingElement>(null)
  // a check that has run may have changed records
  const finished = m.lastRun?.finished
  const last = useRef(finished)
  useEffect(() => {
    if (last.current === finished) return
    last.current = finished
    void qc.invalidateQueries({ queryKey: [...modulesKey, m.name, 'checks'] })
    void qc.invalidateQueries({ queryKey: ['rb', 'certRecords'] })
  }, [finished, m.name, qc])

  const detail = checks.data ?? null
  const rows = certRows({ settings: m.settings, detail, records: records.data ?? [], module: m.name })
  const shown = filterCertRows(rows, list.filter, list.text)
  const [size, setSize] = usePageSize(`module.${m.name}`)
  const [page, setPage] = useState(1)
  // another search or filter starts on the first page; a page that is gone gives way to the last one
  const query = `${list.filter}\n${list.text}`
  const [queried, setQueried] = useState(query)
  const asked = queried === query ? page : 1
  let view = paginate(shown, asked, size)
  // the open rows and the focused one. A refresh that reorders the list takes the page along with the row being read; a page,
  // search or filter that the person chose does not.
  const [openRows, setOpenRows] = useState<string[]>([])
  const [focused, setFocused] = useState('')
  const [held, setHeld] = useState({ at: '', ids: [] as string[] })
  const place = (p: number) => `${query}\n${size}\n${p}`
  if (held.at === place(asked)) {
    const i = shown.findIndex((r) => r.id === held.ids.find((id) => shown.some((x) => x.id === id)))
    if (i >= 0 && size > 0 && !view.items.includes(shown[i])) view = paginate(shown, Math.floor(i / size) + 1, size)
  }
  const reading = [focused, ...openRows.toReversed()].filter((id) => view.items.some((r) => r.id === id))
  if (held.at !== place(view.page) || held.ids.join('\n') !== reading.join('\n')) setHeld({ at: place(view.page), ids: reading })
  if (queried !== query) setQueried(query)
  if (page !== view.page) setPage(view.page)
  // where the focus was when an action began: what had it, and its row
  const from = useRef<{ opener: Element | null; row: string; at: number } | null>(null)
  const rowButtons = () => [...document.querySelectorAll<HTMLElement>('[data-cert-row]')]
  const remember = (row = '') => {
    const at = rowButtons().findIndex((b) => b.dataset.certRow === row)
    // its place in the whole list: the page may not be the same one afterwards
    from.current = { opener: document.activeElement, row, at: at < 0 ? at : view.from - 1 + at }
  }
  /** The control that began the action while it is still there, else its row, the row now in its place, or the search box. */
  const focusTarget = (): HTMLElement | true => {
    const f = from.current
    if (!f) return true
    if (f.opener instanceof HTMLElement && f.opener !== document.body && f.opener.isConnected && !f.opener.matches(':disabled')) return f.opener
    const buttons = rowButtons()
    return buttons.find((b) => b.dataset.certRow === f.row) ?? (f.at >= 0 ? buttons[Math.max(0, Math.min(f.at - (view.from - 1), buttons.length - 1))] : undefined) ?? search.current ?? heading.current ?? true
  }
  // a write removes or disables the button that began it; once it is done the focus goes back into the list
  useEffect(() => {
    if (dialog || actions.busy || !from.current) return
    const timer = setTimeout(() => {
      const el = document.activeElement
      if (!el || el === document.body || el.matches(':disabled')) {
        const to = focusTarget()
        if (to !== true) to.focus()
      }
      from.current = null
    }, 50)
    return () => clearTimeout(timer)
  })

  if (!col) return null
  if (checks.isPending || records.isPending) return <Skeleton className="mb-8 h-64 w-full" />
  // a failed refresh keeps what was loaded, and with it an open dialog and what was typed into it
  const retry = () => {
    void modules.refetch()
    void checks.refetch()
    void records.refetch()
  }
  if (checks.data === undefined || records.data === undefined) {
    return (
      <EmptyState
        title={t.errors.generic}
        body={errorMessage(checks.error ?? records.error)}
        action={
          <Button variant="outline" onClick={retry}>
            {t.errors.retry}
          </Button>
        }
      />
    )
  }

  const counts = certCounts(rows, list.text)
  const outdated = resultsOutdated(detail, m.version)
  const readOnly = meta.readOnly
  const off = locked || actions.busy
  const candidates = handoverCandidates(rows, records.data, outdated)
  const orphans = orphanRecords(records.data, m.settings, m.name)
  const found = unmonitoredFound(detail, m.settings)
  const monitored = monitorsOf(m.settings)

  const open = (next: Dialog, row = '') => {
    remember(row)
    setDialog(next)
  }
  const add = (record = '') => open({ kind: 'monitor', edit: { draft: draftOf(undefined, record) } })
  const giveBack = (r: CertRecord) => {
    remember()
    return actions.run(async () => {
      const res = await actions.record(r, { ...r.data, source: 'manual' })
      if (res.pullRequest) toast.info(c.savedPr)
      await actions.after(false)
    })
  }
  const monitorFile = (f: FoundRow) => {
    // the record that already has this certificate, when there is one; a monitored one gets the file added
    const free = f.suggest?.find((id) => !monitored.some((x) => x.record === id))
    const existing = free === undefined ? monitored.find((x) => f.suggest?.includes(x.record)) : undefined
    const draft = draftOf(existing, free ?? '')
    open({ kind: 'monitor', edit: { draft: { ...draft, files: [...draft.files, f.path] }, editing: existing?.record } })
  }
  const rowActions: RowActions = {
    locked: off,
    busy: actions.busy,
    readOnly,
    outdated,
    onHandOver: (row) => open({ kind: 'apply', row, records: records.data, accept: false }, row.id),
    onAccept: (row) => open({ kind: 'apply', row, records: records.data, accept: true }, row.id),
    onRemoveFile: (row, path) => {
      remember(row.id)
      void actions.run(() => actions.settings(m.version, removeFile(m.settings, row.id, path)))
    },
    onEdit: (row) => open({ kind: 'monitor', edit: { draft: draftOf(row.monitor), editing: row.id } }, row.id),
    onRemove: (row) => open({ kind: 'remove', row }, row.id),
  }
  const close = () => setDialog(null)
  const note = 'mb-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm'

  return (
    <section className="@container mb-8" aria-labelledby="certs-title">
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 id="certs-title" ref={heading} tabIndex={-1} className="rounded-sm text-base font-semibold outline-none focus-visible:ring-3 focus-visible:ring-ring/50">
            {c.title}
          </h2>
          <p className="text-xs text-muted-foreground">{c.subtitle}</p>
        </div>
        {!readOnly && (
          <div className="flex flex-wrap gap-2">
            {writeMode !== 'pr' && candidates.length > 0 && (
              <Button size="sm" variant="outline" disabled={actions.busy} onClick={() => open({ kind: 'all', rows: candidates, records: records.data })}>
                <ShieldCheck /> {c.handOverAll}
                {t.common.paren(String(candidates.length))}
              </Button>
            )}
            <Button size="sm" disabled={off} onClick={() => add()} title={locked ? t.modules.settings.finishEditing : undefined}>
              <Plus /> {c.add}
            </Button>
          </div>
        )}
      </div>

      {(checks.isError || records.isError || modules.isError) && (
        <p role="status" className={note}>
          {c.refreshFailed}{' '}
          <Button size="xs" variant="outline" onClick={retry}>
            {t.errors.retry}
          </Button>
        </p>
      )}
      {m.stale && (
        <p role="alert" className={note}>
          {c.staleWarning}
        </p>
      )}
      {outdated && (
        <p role="status" className={note}>
          {c.outdated}
        </p>
      )}
      {!detail && rows.length > 0 && (
        <p role="status" className={note}>
          {pending ? c.waiting : c.neverChecked}
        </p>
      )}

      {rows.length === 0 ? (
        <EmptyState
          icon={<ShieldCheck />}
          title={c.empty}
          action={
            !readOnly && (
              <Button variant="outline" disabled={off} onClick={() => add()}>
                <Plus /> {c.add}
              </Button>
            )
          }
        />
      ) : (
        <>
          <div className="mb-2 flex flex-wrap items-center gap-2 @min-[47rem]:flex-nowrap">
            <div className="relative w-full @min-[47rem]:max-w-72 @min-[47rem]:min-w-0 @min-[47rem]:flex-1">
              <Search aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
              <Input ref={search} value={list.text} onChange={(e) => list.setText(e.target.value)} aria-label={c.search} placeholder={c.search} autoComplete="off" spellCheck={false} className="h-8 px-8" />
              {list.text && (
                <Button
                  size="icon-xs"
                  variant="ghost"
                  aria-label={t.infra.hostFilter.clearSearch}
                  className="absolute top-1 right-1"
                  onClick={() => {
                    search.current?.focus()
                    list.setText('')
                  }}
                >
                  <X />
                </Button>
              )}
            </div>
            <div role="group" aria-label={c.colState} className="flex flex-wrap gap-1 @min-[47rem]:ml-auto @min-[47rem]:shrink-0 @min-[47rem]:flex-nowrap">
              {CERT_FILTERS.map((f) => (
                <Button
                  key={f}
                  size="sm"
                  variant={list.filter === f ? 'secondary' : 'ghost'}
                  aria-pressed={list.filter === f}
                  className={`h-8 ${list.filter === f ? 'border-primary/50' : ''} ${f === 'problem' && counts[f] > 0 ? 'text-destructive hover:text-destructive' : ''}`}
                  onClick={() => list.setFilter(f)}
                >
                  {c[FILTER_TEXT[f]]}
                  <span className="tabular-nums opacity-70">{counts[f]}</span>
                </Button>
              ))}
            </div>
          </div>
          {shown.length === 0 ? (
            <EmptyState
              title={c.noMatches}
              action={
                <Button
                  size="sm"
                  variant="link"
                  onClick={() => {
                    search.current?.focus()
                    list.setText('')
                    list.setFilter('all')
                  }}
                >
                  {t.infra.hostFilter.clear}
                </Button>
              }
            />
          ) : (
            <>
              <CertTable
                rows={view.items}
                certs={detail?.certs ?? []}
                collection={col.name}
                actions={rowActions}
                state={{ open: openRows, onToggle: (id) => setOpenRows((o) => (o.includes(id) ? o.filter((x) => x !== id) : [...o, id])), onFocusRow: setFocused }}
              />
              <Pager view={view} total={rows.length} onPage={setPage}>
                <PageSizeSelect
                  size={size}
                  onSize={(n) => {
                    setSize(n)
                    setPage(1)
                  }}
                />
              </Pager>
            </>
          )}
        </>
      )}

      {!readOnly && <Orphans records={orphans} col={col} disabled={off} onMonitor={(r) => add(r.id)} onGiveBack={(r) => void giveBack(r)} />}
      <Found rows={found} col={col} records={records.data} disabled={off} readOnly={readOnly} onMonitor={monitorFile} />

      {dialog?.kind === 'monitor' && (
        <CertMonitorDialog edit={dialog.edit} latest={{ version: m.version, settings: m.settings }} records={records.data} detail={detail} actions={actions} reload={() => modules.refetch()} onClose={close} collection={col.name} finalFocus={focusTarget} />
      )}
      {dialog?.kind === 'apply' && <ApplyDialog row={dialog.row} accept={dialog.accept} certs={detail?.certs ?? []} module={m} col={col} records={dialog.records} actions={actions} onClose={close} finalFocus={focusTarget} />}
      {dialog?.kind === 'all' && <HandoverAllDialog rows={dialog.rows} module={m} col={col} records={dialog.records} actions={actions} onClose={close} finalFocus={focusTarget} />}
      {dialog?.kind === 'remove' && (
        <RemoveDialog
          row={dialog.row}
          managed={dialog.row.managed}
          finalFocus={focusTarget}
          onCancel={close}
          onConfirm={(back) => {
            const { row } = dialog
            close()
            void actions.run(async () => {
              await actions.settings(m.version, removeMonitor(m.settings, row.id))
              if (back && row.record && !isManual(row.record)) {
                await actions.record(row.record, { ...row.record.data, source: 'manual' })
                await actions.after(false)
              }
            })
          }}
        />
      )}
    </section>
  )
}

function RemoveDialog({ row, managed, finalFocus, onConfirm, onCancel }: { row: CertRow; managed: boolean; finalFocus: () => HTMLElement | true; onConfirm: (giveBack: boolean) => void; onCancel: () => void }) {
  const c = t.modules.certs
  const [back, setBack] = useState(true)
  return (
    <AlertDialog open onOpenChange={(o) => !o && onCancel()}>
      <AlertDialogContent finalFocus={finalFocus}>
        <AlertDialogHeader>
          <AlertDialogTitle>{c.removeBody}</AlertDialogTitle>
          <AlertDialogDescription className="font-mono break-all">{row.label}</AlertDialogDescription>
        </AlertDialogHeader>
        {managed && (
          <div className="flex items-start gap-2 text-sm">
            <Checkbox id="remove-back" checked={back} onCheckedChange={(v) => setBack(!!v)} />
            <Label htmlFor="remove-back" className="leading-snug">
              {c.giveBack}
            </Label>
          </div>
        )}
        <AlertDialogFooter>
          <AlertDialogCancel>{t.form.cancel}</AlertDialogCancel>
          <Button variant="destructive" onClick={() => onConfirm(managed && back)}>
            {c.remove}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
