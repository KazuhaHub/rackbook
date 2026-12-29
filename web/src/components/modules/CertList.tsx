import { useId } from 'react'
import { Link } from 'react-router'
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronUp, CircleDashed, XCircle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { t } from '@/i18n'
import { formatDate, formatDateTime } from '@/i18n/format'
import { canAccept, canRemoveFile, failedSources, missingFiles, stateText, type CertInfo, type CertRow, type CertSource, type CertTone } from '@/lib/certMonitors'
import { recordHref } from '@/lib/recordUrl'

const LOOK: Record<CertTone, { icon: typeof CheckCircle2; className: string }> = {
  ok: { icon: CheckCircle2, className: 'text-success' },
  warn: { icon: AlertTriangle, className: 'text-amber-700 dark:text-amber-400' },
  bad: { icon: XCircle, className: 'text-destructive' },
  muted: { icon: CircleDashed, className: 'text-muted-foreground' },
}

// One line each on a wide page, two on a narrow one, and the same height for every row: text that does not fit is cut off and
// given as a title. Everything else is in the panel a row opens. The record name has what the other columns leave, so the
// sources column gives way (to no width, its cells stay: the panel spans five) where the name would get too little.
const ROW = 'grid h-14 cursor-pointer grid-cols-[minmax(0,1fr)_9.5rem_auto] grid-rows-2 content-center items-center gap-x-2 border-t px-3 hover:bg-muted/50 @2xl:table-row @2xl:h-11 @2xl:px-0'
const CELL = 'block min-w-0 truncate text-[0.8125rem] leading-5 @2xl:table-cell @2xl:px-2 @2xl:align-middle'

export type RowActions = {
  /** edits of the monitors wait while the settings form has unsaved changes, or a write is running */
  locked: boolean
  busy: boolean
  readOnly: boolean
  /** the results are of older settings */
  outdated: boolean
  onHandOver: (row: CertRow) => void
  onAccept: (row: CertRow) => void
  onRemoveFile: (row: CertRow, path: string) => void
  onEdit: (row: CertRow) => void
  onRemove: (row: CertRow) => void
}

/** The words of a row's state: a few for the list, the sentence for its panel. */
function stateWords(row: CertRow) {
  const c = t.modules.certs
  return row.waiting ? { short: c.waitingShort, full: c.waiting } : { short: stateText(c.statesShort, row.stateKey), full: stateText(c.states, row.stateKey, row.check?.other) }
}

/** Which rows are open, and which one has the focus: the list keeps both, so that they outlast a change of page. */
export type RowState = {
  open: string[]
  onToggle: (id: string) => void
  onFocusRow: (id: string) => void
}

export function CertTable({ rows, certs, collection, actions, state }: { rows: CertRow[]; certs: CertInfo[]; collection: string; actions: RowActions; state: RowState }) {
  const c = t.modules.certs
  return (
    <div className="overflow-hidden rounded-xl border bg-card shadow-xs">
      <table aria-label={c.title} className="block w-full @2xl:table @2xl:table-fixed @2xl:border-collapse">
        <thead className="hidden bg-muted/60 text-left text-xs font-semibold text-muted-foreground @2xl:table-header-group">
          <tr>
            <th scope="col" className="h-9 px-3">
              {c.colRecord}
            </th>
            <th scope="col" className="w-42 px-2 @5xl:w-56">
              {c.colState}
            </th>
            <th scope="col" className="w-53 px-2 @5xl:w-72">
              {c.colExpiry}
            </th>
            <th scope="col" className="w-0 overflow-hidden px-0 @min-[47rem]:w-27 @min-[47rem]:px-2 @5xl:w-44">
              <span className="hidden @min-[47rem]:inline">{c.colSources}</span>
            </th>
            <th scope="col" className="w-24 px-1.5">
              <span className="sr-only">{c.details}</span>
            </th>
          </tr>
        </thead>
        {/* on a narrow page the first row's border would double the frame's */}
        <tbody className="-mt-px block @2xl:mt-0 @2xl:table-row-group">
          {rows.map((row) => (
            <CertTableRow
              key={row.id}
              row={row}
              certs={certs}
              collection={collection}
              actions={actions}
              open={state.open.includes(row.id)}
              onToggle={() => state.onToggle(row.id)}
              onFocusRow={state.onFocusRow}
            />
          ))}
        </tbody>
      </table>
    </div>
  )
}

/** Names a cell on a narrow page, where there is no header row. */
function Narrow({ label }: { label: string }) {
  return (
    <span className="sr-only @2xl:hidden">
      {label}
      {t.common.colon}
    </span>
  )
}

type RowProps = { row: CertRow; certs: CertInfo[]; collection: string; actions: RowActions; open: boolean; onToggle: () => void; onFocusRow: (id: string) => void }

function CertTableRow({ row, certs, collection, actions, open, onToggle, onFocusRow }: RowProps) {
  const c = t.modules.certs
  const panel = useId()
  const { icon: Icon, className } = LOOK[row.tone]
  const state = stateWords(row)
  const differs = !!row.foundExpires && row.foundExpires !== row.ledgerExpires
  const sources = c.sourceSummary(row.monitor.files?.length ?? 0, row.monitor.online?.length ?? 0)
  const expiry = `${row.ledgerExpires || '—'}${differs ? ` · ${c.readExpiry(row.foundExpires)}` : ''}`
  // the row and its panel are one place for the focus
  const focus = {
    'data-cert-tr': row.id,
    onFocus: () => onFocusRow(row.id),
    onBlur: (e: React.FocusEvent) => {
      if (e.relatedTarget?.closest<HTMLElement>('[data-cert-tr]')?.dataset.certTr !== row.id) onFocusRow('')
    },
  }
  return (
    <>
      <tr
        {...focus}
        className={`${ROW} ${open ? 'bg-muted/50' : ''}`}
        onClick={(e) => {
          if (!(e.target as HTMLElement).closest('button') && !window.getSelection()?.toString()) onToggle()
        }}
      >
        <td className={`${CELL} font-mono font-medium @2xl:pl-3`} title={row.label}>
          {row.label}
        </td>
        <td className={CELL} title={state.full}>
          <Narrow label={c.colState} />
          <Icon aria-hidden className={`mr-1.5 inline size-3.5 align-[-0.125em] ${className}`} />
          {state.short}
        </td>
        <td className={`${CELL} col-span-2 col-start-1 row-start-2 text-muted-foreground tabular-nums`} title={expiry}>
          <Narrow label={c.colExpiry} />
          <span className="text-foreground">{row.ledgerExpires || '—'}</span>
          {differs && <span className="text-amber-700 dark:text-amber-400"> · {c.readExpiry(row.foundExpires)}</span>}
        </td>
        <td className="hidden truncate p-0 text-[0.8125rem] leading-5 text-muted-foreground @2xl:table-cell @2xl:align-middle @min-[47rem]:px-2" title={sources}>
          <span className="hidden @min-[47rem]:inline">{sources}</span>
        </td>
        <td className="col-start-3 row-span-2 row-start-1 block text-right @2xl:table-cell @2xl:px-1.5 @2xl:align-middle">
          <Button size="sm" variant="ghost" data-cert-row={row.id} aria-expanded={open} aria-controls={panel} aria-label={`${c.details}${t.common.colon}${row.label}`} onClick={onToggle}>
            <span className="hidden @2xl:inline">{c.details}</span>
            {open ? <ChevronUp /> : <ChevronDown />}
          </Button>
        </td>
      </tr>
      <tr {...focus} id={panel} hidden={!open} className="block @2xl:table-row">
        <td colSpan={5} className="block border-t bg-muted/30 p-0 @2xl:table-cell">
          {open && <Details row={row} certs={certs} collection={collection} actions={actions} />}
        </td>
      </tr>
    </>
  )
}

/** Where a monitor looks, before a check has said what it found. */
const plannedSources = (row: CertRow): { kind: 'file' | 'online'; target: string }[] => [
  ...(row.monitor.files ?? []).map((target) => ({ kind: 'file' as const, target })),
  ...(row.monitor.online ?? []).map((o) => ({ kind: 'online' as const, target: [o.host, o.port || 443].join(':') + (o.connect ? ` → ${o.connect}` : '') })),
]

function Details({ row, certs, collection, actions: a }: { row: CertRow; certs: CertInfo[]; collection: string; actions: RowActions }) {
  const c = t.modules.certs
  const checked = row.check?.sources ?? []
  const sources: CertSource[] = checked.length ? checked : plannedSources(row)
  // each certificate once, however many sources show it
  const used = [...new Set(checked.map((s) => s.cert).filter((i): i is number => i !== undefined && !!certs[i]))]
  const failed = row.stateKey === 'read_failed' ? failedSources(row.check) : []
  const notes = row.check?.notes ?? []
  const missing = missingFiles(row.check).filter((p) => row.monitor.files?.includes(p) && canRemoveFile(row.monitor, p))
  const waits = a.busy || a.outdated
  // a missing file that is all that failed is named beside the button that removes it, and in the sources
  const removable = !a.readOnly && failed.length === 1 && failed[0].error === 'file_missing' && missing.includes(failed[0].target)
  return (
    <div className="space-y-3 p-3 text-xs">
      <div className="space-y-0.5">
        <p className="font-medium break-words">
          {stateWords(row).full}
          {row.since && (
            <span className="font-normal text-muted-foreground" title={formatDateTime(row.since)}>
              {' · '}
              {c.since(formatDate(row.since))}
            </span>
          )}
        </p>
        {failed.length > 0 && !removable && (
          <p className="break-all text-muted-foreground">
            <span className="font-mono">{failed[0].target}</span>
            {t.common.colon}
            {c.sourceErrors[failed[0].error!] ?? failed[0].error}
            {failed.length > 1 && ` · ${c.moreFailed(failed.length - 1)}`}
          </p>
        )}
        {notes.map((n) => (
          <p key={n} className="text-muted-foreground">
            {c.notes[n] ?? n}
          </p>
        ))}
      </div>

      {!a.readOnly && (row.toHandOver || canAccept(row) || missing.length > 0) && (
        <div className="flex flex-wrap items-center gap-2">
          {row.toHandOver && (
            <Button size="sm" variant="outline" disabled={waits || !row.cert} onClick={() => a.onHandOver(row)} className="h-auto min-h-7 py-0.5 text-left whitespace-normal">
              {c.handOver}
            </Button>
          )}
          {canAccept(row) && (
            <Button size="sm" variant="outline" disabled={waits} onClick={() => a.onAccept(row)}>
              {c.accept}
            </Button>
          )}
          {missing.map((p) => (
            <div key={p} className="flex w-full min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
              <Button size="sm" variant="outline" disabled={a.locked} aria-label={`${c.removeFile}${t.common.colon}${p}`} onClick={() => a.onRemoveFile(row, p)}>
                {c.removeFile}
              </Button>
              <span className="min-w-0 font-mono break-all text-muted-foreground">{p}</span>
            </div>
          ))}
        </div>
      )}

      {/* a narrow panel has no room for columns: each source is its path, then what is known about it */}
      <table className="block w-full rounded-md bg-card text-left outline outline-border @md:table @md:table-fixed @md:border-collapse">
        <thead className="hidden text-muted-foreground @md:table-header-group">
          <tr>
            <th scope="col" className="px-2 py-1.5 font-medium">
              {c.colSources}
            </th>
            {checked.length > 0 && (
              <>
                <th scope="col" className="w-24 px-2 py-1.5 font-medium">
                  {c.colExpiry}
                </th>
                <th scope="col" className="w-48 px-2 py-1.5 font-medium">
                  {c.colResult}
                </th>
              </>
            )}
          </tr>
        </thead>
        <tbody className="block @md:table-row-group">
          {sources.map((s, i) => {
            const cert = s.cert === undefined ? undefined : certs[s.cert]
            return (
              <tr key={i} className="flex flex-wrap gap-x-3 px-2 py-1.5 align-top not-first:border-t @md:table-row @md:border-t @md:p-0">
                <td className="w-full break-all @md:w-auto @md:px-2 @md:py-1.5">
                  <span className="text-muted-foreground">
                    {s.kind === 'file' ? c.file : c.online}
                    {t.common.colon}
                  </span>
                  <span className="font-mono">{s.target}</span>
                  {s.address && (
                    <div className="text-muted-foreground">
                      {c.address}
                      {t.common.colon}
                      <span className="font-mono">{s.address}</span>
                    </div>
                  )}
                </td>
                {checked.length > 0 && (
                  <>
                    <td className="whitespace-nowrap tabular-nums empty:hidden @md:px-2 @md:py-1.5 @md:empty:table-cell">{cert?.not_after.slice(0, 10)}</td>
                    <td className="min-w-0 break-words empty:hidden @md:px-2 @md:py-1.5 @md:empty:table-cell">
                      {s.trusted !== undefined && <div className={s.trusted ? '' : 'text-destructive'}>{s.trusted ? c.trusted : cert?.self_signed ? c.selfSigned : c.notTrusted}</div>}
                      {s.name_ok === false && <div className="text-destructive">{c.nameNotCovered}</div>}
                      {s.skipped && <div className="text-muted-foreground">{c.skipped}</div>}
                      {s.error && <div className="text-destructive">{c.sourceErrors[s.error] ?? s.error}</div>}
                    </td>
                  </>
                )}
              </tr>
            )
          })}
        </tbody>
      </table>

      {used.map((i) => {
        const cert = certs[i]
        return (
          <dl key={i} className="grid gap-x-3 gap-y-0.5 @md:grid-cols-[8rem_minmax(0,1fr)]">
            {used.length > 1 && (
              <>
                <dt className="text-muted-foreground">{c.colExpiry}</dt>
                <dd className="tabular-nums">{cert.not_after.slice(0, 10)}</dd>
              </>
            )}
            <dt className="text-muted-foreground">{c.names}</dt>
            <dd className="break-all">
              {cert.names.join(t.common.listSep) || cert.subject}
              {cert.more_names ? ` ${c.moreNames(cert.more_names)}` : ''}
            </dd>
            <dt className="text-muted-foreground">{c.issuer}</dt>
            <dd className="break-all">{cert.self_signed ? c.selfSigned : cert.issuer}</dd>
            <dt className="text-muted-foreground">{c.serial}</dt>
            <dd className="font-mono break-all">{cert.serial}</dd>
            <dt className="text-muted-foreground">{c.fingerprint}</dt>
            <dd className="font-mono break-all">{cert.fingerprint}</dd>
          </dl>
        )
      })}

      <div className="flex flex-wrap items-center gap-2">
        {row.record ? (
          <Link to={recordHref(collection, row.id)} className="min-w-0 break-all underline underline-offset-2 hover:text-foreground">
            {c.record}
            {t.common.colon}
            {row.label}
          </Link>
        ) : (
          // the row cuts a long id off: here it is whole
          <span className="min-w-0 break-all">
            {c.record}
            {t.common.colon}
            <span className="font-mono">{row.label}</span>
          </span>
        )}
        {!a.readOnly && (
          <span className="ml-auto flex gap-2">
            <Button size="sm" variant="outline" disabled={a.locked} onClick={() => a.onEdit(row)} aria-label={`${c.edit}${t.common.colon}${row.label}`}>
              {c.edit}
            </Button>
            <Button size="sm" variant="outline" disabled={a.locked} onClick={() => a.onRemove(row)} aria-label={`${c.remove}${t.common.colon}${row.label}`}>
              {c.remove}
            </Button>
          </span>
        )}
      </div>
    </div>
  )
}
