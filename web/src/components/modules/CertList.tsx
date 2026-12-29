import { useState } from 'react'
import { Link } from 'react-router'
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, CircleDashed, XCircle } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { t } from '@/i18n'
import { formatDate, formatDateTime } from '@/i18n/format'
import { canAccept, canRemoveFile, failedSources, missingFiles, stateText, type CertInfo, type CertRow, type CertTone } from '@/lib/certMonitors'
import { recordHref } from '@/lib/recordUrl'

const LOOK: Record<CertTone, { icon: typeof CheckCircle2; className: string }> = {
  ok: { icon: CheckCircle2, className: 'text-success' },
  warn: { icon: AlertTriangle, className: 'text-amber-700 dark:text-amber-400' },
  bad: { icon: XCircle, className: 'text-destructive' },
  muted: { icon: CircleDashed, className: 'text-muted-foreground' },
}

// one row per certificate: columns when there is room for them, else the label beside each value
const GRID = 'grid grid-cols-2 gap-x-3 gap-y-1 px-3 py-2 @2xl:grid-cols-[minmax(0,1.3fr)_5.75rem_5.75rem_5rem_minmax(0,1.7fr)_5.75rem]'
const WIDE = '@2xl:col-span-1'

function Cell({ label, children, className = '' }: { label: string; children: React.ReactNode; className?: string }) {
  return (
    <div className={`min-w-0 text-xs ${className}`}>
      <span className="text-muted-foreground @2xl:sr-only">
        {label}
        {t.common.colon}
      </span>
      {children}
    </div>
  )
}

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

export function CertHeader() {
  const c = t.modules.certs
  return (
    <div aria-hidden className={`${GRID} hidden border-b bg-muted/60 text-xs font-semibold text-muted-foreground @2xl:grid`}>
      {[c.colRecord, c.colLedger, c.colFound, c.colSources, c.colState, c.colSince].map((h) => (
        <div key={h} className="min-w-0">
          {h}
        </div>
      ))}
    </div>
  )
}

export function CertListRow({ row, certs, collection, actions: a }: { row: CertRow; certs: CertInfo[]; collection: string; actions: RowActions }) {
  const c = t.modules.certs
  const [open, setOpen] = useState(false)
  const { icon: Icon, className } = LOOK[row.tone]
  const failed = row.stateKey === 'read_failed' ? failedSources(row.check) : []
  const differs = !!row.foundExpires && !!row.ledgerExpires && row.foundExpires !== row.ledgerExpires
  const notes = row.check?.notes ?? []
  const files = row.monitor.files?.length ?? 0
  const missing = missingFiles(row.check).filter((p) => row.monitor.files?.includes(p) && canRemoveFile(row.monitor, p))
  const waits = a.busy || a.outdated
  return (
    <li>
      <div className={GRID}>
        <div className={`col-span-2 min-w-0 ${WIDE}`}>
          <button
            type="button"
            data-cert-row={row.id}
            aria-expanded={open}
            aria-label={`${c.details}${t.common.colon}${row.label}`}
            onClick={() => setOpen((v) => !v)}
            className="flex w-full items-start gap-1 rounded-sm text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
          >
            {open ? <ChevronDown className="mt-0.5 size-4 shrink-0" /> : <ChevronRight className="mt-0.5 size-4 shrink-0" />}
            <span className="min-w-0 font-mono text-xs leading-5 font-medium break-all">{row.label}</span>
          </button>
        </div>
        <Cell label={c.colLedger} className="tabular-nums">
          <span className="whitespace-nowrap">{row.ledgerExpires || '—'}</span>
        </Cell>
        <Cell label={c.colFound} className={`tabular-nums ${differs ? 'font-semibold text-amber-700 dark:text-amber-400' : ''}`}>
          <span className="whitespace-nowrap">{row.foundExpires || '—'}</span>
        </Cell>
        <Cell label={c.colSources}>{c.sourceSummary(files, row.monitor.online?.length ?? 0)}</Cell>
        <div className={`col-span-2 min-w-0 space-y-1 text-xs ${WIDE}`}>
          <div className={`flex items-start gap-1.5 ${className}`}>
            <Icon aria-hidden className="mt-px size-3.5 shrink-0" />
            <span className="min-w-0 break-words">{row.waiting ? c.waiting : stateText(c.states, row.stateKey, row.check?.other)}</span>
          </div>
          {failed.length > 0 && (
            <div className="text-muted-foreground">
              <p className="font-mono break-all">{failed[0].target}</p>
              <p className="break-words">
                {c.sourceErrors[failed[0].error!] ?? failed[0].error}
                {failed.length > 1 && ` ${c.moreNames(failed.length - 1)}`}
              </p>
            </div>
          )}
          {notes.map((n) => (
            <p key={n} className="text-muted-foreground">
              {c.notes[n] ?? n}
            </p>
          ))}
          {!a.readOnly && (row.toHandOver || canAccept(row) || missing.length > 0) && (
            <div className="flex flex-wrap gap-1">
              {row.toHandOver && (
                <Button size="xs" variant="outline" disabled={waits || !row.cert} onClick={() => a.onHandOver(row)} className="h-auto min-h-6 py-0.5 text-left whitespace-normal">
                  {c.handOver}
                </Button>
              )}
              {canAccept(row) && (
                <Button size="xs" variant="outline" disabled={waits} onClick={() => a.onAccept(row)}>
                  {c.accept}
                </Button>
              )}
              {missing.map((p) => (
                <div key={p} className="flex w-full min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
                  <Button size="xs" variant="outline" disabled={a.locked} aria-label={`${c.removeFile}${t.common.colon}${p}`} onClick={() => a.onRemoveFile(row, p)}>
                    {c.removeFile}
                  </Button>
                  <span className="min-w-0 font-mono break-all text-muted-foreground">{p}</span>
                </div>
              ))}
            </div>
          )}
        </div>
        <Cell label={c.colSince} className="text-muted-foreground">
          {row.since ? <span title={formatDateTime(row.since)}>{formatDate(row.since)}</span> : '—'}
        </Cell>
      </div>
      {open && <Details row={row} certs={certs} collection={collection} actions={a} />}
    </li>
  )
}

function Details({ row, certs, collection, actions: a }: { row: CertRow; certs: CertInfo[]; collection: string; actions: RowActions }) {
  const c = t.modules.certs
  const sources = row.check?.sources ?? []
  // each certificate once, however many sources show it
  const used = [...new Set(sources.map((s) => s.cert).filter((i): i is number => i !== undefined && !!certs[i]))]
  const planned = [...(row.monitor.files ?? []), ...(row.monitor.online ?? []).map((o) => [o.host, o.port || 443].join(':') + (o.connect ? ` → ${o.connect}` : ''))]
  return (
    <div className="space-y-2 border-t bg-muted/30 px-3 py-2 text-xs">
      {sources.length === 0 ? (
        <ul>
          {planned.map((p) => (
            <li key={p} className="font-mono break-all">
              {p}
            </li>
          ))}
        </ul>
      ) : (
        <ul className="space-y-1.5">
          {sources.map((s, i) => {
            const cert = s.cert === undefined ? undefined : certs[s.cert]
            return (
              <li key={i} className="rounded-md border bg-card px-2 py-1.5">
                <span className="text-muted-foreground">
                  {s.kind === 'file' ? c.file : c.online}
                  {t.common.colon}
                </span>
                <span className="font-mono break-all">{s.target}</span>
                <div className="flex flex-wrap gap-x-3">
                  {s.address && (
                    <span className="break-all">
                      {c.address}
                      {t.common.colon}
                      <span className="font-mono">{s.address}</span>
                    </span>
                  )}
                  {cert && <span className="tabular-nums">{cert.not_after.slice(0, 10)}</span>}
                  {s.trusted !== undefined && <span className={s.trusted ? '' : 'text-destructive'}>{s.trusted ? c.trusted : cert?.self_signed ? c.selfSigned : c.notTrusted}</span>}
                  {s.name_ok === false && <span className="text-destructive">{c.nameNotCovered}</span>}
                  {s.skipped && <span className="text-muted-foreground">{c.skipped}</span>}
                  {s.error && <span className="text-destructive">{c.sourceErrors[s.error] ?? s.error}</span>}
                </div>
              </li>
            )
          })}
        </ul>
      )}
      {used.map((i) => {
        const cert = certs[i]
        return (
          <dl key={i} className="grid gap-x-3 rounded-md border bg-card px-2 py-1.5 @md:grid-cols-[8rem_minmax(0,1fr)]">
            <dt className="text-muted-foreground">{c.names}</dt>
            <dd className="break-all">
              {cert.names.join(t.common.listSep) || cert.subject}
              {cert.more_names ? ` ${c.moreNames(cert.more_names)}` : ''}
            </dd>
            <dt className="text-muted-foreground">{c.issuer}</dt>
            <dd className="break-all">{cert.self_signed ? c.selfSigned : cert.issuer}</dd>
            <dt className="text-muted-foreground">{c.colFound}</dt>
            <dd className="tabular-nums">{cert.not_after.slice(0, 10)}</dd>
            <dt className="text-muted-foreground">{c.serial}</dt>
            <dd className="font-mono break-all">{cert.serial}</dd>
            <dt className="text-muted-foreground">{c.fingerprint}</dt>
            <dd className="font-mono break-all">{cert.fingerprint}</dd>
          </dl>
        )
      })}
      <div className="flex flex-wrap items-center gap-2">
        {row.record && (
          <Link to={recordHref(collection, row.id)} className="underline underline-offset-2 hover:text-foreground">
            {c.record}
            {t.common.colon}
            {row.label}
          </Link>
        )}
        {!a.readOnly && (
          <span className="ml-auto flex gap-1">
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
