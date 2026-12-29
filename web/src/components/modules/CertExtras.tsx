import { useState } from 'react'
import { Link } from 'react-router'
import { ChevronDown, ChevronRight } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { t } from '@/i18n'
import { matchesText, newRecordQuery, recordName, type CertRecord, type FoundRow } from '@/lib/certMonitors'
import { recordHref } from '@/lib/recordUrl'
import type { Collection } from '@/lib/types'
import { namesText } from './ApplyDialog'

/** Records the module keeps but nothing checks any more. */
export function Orphans({ records, col, disabled, onMonitor, onGiveBack }: { records: CertRecord[]; col: Collection; disabled: boolean; onMonitor: (r: CertRecord) => void; onGiveBack: (r: CertRecord) => void }) {
  const c = t.modules.certs
  if (!records.length) return null
  return (
    <div className="mt-4 rounded-xl border border-amber-500/40 bg-amber-500/10 p-3">
      <h3 className="text-sm font-semibold">
        {c.orphans}
        {t.common.paren(String(records.length))}
      </h3>
      <p className="text-xs text-muted-foreground">{c.orphansBody}</p>
      <ul className="mt-2 max-h-64 divide-y overflow-y-auto rounded-lg border bg-card">
        {records.map((r) => (
          // every row the same height: the buttons go under the name on a narrow page
          <li key={r.id} className="flex h-18 flex-col justify-center gap-1 px-3 text-sm @2xl:h-11 @2xl:flex-row @2xl:items-center @2xl:gap-3">
            <div className="flex min-w-0 items-center gap-3 @2xl:flex-1">
              <Link to={recordHref(col.name, r.id)} title={recordName(r)} className="min-w-0 truncate font-mono text-xs hover:underline">
                {recordName(r)}
              </Link>
              <span className="shrink-0 text-xs text-muted-foreground tabular-nums">{String(r.data.expires ?? '')}</span>
            </div>
            <span className="flex min-w-0 gap-1">
              <Button size="sm" variant="outline" disabled={disabled} onClick={() => onMonitor(r)} aria-label={`${c.monitor}${t.common.colon}${recordName(r)}`}>
                {c.monitor}
              </Button>
              <Button size="sm" variant="outline" disabled={disabled} onClick={() => onGiveBack(r)} title={c.giveBack} aria-label={`${c.giveBack}${t.common.colon}${recordName(r)}`} className="min-w-0 shrink">
                <span className="truncate">{c.giveBack}</span>
              </Button>
            </span>
          </li>
        ))}
      </ul>
    </div>
  )
}

/** The certificate files on the module's host that no monitor reads; closed until asked for. */
export function Found({ rows, col, records, disabled, readOnly, onMonitor }: { rows: FoundRow[]; col: Collection; records: CertRecord[]; disabled: boolean; readOnly: boolean; onMonitor: (f: FoundRow) => void }) {
  const c = t.modules.certs
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  if (!rows.length) return null
  const shown = rows.filter((f) => matchesText(f.search, query))
  const properties = Object.keys(col.schema.properties ?? {})
  return (
    <div className="mt-4">
      <Button variant="ghost" size="sm" aria-expanded={open} onClick={() => setOpen((v) => !v)} className="h-auto py-1 text-left whitespace-normal">
        {open ? <ChevronDown /> : <ChevronRight />}
        {c.found}
        <span className="tabular-nums opacity-70">{rows.length}</span>
      </Button>
      {open && (
        <div className="mt-2 space-y-2">
          {rows.length > 8 && <Input value={query} onChange={(e) => setQuery(e.target.value)} aria-label={c.search} placeholder={c.search} autoComplete="off" spellCheck={false} className="h-8 sm:w-72" />}
          {shown.length === 0 ? (
            <p className="text-sm text-muted-foreground">{c.noMatches}</p>
          ) : (
            <ul tabIndex={0} className="max-h-80 divide-y overflow-y-auto rounded-xl border bg-card shadow-xs outline-none focus-visible:ring-3 focus-visible:ring-ring/50">
              {shown.map((f) => {
                const info = f.error ? (c.sourceErrors[f.error] ?? f.error) : f.info ? `${namesText(f.info)} · ${f.info.not_after.slice(0, 10)}` : ''
                return (
                  <li key={f.path} className="flex h-24 flex-col justify-center gap-1 px-3 @2xl:h-14 @2xl:flex-row @2xl:items-center @2xl:gap-3">
                    <div className="min-w-0 @2xl:flex-1">
                      <div className="truncate font-mono text-xs leading-5" title={f.path}>
                        {f.path}
                      </div>
                      <div className={`h-4 truncate text-xs ${f.error ? 'text-destructive' : 'text-muted-foreground'}`} title={info}>
                        {info}
                      </div>
                    </div>
                    {!f.error && !readOnly && (
                      <span className="flex gap-1">
                        <Button size="sm" variant="outline" disabled={disabled} onClick={() => onMonitor(f)} aria-label={`${c.monitor}${t.common.colon}${f.path}`}>
                          {c.monitor}
                        </Button>
                        {f.info && (
                          <Button size="sm" variant="ghost" nativeButton={false} render={<Link to={`/c/${encodeURIComponent(col.name)}/-/new?${newRecordQuery(f.info, properties, records)}`} />} aria-label={`${c.newRecord}${t.common.colon}${f.path}`}>
                            {c.newRecord}
                          </Button>
                        )}
                      </span>
                    )}
                  </li>
                )
              })}
            </ul>
          )}
        </div>
      )}
    </div>
  )
}
