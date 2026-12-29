import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { Plus, Search } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { t } from '@/i18n'
import { useInlineEdit } from '@/hooks/use-inline-edit'
import { usePageSize } from '@/hooks/use-page-size'
import { rowClass, useRowNav } from '@/hooks/use-row-nav'
import { defaultColumns, fieldText, fieldTitle, looksMono, recordHref, str } from '@/lib/ledger'
import { filterRows, paginate } from '@/lib/tableView'
import type { Backref, Collection, LedgerRecord } from '@/lib/types'
import { useRefLookups } from '@/lib/hooks'
import { cn } from '@/lib/utils'
import { RETURN_PARAM } from '@/lib/recordUrl'
import { PageSizeSelect, Pager } from './Pager'
import { RecordCell } from './RecordCell'

/** The backref columns of a collection: the ref rule's backref_columns, else the list columns, without the referencing field. */
export function backrefColumns(col: Collection, backrefs: Backref[]): string[] {
  const hidden = new Set(backrefs.map((b) => b.field))
  const configured = backrefs.find((b) => b.columns?.length)?.columns?.filter((c) => !!col.schema.properties?.[c] && !hidden.has(c))
  return configured?.length ? configured : defaultColumns(col).filter((c) => !hidden.has(c))
}

/**
 * The records of one collection that reference the record on screen, as a table
 * with quick search, rows per page and paging. `records` are already the own or the
 * general ones; `generic` only changes the wording and hides "add".
 */
export function BackrefTable({
  col,
  backrefs,
  records,
  parent,
  editable,
  generic,
  returnTo,
  onChanged,
}: {
  col: Collection
  backrefs: Backref[]
  records: LedgerRecord[]
  parent: LedgerRecord
  editable: boolean
  generic: boolean
  /** where the new-record form of "add" goes back to */
  returnTo: string
  onChanged: () => void
}) {
  const lookups = useRefLookups(col)
  const edit = useInlineEdit(col, onChanged)
  const rowNav = useRowNav()
  const [q, setQ] = useState('')
  const [page, setPage] = useState(1)
  const [size, setSize] = usePageSize(col.name)

  const hidden = useMemo(() => new Set(backrefs.map((b) => b.field)), [backrefs])
  const cols = useMemo(() => backrefColumns(col, backrefs), [col, backrefs])

  const prefill = new URLSearchParams()
  // prefill the new record with the reference to this one
  const ref = (col.refs ?? []).find((r) => hidden.has(r.field))
  if (ref) {
    const v = parent.data[ref.toField]
    if (v !== undefined) prefill.set(ref.field, str(v))
  }
  prefill.set(RETURN_PARAM, returnTo)

  const { view: shownRecord } = edit
  const matching = useMemo(
    () => filterRows(records, (r) => cols.map((c) => `${str(shownRecord(r).data[c])}\n${fieldText(col, c, shownRecord(r).data[c])}`).join('\n'), q),
    [records, cols, q, shownRecord, col],
  )
  const view = paginate(matching, page, size)

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="relative min-w-0 flex-1 sm:max-w-72">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={q}
            onChange={(e) => {
              setQ(e.target.value)
              setPage(1)
            }}
            placeholder={t.show.searchPlaceholder}
            aria-label={t.show.searchPlaceholder}
            className="h-8 pl-8"
          />
        </div>
        <PageSizeSelect
          size={size}
          onSize={(n) => {
            setSize(n)
            setPage(1)
          }}
        />
        {editable && !generic && (
          <Button size="sm" variant="outline" className="ml-auto" render={<Link to={`/c/${encodeURIComponent(col.name)}/-/new?${prefill}`} />}>
            <Plus /> {t.show.addRelated}
          </Button>
        )}
      </div>
      {generic && <p className="mb-3 text-xs text-muted-foreground">{t.show.genericNote}</p>}

      {records.length === 0 ? (
        <p className="text-sm text-muted-foreground">{t.show.backrefsEmpty}</p>
      ) : (
        <>
          <div className="overflow-x-auto rounded-lg border">
            <table className="w-full border-collapse text-sm">
              <thead className="bg-muted/60">
                <tr className="border-b">
                  {cols.map((c) => (
                    <th key={c} scope="col" className="h-9 px-3 text-left text-xs font-semibold tracking-wide whitespace-nowrap text-muted-foreground">
                      {fieldTitle(col, c)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {view.items.map((r, ri) => {
                  const href = recordHref(col.name, r.id)
                  const shown = edit.view(r)
                  return (
                    <tr key={r.id} className={rowClass} {...rowNav(href, ri === 0)}>
                      {cols.map((c, i) => (
                        <td key={c} className="px-3 py-2.5 align-top">
                          {i === 0 && !lookups[c] ? (
                            <Link to={href} title={str(shown.data[c])} className={cn('line-clamp-2 max-w-[44ch] font-medium break-words hover:underline', looksMono(str(shown.data[c])) && 'font-mono text-[0.8125rem]')}>
                              {fieldText(col, c, shown.data[c]) || t.show.empty}
                            </Link>
                          ) : (
                            <RecordCell col={col} rec={r} field={c} lookup={lookups[c]} edit={editable ? edit : undefined} />
                          )}
                        </td>
                      ))}
                    </tr>
                  )
                })}
                {view.total === 0 && (
                  <tr>
                    <td colSpan={Math.max(cols.length, 1)} className="py-8 text-center text-muted-foreground">
                      {t.show.noMatch}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <Pager view={view} total={records.length} onPage={setPage} />
        </>
      )}
    </div>
  )
}
