import { Fragment, useState } from 'react'
import { Link, useLocation, useNavigate, useParams } from 'react-router'
import { ArchiveRestore, ChevronRight, RotateCcw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { CellValue } from '@/components/CellValue'
import { VerifiedBadge, Who } from '@/components/CommitWho'
import { EmptyState, NotFound, PageHeader } from '@/components/common'
import { DataTable, DetailsTd, DetailsTh, Facts, PanelRow, ROW, rowToggle, Td, Th, Thead, useOpenRows } from '@/components/DataTable'
import { RestoreDialog } from '@/components/RestoreDialog'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import { errorMessage } from '@/lib/api'
import { useDeleted, useVersionDetail, type DeletedItem } from '@/lib/history'
import { canEdit, fieldTitle, relativeTime, schemaProps } from '@/lib/ledger'
import { collectionTitle } from '@/lib/labels'
import { displayId } from '@/lib/recordId'
import type { Collection } from '@/lib/types'
import { cn } from '@/lib/utils'
import { useCollection, useMeta } from '@/providers/meta'

/** The last version of a deleted record, opened. */
function LastVersion({ col, item }: { col: Collection; item: DeletedItem }) {
  const q = useVersionDetail(col.name, item.id, item.last)
  if (q.isPending) return <Skeleton className="h-16 w-full" />
  if (q.isError) return <p className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">{errorMessage(q.error)}</p>
  const data = q.data.data
  const known = new Set(schemaProps(col).map(([f]) => f))
  return (
    <div className="min-w-0">
    {q.data.approximate && <p className="mb-1 text-xs text-muted-foreground">{t.history.approximate}</p>}
    <dl className="grid min-w-0 gap-x-4 gap-y-2 rounded-lg border bg-muted/20 p-3 text-sm sm:grid-cols-[minmax(6rem,10rem)_minmax(0,1fr)]">
      {schemaProps(col)
        .filter(([f]) => data[f] !== undefined)
        .map(([f, schema]) => (
          <div key={f} className="contents">
            <dt className="text-muted-foreground">{fieldTitle(col, f)}</dt>
            <dd className="min-w-0 break-words">
              <CellValue value={data[f]} variant="detail" schema={schema} />
            </dd>
          </div>
        ))}
      {Object.keys(data)
        .filter((f) => !known.has(f))
        .map((f) => (
          <div key={f} className="contents">
            <dt className="font-mono text-xs text-muted-foreground">{f}</dt>
            <dd className="min-w-0 break-words">
              <CellValue value={data[f]} variant="detail" />
            </dd>
          </div>
        ))}
    </dl>
    </div>
  )
}

/** The deleted records, one line each; Details opens everything about one, its last version included. */
function Records({ col, records, audit, editable, onRestore }: { col: Collection; records: DeletedItem[]; audit: boolean; editable: boolean; onRestore: (item: DeletedItem) => void }) {
  const panels = useOpenRows()
  return (
    <DataTable label={t.history.deleted.title}>
      <Thead>
        <Th>{t.history.deleted.record}</Th>
        <Th from="lg" className="w-32">
          {t.history.deleted.deletedAt}
        </Th>
        <Th from="2xl" className="w-40">
          {t.history.deleted.by}
        </Th>
        {editable && (
          <Th className="w-12 px-1.5 @lg:w-28 @lg:px-3" srOnly>
            {t.history.deleted.restore}
          </Th>
        )}
        <DetailsTh />
      </Thead>
      <tbody>
        {records.map((item, i) => {
          const key = item.id + item.hash
          const open = panels.isOpen(key)
          const panel = `deleted-${i}`
          const id = displayId(item.id)
          const who = item.name || item.identity || t.activity.system
          return (
            <Fragment key={key}>
              <tr className={cn(ROW, 'cursor-pointer hover:bg-muted/50')} {...rowToggle(() => panels.toggle(key))}>
                <Td className="font-medium">{id}</Td>
                <Td from="lg" title={formatDateTime(item.deletedAt)}>
                  {relativeTime(item.deletedAt)}
                </Td>
                <Td from="2xl" title={item.identity && item.identity !== who ? `${who} ${item.identity}` : who}>
                  {who}
                </Td>
                {editable && (
                  <Td plain className="px-1.5 @lg:px-3">
                    <Button variant="outline" size="sm" className="px-2" aria-label={`${t.history.deleted.restore}${t.common.colon}${id}`} title={t.history.deleted.restore} onClick={() => onRestore(item)}>
                      <RotateCcw aria-hidden /> <span className="hidden @lg:inline">{t.history.deleted.restore}</span>
                    </Button>
                  </Td>
                )}
                <DetailsTd open={open} panel={panel} name={id} onToggle={() => panels.toggle(key)} />
              </tr>
              <PanelRow id={panel} open={open} colSpan={editable ? 5 : 4}>
                <Facts
                  items={[
                    [t.history.deleted.record, <span className="break-all">{id}</span>],
                    [
                      t.history.deleted.summary,
                      item.summary.length
                        ? item.summary.map((s) => (
                            <span key={s.field} className="block break-words">
                              {fieldTitle(col, s.field)}
                              {t.common.colon}
                              {s.value}
                            </span>
                          ))
                        : t.history.deleted.unnamed,
                    ],
                    [t.history.deleted.deletedAt, formatDateTime(item.deletedAt)],
                    [
                      t.history.deleted.by,
                      <span className="flex flex-wrap items-center gap-2">
                        <Who item={item} />
                        <VerifiedBadge verified={!!item.verified} audit={audit} />
                      </span>,
                    ],
                    [t.infra.commits.hash, <code className="font-mono break-all">{item.hash ?? item.short}</code>],
                  ]}
                />
                <div>
                  <h3 className="mb-1 text-xs font-medium text-muted-foreground">{t.history.deleted.lastVersion}</h3>
                  <LastVersion col={col} item={item} />
                </div>
              </PanelRow>
            </Fragment>
          )
        })}
      </tbody>
    </DataTable>
  )
}

export default function DeletedRecords() {
  const { collection } = useParams()
  const col = useCollection(collection)
  const location = useLocation()
  const wanted = (location.state as { restore?: string } | null)?.restore
  if (!col) return <NotFound />
  // each request to restore mounts anew: the list is read again on mount
  return <Deleted key={wanted === undefined ? col.name : `${col.name} ${location.key}`} col={col} />
}

function Deleted({ col }: { col: Collection }) {
  const { meta } = useMeta()
  const editable = canEdit(meta)
  const [restoring, setRestoring] = useState<DeletedItem | null>(null)
  const base = `/c/${encodeURIComponent(col.name)}`
  // the delete notice leads here with the id to restore; only a freshly read list is picked from, as a cached
  // one may hold an older deletion of the same id
  const location = useLocation()
  const navigate = useNavigate()
  const wanted = (location.state as { restore?: string } | null)?.restore
  const q = useDeleted(col.name, wanted !== undefined)
  const records = q.data?.records ?? []
  const [openedFor, setOpenedFor] = useState<string | null>(null)
  const waiting = wanted !== undefined && openedFor !== location.key && q.isSuccess && q.isFetchedAfterMount && !q.isFetching
  const found = waiting ? records.find((r) => r.id === wanted) : undefined
  if (found) {
    setOpenedFor(location.key)
    setRestoring(found)
  }
  const missing = waiting && !found && q.data.complete
  return (
    <div>
      <PageHeader
        icon={<ArchiveRestore />}
        eyebrow={
          <span className="flex items-center gap-1">
            <Link to={base} className="hover:text-foreground hover:underline">
              {collectionTitle(col)}
            </Link>
            <ChevronRight className="size-3" />
          </span>
        }
        title={t.history.deleted.title}
        description={t.history.deleted.description}
        actions={
          <Button variant="outline" render={<Link to={base} />}>
            {t.history.deleted.back}
          </Button>
        }
      />
      {q.data && !q.data.complete && <p className="mb-4 rounded-md border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">{t.history.deleted.incomplete}</p>}
      {missing && (
        <p role="status" className="mb-4 rounded-md border bg-muted/40 px-3 py-2 text-sm">
          {t.history.deleted.notFound}
        </p>
      )}
      {q.isPending ? (
        <Skeleton className="h-32 w-full" />
      ) : q.isError ? (
        <p className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">{errorMessage(q.error)}</p>
      ) : records.length === 0 ? (
        q.data.complete ? <EmptyState title={t.history.deleted.empty} /> : null
      ) : (
        <Records col={col} records={records} audit={q.data.audit} editable={editable} onRestore={setRestoring} />
      )}
      {q.data?.more && <p className="mt-3 text-xs text-muted-foreground">{t.history.deleted.more}</p>}
      {restoring && (
        <RestoreDialog
          col={col}
          id={restoring.id}
          commit={restoring.last}
          time={restoring.deletedAt}
          hash=""
          onClose={() => {
            setRestoring(null)
            // so that a reload does not open the dialog again
            if (wanted !== undefined) void navigate(location.pathname, { replace: true, state: null })
          }}
          onRestored={() => void q.refetch()}
        />
      )}
    </div>
  )
}
