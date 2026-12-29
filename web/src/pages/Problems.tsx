import { Fragment } from 'react'
import { Link } from 'react-router'
import { CheckCircle2, CircleAlert, RefreshCw } from 'lucide-react'
import { useQueryClient } from '@tanstack/react-query'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState, PageHeader } from '@/components/common'
import { DataTable, DetailsTd, DetailsTh, Facts, PanelRow, ROW, rowToggle, Td, Th, Thead, useOpenRows } from '@/components/DataTable'
import { t } from '@/i18n'
import { errorMessage } from '@/lib/api'
import { canEdit } from '@/lib/ledger'
import { rowClass, useRowNav } from '@/hooks/use-row-nav'
import { cn } from '@/lib/utils'
import { collectionTitle } from '@/lib/labels'
import { useCheck, useMeta } from '@/providers/meta'
import { issuePlace, issueTarget, issueText, problemHref } from '@/lib/issues'
import { toPointer } from '@/lib/versionValue'
import { displayId } from '@/lib/recordId'

export default function Problems() {
  const { meta, byName } = useMeta()
  const { data, isPending, isError, error, isFetching } = useCheck()
  const qc = useQueryClient()
  const rowNav = useRowNav()
  const panels = useOpenRows()
  const editable = canEdit(meta)
  const rows = (data?.errors ?? []).map((e) => ({ e, href: problemHref(e, editable, byName) }))
  // an open panel stays with its problem when others are fixed: keyed by content, with a count for equal ones
  const seen = new Map<string, number>()
  const keys = rows.map(({ e }) => {
    const base = JSON.stringify(e)
    const n = seen.get(base) ?? 0
    seen.set(base, n + 1)
    return `${base}#${n}`
  })
  const firstOpen = rows.findIndex((r) => r.href)

  return (
    <div>
      <PageHeader
        title={t.problems.title}
        description={data && !data.ok ? t.problems.count(data.errors.length) : undefined}
        actions={
          <Button variant="outline" size="sm" disabled={isFetching} onClick={() => qc.invalidateQueries({ queryKey: ['rb', 'check'] })}>
            <RefreshCw className={isFetching ? 'animate-spin' : ''} /> {t.problems.recheck}
          </Button>
        }
      />
      {isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : isError ? (
        <EmptyState icon={<CircleAlert className="size-8" />} title={t.errors.generic} body={errorMessage(error)} />
      ) : data.ok ? (
        <EmptyState icon={<CheckCircle2 className="size-8 text-success" />} title={t.problems.okTitle} body={t.problems.okBody} />
      ) : (
        <DataTable label={t.problems.title}>
          <Thead>
            <Th className="w-32 @2xl:w-40">{t.problems.record}</Th>
            <Th from="4xl" className="w-32">
              {t.problems.collection}
            </Th>
            <Th from="2xl" className="w-44">
              {t.problems.field}
            </Th>
            <Th>{t.problems.message}</Th>
            <DetailsTh />
          </Thead>
          <tbody>
            {rows.map(({ e, href }, i) => {
              const col = e.collection ? byName.get(e.collection) : undefined
              const colName = col ? collectionTitle(col) : e.collection
              const id = e.id ? displayId(e.id) : ''
              const place = issuePlace(e, col?.schema)
              const pointer = place ? toPointer(issueTarget(e)) : ''
              const message = issueText(e, meta.collections)
              const recordTitle = [colName, id].filter(Boolean).join(' · ')
              const key = keys[i]
              const open = panels.isOpen(key)
              const panel = `problem-${i}`
              const colLink = col ? (
                <Link to={`/c/${encodeURIComponent(col.name)}`} className="hover:underline">
                  {colName}
                </Link>
              ) : (
                colName
              )
              const record = href ? (
                <Link to={href} title={recordTitle} className="min-w-0 truncate font-mono text-[0.8125rem] text-sky-700 underline decoration-sky-700/30 underline-offset-4 dark:text-sky-300">
                  {id}
                </Link>
              ) : id ? (
                <span title={recordTitle} className="min-w-0 truncate font-mono text-[0.8125rem]">
                  {id}
                </span>
              ) : (
                <span className="text-muted-foreground">—</span>
              )
              return (
                <Fragment key={key}>
                  <tr
                    className={href ? rowClass : cn(ROW, 'cursor-pointer hover:bg-muted/50')}
                    {...(href ? rowNav(href, i === firstOpen) : rowToggle(() => panels.toggle(key)))}
                  >
                    <Td plain>{record}</Td>
                    <Td from="4xl" plain>
                      {colName ? (
                        <span className="min-w-0 truncate" title={colName}>
                          {colLink}
                        </span>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </Td>
                    <Td from="2xl" title={place ? `${place} ${pointer}` : undefined}>
                      {place || <span className="text-muted-foreground">—</span>}
                    </Td>
                    <Td title={place ? `${message} · ${place}` : message}>
                      {message}
                      {/* without the field column the place follows, so that the cut takes it and not the problem */}
                      {place && <span className="text-muted-foreground @2xl:hidden"> · {place}</span>}
                    </Td>
                    <DetailsTd open={open} panel={panel} name={[id || colName, place].filter(Boolean).join(' ') || message} onToggle={() => panels.toggle(key)} />
                  </tr>
                  <PanelRow id={panel} open={open} colSpan={5}>
                    <p className="text-sm break-words">{message}</p>
                    <Facts
                      items={[
                        [t.problems.collection, colLink],
                        [t.problems.record, href ? <Link to={href} className="font-mono break-all underline underline-offset-4">{id}</Link> : <span className="font-mono break-all">{id || '—'}</span>],
                        [
                          t.problems.field,
                          place && (
                            <>
                              {place} <span className="font-mono break-all text-muted-foreground">{pointer}</span>
                            </>
                          ),
                        ],
                        [t.problems.rule, <Badge variant="outline">{t.problems.rules[e.rule ?? ''] ?? e.rule}</Badge>],
                      ]}
                    />
                    {!href && e.id && <p className="text-muted-foreground">{t.problems.notOpenable}</p>}
                  </PanelRow>
                </Fragment>
              )
            })}
          </tbody>
        </DataTable>
      )}
    </div>
  )
}
