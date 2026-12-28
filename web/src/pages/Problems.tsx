import { Link } from 'react-router'
import { CheckCircle2, CircleAlert, RefreshCw } from 'lucide-react'
import { useQueryClient } from '@tanstack/react-query'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState, PageHeader } from '@/components/common'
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
  const editable = canEdit(meta)
  const rows = (data?.errors ?? []).map((e) => ({ e, href: problemHref(e, editable, byName) }))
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
        <div className="overflow-x-auto rounded-xl border bg-card shadow-xs">
          <table className="w-full border-collapse text-sm">
            <thead className="bg-muted/60">
              <tr className="border-b text-left text-xs text-muted-foreground">
                {(
                  [
                    [t.problems.collection, 'max-sm:hidden'],
                    [t.problems.record, ''],
                    [t.problems.field, ''],
                    [t.problems.rule, 'max-sm:hidden'],
                    [t.problems.message, ''],
                  ] as const
                ).map(([h, hide]) => (
                  <th key={h} className={cn('h-10 px-2 font-semibold tracking-wide whitespace-nowrap sm:px-4', hide)}>
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map(({ e, href }, i) => {
                const col = e.collection ? byName.get(e.collection) : undefined
                const place = issuePlace(e, col?.schema)
                return (
                  <tr key={i} className={cn('align-top', href ? rowClass : 'border-b last:border-0 even:bg-muted/25')} {...(href ? rowNav(href, i === firstOpen) : {})}>
                    <td className="px-4 py-2.5 whitespace-nowrap max-sm:hidden">
                      {col ? (
                        <Link to={`/c/${encodeURIComponent(col.name)}`} className="hover:underline">
                          {collectionTitle(col)}
                        </Link>
                      ) : (
                        e.collection || '—'
                      )}
                    </td>
                    <td className="px-2 py-2.5 break-all sm:px-4">
                      {href ? (
                        <Link to={href} className="font-mono text-[0.8125rem] text-sky-700 underline decoration-sky-700/30 underline-offset-4 dark:text-sky-300">
                          {displayId(e.id!)}
                        </Link>
                      ) : e.id ? (
                        <>
                          <span className="font-mono text-[0.8125rem]">{displayId(e.id)}</span>
                          <span className="mt-0.5 block text-xs break-normal text-muted-foreground">{t.problems.notOpenable}</span>
                        </>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                      {e.collection && <span className="mt-0.5 block text-xs break-normal text-muted-foreground sm:hidden">{col ? collectionTitle(col) : e.collection}</span>}
                    </td>
                    <td className="px-2 py-2.5 sm:px-4 sm:whitespace-nowrap">
                      {place ? (
                        <>
                          {place}
                          <span className="ml-1 font-mono text-xs text-muted-foreground max-sm:hidden">{toPointer(issueTarget(e))}</span>
                        </>
                      ) : (
                        <span className="text-muted-foreground">—</span>
                      )}
                    </td>
                    <td className="px-4 py-2.5 max-sm:hidden">
                      <Badge variant="outline">{t.problems.rules[e.rule ?? ''] ?? e.rule}</Badge>
                    </td>
                    <td className="px-2 py-2.5 break-words sm:px-4">{issueText(e, meta.collections)}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
