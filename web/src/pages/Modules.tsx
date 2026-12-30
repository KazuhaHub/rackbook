import { Link } from 'react-router'
import { Hand, KeyRound, Puzzle, ShieldAlert } from 'lucide-react'
import { Skeleton } from '@/components/ui/skeleton'
import { ModuleStatus } from '@/components/modules/ModuleStatus'
import { doneText, when } from '@/components/modules/format'
import { EmptyState, PageHeader } from '@/components/common'
import { DataTable, Td, Th, Thead } from '@/components/DataTable'
import { rowClass, useRowNav } from '@/hooks/use-row-nav'
import { t } from '@/i18n'
import { errorMessage } from '@/lib/api'
import { failedCount, type ModuleView } from '@/lib/modules'
import { useModules } from '@/lib/modulesApi'
import { useMeta } from '@/providers/meta'
import { collectionTitleOf } from '@/lib/labels'

/** When the module runs next, in words. */
export function nextText(m: ModuleView) {
  if (m.type === '') return t.modules.nextNone
  if (m.paused) return t.modules.nextPaused
  if (m.runRequest) return t.modules.nextRequested
  if (m.due) return t.modules.nextDue
  return m.nextRun ? `${when(m.nextRun, m.schedule.timezone)} (${m.schedule.timezone})` : t.modules.nextNone
}

export function typeLabel(type: string) {
  return t.modules.types[type] ?? t.modules.types['']
}

export default function Modules() {
  const { meta } = useMeta()
  const admin = !!meta.user?.canAdmin
  const q = useModules(admin, 30_000)
  const rowNav = useRowNav()
  if (!admin) return <EmptyState icon={<ShieldAlert />} title={t.modules.adminOnly} />
  const mods = q.data?.modules ?? []
  const failed = failedCount(mods)
  return (
    <div>
      <PageHeader icon={<Puzzle />} title={t.modules.title} description={t.modules.subtitle} />
      {failed > 0 && (
        <p role="status" className="mb-4 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
          {t.modules.failedBanner(failed)}
        </p>
      )}
      {q.data && !q.data.historyKept && <p className="mb-4 rounded-lg border bg-muted/40 px-3 py-2 text-xs text-muted-foreground">{t.modules.historyNotKept}</p>}
      {q.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : q.isError ? (
        <EmptyState title={t.errors.generic} body={errorMessage(q.error)} />
      ) : mods.length === 0 ? (
        <EmptyState icon={<Puzzle />} title={t.modules.empty} body={t.modules.emptyBody} />
      ) : (
        <DataTable label={t.modules.title}>
          <Thead>
            <Th>{t.modules.columns.module}</Th>
            <Th from="4xl" className="w-36">
              {t.modules.columns.type}
            </Th>
            <Th className="w-48 @lg:w-52">{t.modules.columns.status}</Th>
            <Th from="2xl" className="w-44">
              {t.modules.columns.lastRun}
            </Th>
            <Th from="4xl" className="w-52">
              {t.modules.columns.next}
            </Th>
            <Th from="5xl" className="w-44">
              {t.modules.columns.target}
            </Th>
          </Thead>
          <tbody>
            {mods.map((m, i) => {
              const href = `/modules/${encodeURIComponent(m.name)}`
              const last = !m.lastRun
                ? t.modules.never
                : m.lastRun.status === 'failed'
                  ? m.lastRun.error || t.modules.status.failed
                  : m.lastRun.status === 'skipped'
                    ? t.modules.status.skipped
                    : doneText(m.lastRun, m.type)
              const target = m.readOnly ? t.modules.noCollection : t.modules.writesTo(collectionTitleOf(meta.collections.find((c) => c.name === m.collection), m.collection ?? ''))
              return (
                <tr key={m.name} className={rowClass} {...rowNav(href, i === 0)}>
                  <Td>
                    <Link to={href} title={m.name} className="font-medium hover:underline">
                      {m.name}
                    </Link>
                  </Td>
                  <Td from="4xl" className="text-muted-foreground">
                    {typeLabel(m.type)}
                  </Td>
                  <Td plain>
                    <ModuleStatus module={m} />
                    {m.type === 'certs' && m.problems > 0 && (
                      <Link to={`${href}?filter=problem`} title={t.attention.certChecks(m.problems)} aria-label={t.attention.certChecks(m.problems)} className="shrink-0 px-1 text-destructive tabular-nums underline underline-offset-2">
                        {m.problems}
                      </Link>
                    )}
                    {m.type === 'certs' && m.toHandOver > 0 && (
                      <Link to={`${href}?filter=manual`} title={t.attention.certHandover(m.toHandOver)} aria-label={t.attention.certHandover(m.toHandOver)} className="flex shrink-0 items-center gap-0.5 px-1 text-muted-foreground tabular-nums underline underline-offset-2">
                        <Hand aria-hidden className="size-3.5" />
                        {m.toHandOver}
                      </Link>
                    )}
                    {m.tokenStatus !== 'active' && m.tokenStatus !== 'host' && (
                      <span className="shrink-0" title={t.modules.tokenState[m.tokenStatus]}>
                        <KeyRound aria-hidden className="size-4 text-amber-600 dark:text-amber-400" />
                        <span className="sr-only">{t.modules.tokenState[m.tokenStatus]}</span>
                      </span>
                    )}
                  </Td>
                  <Td from="2xl" title={last} className={m.lastRun?.status === 'failed' ? 'text-destructive' : undefined}>
                    {m.lastRun ? when(m.lastRun.finished) : <span className="text-muted-foreground">{t.modules.never}</span>}
                  </Td>
                  <Td from="4xl">{nextText(m)}</Td>
                  <Td from="5xl" className={m.readOnly ? 'text-muted-foreground' : undefined}>
                    {target}
                  </Td>
                </tr>
              )
            })}
          </tbody>
        </DataTable>
      )}
    </div>
  )
}
