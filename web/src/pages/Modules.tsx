import { Link, useNavigate } from 'react-router'
import { KeyRound, Puzzle, ShieldAlert } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { ModuleStatus } from '@/components/modules/ModuleStatus'
import { doneText, when } from '@/components/modules/format'
import { EmptyState, PageHeader } from '@/components/common'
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
  const navigate = useNavigate()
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
        <div className="overflow-x-auto rounded-xl border bg-card shadow-xs">
          <table className="w-full border-collapse text-sm">
            <thead className="bg-muted/60">
              <tr className="border-b text-left text-xs text-muted-foreground">
                {[t.modules.columns.module, t.modules.columns.status, t.modules.columns.lastRun, t.modules.columns.next, t.modules.columns.token, t.modules.columns.target].map((h) => (
                  <th key={h} className="h-10 px-3 font-semibold tracking-wide whitespace-nowrap">
                    {h}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {mods.map((m) => (
                <tr
                  key={m.name}
                  className="h-18 cursor-pointer border-b transition-colors duration-150 last:border-0 hover:bg-brand/[0.07]"
                  onClick={(e) => {
                    if (!(e.target as HTMLElement).closest('a,button')) navigate(`/modules/${encodeURIComponent(m.name)}`)
                  }}
                >
                  <td className="px-3 py-2">
                    <Link to={`/modules/${encodeURIComponent(m.name)}`} title={m.name} className="block max-w-40 truncate font-medium hover:underline">
                      {m.name}
                    </Link>
                    <div className="max-w-40 truncate text-xs text-muted-foreground" title={typeLabel(m.type)}>
                      {typeLabel(m.type)}
                    </div>
                  </td>
                  <td className="px-3 py-2">
                    <ModuleStatus module={m} />
                    {m.type === 'certs' && (m.problems > 0 || m.toHandOver > 0) && (
                      <div className="flex w-max max-w-36 flex-col text-xs leading-4 xl:max-w-43">
                        {m.problems > 0 && (
                          <Link to={`/modules/${encodeURIComponent(m.name)}?filter=problem`} title={t.attention.certChecks(m.problems)} className="truncate text-destructive hover:underline">
                            {t.attention.certChecks(m.problems)}
                          </Link>
                        )}
                        {m.toHandOver > 0 && (
                          <Link to={`/modules/${encodeURIComponent(m.name)}?filter=manual`} title={t.attention.certHandover(m.toHandOver)} className="truncate text-muted-foreground hover:underline">
                            {t.attention.certHandover(m.toHandOver)}
                          </Link>
                        )}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2">
                    {m.lastRun ? (
                      <>
                        <div className="whitespace-nowrap">{when(m.lastRun.finished)}</div>
                        {m.lastRun.status === 'failed' ? (
                          <div className="max-w-32 truncate text-xs text-destructive xl:max-w-40" title={m.lastRun.error || t.modules.status.failed}>
                            {m.lastRun.error || t.modules.status.failed}
                          </div>
                        ) : (
                          <div className="max-w-32 truncate text-xs text-muted-foreground xl:max-w-40" title={m.lastRun.status === 'skipped' ? t.modules.status.skipped : doneText(m.lastRun, m.type)}>
                            {m.lastRun.status === 'skipped' ? t.modules.status.skipped : doneText(m.lastRun, m.type)}
                          </div>
                        )}
                      </>
                    ) : (
                      <span className="text-muted-foreground">{t.modules.never}</span>
                    )}
                  </td>
                  <td className="px-3 py-2 text-xs">
                    <div className="line-clamp-2 min-w-24" title={nextText(m)}>
                      {nextText(m)}
                    </div>
                  </td>
                  <td className="px-3 py-2">
                    <Link to="/admin/tokens" className="inline-flex items-center gap-1 font-mono text-xs hover:underline" title={t.modules.tokenLink}>
                      <KeyRound className="size-3 shrink-0 text-muted-foreground" />
                      <span className="max-w-32 truncate" title={m.token}>
                        {m.token}
                      </span>
                    </Link>
                    {m.tokenStatus !== 'active' && (
                      <div>
                        <Badge variant="destructive" className="mt-1">
                          {t.modules.tokenState[m.tokenStatus]}
                        </Badge>
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 text-xs">
                    <div className="line-clamp-2">{m.readOnly ? <span className="text-muted-foreground">{t.modules.noCollection}</span> : t.modules.writesTo(collectionTitleOf(meta.collections.find((c) => c.name === m.collection), m.collection ?? ''))}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
