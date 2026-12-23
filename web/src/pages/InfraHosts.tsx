import { Link, useLocation } from 'react-router'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/common'
import { HostToolbar, NoHostMatch } from '@/components/infra/HostFilter'
import { HubBanner, InfraFrame, LoadError, RepoLine } from '@/components/infra/InfraFrame'
import { useHostFilter } from '@/hooks/use-host-filter'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import { isBadResult } from '@/lib/applyState'
import { hostCondition } from '@/lib/attention'
import { askedChoice } from '@/lib/hostFilter'
import { shortHash, useInfraHosts } from '@/lib/infra'
import { useMeta } from '@/providers/meta'

export function ResultBadge({ result }: { result: string }) {
  const bad = isBadResult(result)
  return <Badge variant={bad ? 'destructive' : 'secondary'}>{t.infra.result[result] ?? result}</Badge>
}

export default function InfraHosts() {
  const { meta } = useMeta()
  const q = useInfraHosts(!!meta.user?.canInfra)
  const byName = new Map(q.data?.hosts.map((h) => [h.name, h]))
  const condition = (name: string) => {
    const h = byName.get(name)
    return h && hostCondition(h, q.data?.hub.time)
  }
  const { search, key } = useLocation()
  const filter = useHostFilter(q.data?.hosts ?? [], [
    { key: 'failed', label: t.infra.hostFilter.status.failed, optional: true, bad: true, is: (h) => isBadResult(byName.get(h)?.report?.result ?? '') },
    { key: 'behind', label: t.infra.hostFilter.status.behind, optional: true, is: (h) => condition(h) === 'behind' },
    { key: 'noReport', label: t.infra.hostFilter.status.noReport, optional: true, is: (h) => condition(h) === 'noReport' },
  ], { at: search ? key : '', choice: askedChoice(search) })
  return (
    <InfraFrame page="hosts">
      <HubBanner hub={q.data?.hub} />
      <RepoLine repo={q.data?.repo} />
      {q.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : q.isError ? (
        <LoadError error={q.error} />
      ) : q.data.hosts.length === 0 ? (
        <EmptyState title={t.infra.hosts.empty} />
      ) : (
        <>
          <HostToolbar filter={filter} />
          {filter.shown.length === 0 ? (
            <NoHostMatch filter={filter} />
          ) : (
            <div className="overflow-x-auto rounded-xl border bg-card shadow-xs">
              <table className="w-full border-collapse text-sm">
                <thead className="bg-muted/60">
                  <tr className="border-b text-left text-xs text-muted-foreground">
                    {[t.infra.hosts.columns.host, t.infra.hosts.columns.groups, t.infra.hosts.columns.features, t.infra.hosts.columns.result, t.infra.hosts.columns.applied, t.infra.hosts.columns.reported].map((h) => (
                      <th key={h} className="h-10 px-4 font-semibold tracking-wide whitespace-nowrap">
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {filter.shown.map((h) => (
                    <tr key={h.name} className="border-b align-top last:border-0 hover:bg-brand/[0.07]">
                      <td className="px-4 py-2.5">
                        <Link to={`/infra/hosts/${encodeURIComponent(h.name)}`} className="font-medium hover:underline">
                          {h.name}
                        </Link>
                        {!h.hasVars && <div className="text-xs text-muted-foreground">{t.infra.hosts.noVars}</div>}
                      </td>
                      <td className="px-4 py-2.5">
                        <div className="flex flex-wrap gap-1">
                          {h.groups.map((g) => (
                            <Badge key={g} variant="outline">
                              {g}
                            </Badge>
                          ))}
                        </div>
                      </td>
                      <td className="px-4 py-2.5 text-xs">{h.features.length ? h.features.join(', ') : <span className="text-muted-foreground">—</span>}</td>
                      <td className="px-4 py-2.5">
                        {h.report ? (
                          <>
                            <ResultBadge result={h.report.result} />
                            {h.report.message && <div className="mt-1 max-w-64 text-xs break-words text-muted-foreground">{h.report.message}</div>}
                          </>
                        ) : (
                          <span className="text-muted-foreground">{h.managed ? t.infra.hosts.noReport : t.infra.hosts.unmanaged}</span>
                        )}
                      </td>
                      <td className="px-4 py-2.5">
                        {h.report ? (
                          <>
                            <span className="font-mono text-xs">{shortHash(h.report.appliedCommit) || '—'}</span>
                            <div>
                              <Badge variant={h.behind ? 'destructive' : 'secondary'}>{h.behind ? t.infra.hosts.behind : t.infra.hosts.onMain}</Badge>
                            </div>
                          </>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </td>
                      <td className="px-4 py-2.5 text-xs whitespace-nowrap">{h.report ? formatDateTime(h.report.receivedAt || h.report.time) : '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </InfraFrame>
  )
}
