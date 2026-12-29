import { Link, useLocation } from 'react-router'
import { TriangleAlert } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/common'
import { DataTable, Td, Th, Thead, Values } from '@/components/DataTable'
import { HostToolbar, NoHostMatch } from '@/components/infra/HostFilter'
import { HubBanner, InfraFrame, LoadError, RepoLine } from '@/components/infra/InfraFrame'
import { useHostFilter } from '@/hooks/use-host-filter'
import { rowClass, useRowNav } from '@/hooks/use-row-nav'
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
  const rowNav = useRowNav()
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
  const C = t.infra.hosts.columns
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
            <DataTable label={t.infra.tabs.hosts}>
              <Thead>
                <Th>{C.host}</Th>
                <Th from="2xl" className="w-40">{C.groups}</Th>
                <Th from="4xl" className="w-40">{C.features}</Th>
                <Th className="w-28 @2xl:w-32">{C.result}</Th>
                <Th from="2xl" className="w-44">{C.applied}</Th>
                <Th from="4xl" className="w-44">{C.reported}</Th>
              </Thead>
              <tbody>
                {filter.shown.map((h, i) => {
                  const href = `/infra/hosts/${encodeURIComponent(h.name)}`
                  const none = h.managed ? t.infra.hosts.noReport : t.infra.hosts.unmanaged
                  const reported = h.report ? formatDateTime(h.report.receivedAt || h.report.time) : '—'
                  return (
                    <tr key={h.name} {...rowNav(href, i === 0)} className={rowClass}>
                      <Td title={h.name}>
                        <Link to={href} className="font-medium hover:underline">
                          {h.name}
                        </Link>
                      </Td>
                      <Td from="2xl" plain>
                        <Values label={`${h.name}${t.common.colon}${C.groups}`} budget={12} items={h.groups.map((g) => ({ text: g, node: <Badge variant="outline">{g}</Badge> }))} />
                      </Td>
                      <Td from="4xl" plain className="text-xs">
                        <Values label={`${h.name}${t.common.colon}${C.features}`} budget={14} items={h.features.map((x) => ({ text: x, node: x }))} />
                      </Td>
                      {h.report ? (
                        <Td plain title={h.report.message}>
                          <ResultBadge result={h.report.result} />
                          {/* without the commit column, being behind main still shows */}
                          {h.behind && (
                            <span className="shrink-0 @2xl:hidden" title={t.infra.hosts.behind}>
                              <TriangleAlert aria-hidden className="size-4 text-destructive" />
                              <span className="sr-only">{t.infra.hosts.behind}</span>
                            </span>
                          )}
                        </Td>
                      ) : (
                        <Td title={none}>
                          <span className="text-muted-foreground">{none}</span>
                        </Td>
                      )}
                      <Td from="2xl" plain>
                        {h.report ? (
                          <>
                            <span className="font-mono text-xs">{shortHash(h.report.appliedCommit) || '—'}</span>
                            <Badge variant={h.behind ? 'destructive' : 'secondary'}>{h.behind ? t.infra.hosts.behind : t.infra.hosts.onMain}</Badge>
                          </>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </Td>
                      <Td from="4xl" className="text-xs" title={reported}>
                        {reported}
                      </Td>
                    </tr>
                  )
                })}
              </tbody>
            </DataTable>
          )}
        </>
      )}
    </InfraFrame>
  )
}
