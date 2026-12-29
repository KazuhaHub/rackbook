import { Fragment } from 'react'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/common'
import { DataTable, DetailsTd, DetailsTh, Facts, PanelRow, ROW, Td, Th, Thead, rowToggle, useOpenRows } from '@/components/DataTable'
import { HubBanner, InfraFrame, LoadError } from '@/components/infra/InfraFrame'
import { t } from '@/i18n'
import { formatNumber } from '@/i18n/format'
import { useInfraIPLists } from '@/lib/infra'
import { cn } from '@/lib/utils'
import { useMeta } from '@/providers/meta'

export default function InfraIPLists() {
  const { meta } = useMeta()
  const q = useInfraIPLists(!!meta.user?.canInfra)
  const rows = useOpenRows()
  const C = t.infra.iplists.columns
  return (
    <InfraFrame page="iplists">
      <HubBanner hub={q.data?.hub} />
      {q.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : q.isError ? (
        <LoadError error={q.error} />
      ) : q.data.lists.length === 0 ? (
        <EmptyState title={t.infra.iplists.empty} />
      ) : (
        <DataTable label={t.infra.tabs.iplists}>
          <Thead>
            <Th>{C.name}</Th>
            <Th from="2xl" className="w-32">{C.version}</Th>
            <Th from="lg" className="w-24">{C.entries}</Th>
            <Th className="w-28">{C.warnings}</Th>
            <DetailsTh />
          </Thead>
          <tbody>
            {q.data.lists.map((l) => {
              const open = rows.isOpen(l.name)
              const panel = `iplist-${encodeURIComponent(l.name)}`
              const toggle = () => rows.toggle(l.name)
              const warnings = l.warnings.length ? t.infra.iplists.warningCount(l.warnings.length) : t.infra.iplists.none
              return (
                <Fragment key={l.name}>
                  <tr {...rowToggle(toggle)} className={cn(ROW, 'cursor-pointer hover:bg-muted/50')}>
                    <Td className="font-medium" title={l.name}>
                      {l.name}
                    </Td>
                    <Td from="2xl" className="font-mono text-xs" title={l.version}>
                      {l.version ?? '—'}
                    </Td>
                    <Td from="lg" className="tabular-nums">
                      {formatNumber(l.entries)}
                    </Td>
                    <Td className={cn('text-xs', l.warnings.length ? 'text-destructive' : 'text-muted-foreground')} title={warnings}>
                      {warnings}
                    </Td>
                    <DetailsTd open={open} panel={panel} name={l.name} onToggle={toggle} />
                  </tr>
                  <PanelRow id={panel} open={open} colSpan={5}>
                    <Facts
                      items={[
                        [C.name, <span className="break-all">{l.name}</span>],
                        [C.version, l.version ? <span className="font-mono break-all">{l.version}</span> : null],
                        [C.entries, formatNumber(l.entries)],
                        [
                          C.warnings,
                          l.warnings.length ? (
                            <ul className="list-disc space-y-0.5 pl-4 text-destructive">
                              {l.warnings.map((w, i) => (
                                <li key={i} className="break-words">
                                  {w}
                                </li>
                              ))}
                            </ul>
                          ) : (
                            t.infra.iplists.none
                          ),
                        ],
                      ]}
                    />
                  </PanelRow>
                </Fragment>
              )
            })}
          </tbody>
        </DataTable>
      )}
    </InfraFrame>
  )
}
