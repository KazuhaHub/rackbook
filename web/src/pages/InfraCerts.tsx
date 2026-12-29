import { Fragment } from 'react'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/common'
import { DataTable, DetailsTd, DetailsTh, Facts, PanelRow, ROW, Td, Th, Thead, rowToggle, useOpenRows } from '@/components/DataTable'
import { HubBanner, InfraFrame, LoadError } from '@/components/infra/InfraFrame'
import { t } from '@/i18n'
import { formatDate, formatDateTime } from '@/i18n/format'
import { useInfraCerts } from '@/lib/infra'
import { cn } from '@/lib/utils'
import { useMeta } from '@/providers/meta'

export default function InfraCerts() {
  const { meta } = useMeta()
  const q = useInfraCerts(!!meta.user?.canInfra)
  const rows = useOpenRows()
  const C = t.infra.certs.columns
  return (
    <InfraFrame page="certs">
      <HubBanner hub={q.data?.hub} />
      {q.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : q.isError ? (
        <LoadError error={q.error} />
      ) : q.data.certs.length === 0 ? (
        <EmptyState title={t.infra.certs.empty} />
      ) : (
        <DataTable label={t.infra.tabs.certs}>
          <Thead>
            <Th>{C.name}</Th>
            <Th from="2xl" className="w-40">{C.owner}</Th>
            <Th from="lg" className="w-28">{C.notAfter}</Th>
            <Th className="w-24">{C.state}</Th>
            <DetailsTh />
          </Thead>
          <tbody>
            {q.data.certs.map((c) => {
              const open = rows.isOpen(c.name)
              const panel = `hub-cert-${encodeURIComponent(c.name)}`
              const toggle = () => rows.toggle(c.name)
              const state = <Badge variant={c.failing ? 'destructive' : 'secondary'}>{c.failing ? t.infra.certs.failing : t.infra.certs.ok}</Badge>
              const expires = c.notAfter ? formatDateTime(c.notAfter) : '—'
              return (
                <Fragment key={c.name}>
                  <tr {...rowToggle(toggle)} className={cn(ROW, 'cursor-pointer hover:bg-muted/50')}>
                    <Td className="font-mono text-xs" title={c.name}>
                      {c.name}
                    </Td>
                    <Td from="2xl" title={c.owner}>
                      {c.owner}
                    </Td>
                    <Td from="lg" title={expires}>
                      {c.notAfter ? formatDate(c.notAfter) : '—'}
                    </Td>
                    <Td plain title={c.failing ? c.lastError : undefined}>
                      {state}
                    </Td>
                    <DetailsTd open={open} panel={panel} name={c.name} onToggle={toggle} />
                  </tr>
                  <PanelRow id={panel} open={open} colSpan={5}>
                    <Facts
                      items={[
                        [C.name, <span className="font-mono break-all">{c.name}</span>],
                        [C.owner, c.owner],
                        [C.notAfter, expires],
                        [C.state, state],
                        [C.lastError, c.lastError ? <span className="break-words text-destructive">{c.lastError}</span> : null],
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
