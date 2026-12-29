import { Link, useSearchParams } from 'react-router'
import { CalendarClock, CheckCircle2, CircleAlert } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { NativeSelect } from '@/components/ui/native-select'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState, NotFound, PageHeader } from '@/components/common'
import { DataTable, Td, Th, Thead } from '@/components/DataTable'
import { t } from '@/i18n'
import { errorMessage } from '@/lib/api'
import { rowClass, useRowNav } from '@/hooks/use-row-nav'
import { useExpiring } from '@/lib/hooks'
import { hasExpiry, recordHref, sourceLabel } from '@/lib/ledger'
import { collectionTitle } from '@/lib/labels'
import { TbdText } from '@/components/CellValue'
import { isTbd } from '@/lib/display'
import type { ExpiringItem } from '@/lib/types'
import { cn } from '@/lib/utils'
import { useMeta } from '@/providers/meta'
import { displayId } from '@/lib/recordId'

const WINDOWS = [30, 60, 90, 365]

export function daysLeftText(item: ExpiringItem): string {
  if (item.daysLeft === null) return t.expiring.unknownDate
  if (item.daysLeft < 0) return t.expiring.expiredDays(-item.daysLeft)
  if (item.daysLeft === 0) return t.expiring.today
  return t.expiring.leftDays(item.daysLeft)
}

function Section({
  title,
  hint,
  empty,
  items,
  tone,
}: {
  title: string
  hint?: string
  empty: string
  items: ExpiringItem[]
  tone: 'bad' | 'warn' | 'muted'
}) {
  const { byName } = useMeta()
  const rowNav = useRowNav()
  return (
    <section className="mb-8">
      <div className="mb-3 flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h2 className="text-base font-semibold">{title}</h2>
        <span className="text-xs text-muted-foreground tabular-nums">{items.length}</span>
        {hint && <span className="text-xs text-muted-foreground">{hint}</span>}
      </div>
      {items.length === 0 ? (
        <div className="flex items-center gap-2 rounded-xl border bg-card px-4 py-5 text-sm text-muted-foreground shadow-xs">
          <CheckCircle2 className="size-4 text-success" />
          {empty}
        </div>
      ) : (
        <DataTable label={title}>
          <Thead>
            <Th>{t.expiring.record}</Th>
            <Th from="2xl" className="w-40">
              {t.expiring.collection}
            </Th>
            <Th from="lg" className="w-28">
              {t.expiring.expires}
            </Th>
            <Th className="w-44 @lg:w-40">{t.expiring.daysLeft}</Th>
            <Th from="2xl" className="w-32">
              {t.expiring.source}
            </Th>
          </Thead>
          <tbody>
            {items.map((it, i) => {
              const col = byName.get(it.collection)
              const href = recordHref(it.collection, it.id)
              const label = it.label || displayId(it.id)
              const colName = col ? collectionTitle(col) : it.collection
              const source = sourceLabel(it.source)
              return (
                <tr key={`${it.collection}/${it.id}`} className={cn(rowClass, tone === 'bad' ? 'hover:bg-destructive/5' : 'hover:bg-muted/50')} {...rowNav(href, i === 0)}>
                  <Td plain>
                    <Link to={href} title={label} className="min-w-0 truncate font-mono text-[0.8125rem] text-sky-700 underline decoration-sky-700/30 underline-offset-4 dark:text-sky-300">
                      {label}
                    </Link>
                  </Td>
                  <Td from="2xl" plain>
                    <span className="min-w-0 truncate" title={colName}>
                      {col ? (
                        <Link to={`/c/${encodeURIComponent(col.name)}`} className="hover:underline">
                          {colName}
                        </Link>
                      ) : (
                        colName
                      )}
                    </span>
                  </Td>
                  <Td from="lg" className="tabular-nums">
                    {isTbd(it.expires) ? <TbdText /> : it.expires || '—'}
                  </Td>
                  <Td className={cn('tabular-nums', tone === 'bad' && 'font-medium text-destructive', tone === 'warn' && 'font-medium', tone === 'muted' && 'text-muted-foreground')}>
                    {daysLeftText(it)}
                  </Td>
                  <Td from="2xl" plain>
                    <Badge variant="outline" className="max-w-full shrink" title={source}>
                      <span className="truncate">{source}</span>
                    </Badge>
                  </Td>
                </tr>
              )
            })}
          </tbody>
        </DataTable>
      )}
    </section>
  )
}

export default function Expiring() {
  const { meta } = useMeta()
  const [sp, setSp] = useSearchParams()
  const asked = Number(sp.get('days'))
  const days = WINDOWS.includes(asked) ? asked : 30
  const enabled = hasExpiry(meta)
  const { data, isPending, isError, error } = useExpiring(days, true, enabled)
  if (!enabled) return <NotFound />

  const items = data?.items ?? []
  const expired = items.filter((i) => i.status === 'expired')
  const expiring = items.filter((i) => i.status === 'expiring')
  const unknown = items.filter((i) => i.status === 'unknown')

  return (
    <div>
      <PageHeader
        icon={<CalendarClock />}
        title={t.expiring.title}
        description={data ? `${t.expiring.description} ${t.expiring.asOf(data.today)}` : t.expiring.description}
        actions={
          <label className="flex items-center gap-2 text-sm text-muted-foreground">
            <span className="whitespace-nowrap">{t.expiring.window}</span>
            <NativeSelect
              className="w-44"
              value={days}
              onChange={(e) => {
                const next = new URLSearchParams(sp)
                if (Number(e.target.value) === 30) next.delete('days')
                else next.set('days', e.target.value)
                setSp(next, { replace: true })
              }}
            >
              {WINDOWS.map((w) => (
                <option key={w} value={w}>
                  {t.expiring.windowOption(w)}
                </option>
              ))}
            </NativeSelect>
          </label>
        }
      />
      {isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : isError ? (
        <EmptyState icon={<CircleAlert className="size-8" />} title={t.errors.generic} body={errorMessage(error)} />
      ) : (
        <>
          <Section title={t.expiring.expiredTitle} empty={t.expiring.expiredEmpty} items={expired} tone="bad" />
          <Section title={t.expiring.expiringTitle(days)} empty={t.expiring.expiringEmpty(days)} items={expiring} tone="warn" />
          <Section
            title={t.expiring.unknownTitle}
            hint={t.expiring.unknownHint}
            empty={t.expiring.unknownEmpty}
            items={unknown}
            tone="muted"
          />
        </>
      )}
    </div>
  )
}
