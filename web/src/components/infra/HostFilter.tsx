import { useRef } from 'react'
import { Search, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { EmptyState } from '@/components/common'
import { FacetFilter } from '@/components/FacetFilter'
import type { HostFilterState } from '@/hooks/use-host-filter'
import { t } from '@/i18n'
import { groupCounts } from '@/lib/hostFilter'

const SEARCH_ID = 'host-search'

/** Search, groups and status over a long host list; nothing for a short one. */
export function HostToolbar({ filter: f }: { filter: HostFilterState }) {
  const input = useRef<HTMLInputElement>(null)
  if (!f.toolbar) return null
  const groups = groupCounts(f.hosts, f.groups).map(([value, count]) => ({ value, label: value, count }))
  const statuses = [
    { key: '', label: t.infra.hostFilter.status.all, n: f.hosts.length, bad: false },
    ...f.statuses
      .map((s) => ({ ...s, n: f.hosts.filter((h) => s.is(h.name)).length }))
      .filter((s) => !s.optional || s.n > 0 || s.key === f.status),
  ]
  return (
    <div className="mb-3 space-y-2">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-72">
          <Search aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            id={SEARCH_ID}
            ref={input}
            value={f.text}
            onChange={(e) => f.setText(e.target.value)}
            aria-label={t.infra.hostFilter.search}
            placeholder={t.infra.hostFilter.placeholder}
            autoComplete="off"
            spellCheck={false}
            className="h-8 px-8"
          />
          {f.text && (
            <Button
              size="icon-xs"
              variant="ghost"
              aria-label={t.infra.hostFilter.clearSearch}
              className="absolute top-1 right-1"
              onClick={() => {
                // the button goes away with the text
                input.current?.focus()
                f.setText('')
              }}
            >
              <X />
            </Button>
          )}
        </div>
        {groups.length > 0 && <FacetFilter label={t.infra.hostFilter.groups} options={groups} selected={f.groups} onChange={f.setGroups} />}
        <div role="group" aria-label={t.infra.hostFilter.byStatus} className="flex flex-wrap gap-1">
          {statuses.map((s) => (
            <Button
              key={s.key}
              size="sm"
              variant={f.status === s.key ? 'secondary' : 'ghost'}
              aria-pressed={f.status === s.key}
              className={`${f.status === s.key ? 'border-primary/50' : ''} ${s.bad && s.n > 0 ? 'text-destructive hover:text-destructive' : ''}`}
              onClick={() => f.setStatus(s.key)}
            >
              {s.label}
              <span className="tabular-nums opacity-70">{s.n}</span>
            </Button>
          ))}
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-x-3 text-xs text-muted-foreground">
        <p role="status">{f.shown.length < f.hosts.length && t.infra.hostFilter.shown(f.shown.length, f.hosts.length)}</p>
        {f.active && f.shown.length > 0 && <ClearFilters filter={f} />}
      </div>
    </div>
  )
}

function ClearFilters({ filter }: { filter: HostFilterState }) {
  return (
    <Button
      size="xs"
      variant="link"
      className="px-0"
      onClick={() => {
        // the button goes away with the filters
        document.getElementById(SEARCH_ID)?.focus()
        filter.clear()
      }}
    >
      {t.infra.hostFilter.clear}
    </Button>
  )
}

/** In the place of a list whose filter leaves nothing. */
export function NoHostMatch({ filter }: { filter: HostFilterState }) {
  return <EmptyState title={t.infra.hostFilter.empty} action={<ClearFilters filter={filter} />} />
}
