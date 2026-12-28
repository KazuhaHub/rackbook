import { useId, useState } from 'react'
import { ChevronRight } from 'lucide-react'
import { Card, CardContent, CardHeader } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { RecordHistory } from '@/components/RecordHistory'
import { t } from '@/i18n'
import { useVersions } from '@/lib/history'
import { relativeTime } from '@/lib/ledger'
import { cn } from '@/lib/utils'
import type { Collection } from '@/lib/types'

/**
 * A record's history, folded until asked for. The timeline is only rendered while open, so its search through
 * older commits does not run while folded; the summary comes from the first page, which the timeline shares.
 */
export function HistoryCard(props: { col: Collection; id: string; hash: string; editable: boolean; onRestored: () => void }) {
  const [open, setOpen] = useState(false)
  const bodyId = useId()
  const q = useVersions(props.col.name, props.id)
  const versions = q.data?.pages.flatMap((p) => p.versions) ?? []
  const summary = versions.length ? `${t.show.historyCount(versions.length, q.hasNextPage)} · ${t.show.historyLatest(relativeTime(versions[0].time))}` : null

  return (
    <Card>
      <CardHeader>
        <h2 className="font-heading text-base leading-snug font-semibold">
          <button type="button" className="flex w-full items-center gap-1.5 rounded-sm text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/50" aria-expanded={open} aria-controls={bodyId} onClick={() => setOpen(!open)}>
            <ChevronRight aria-hidden className={cn('size-4 shrink-0 transition-transform', open && 'rotate-90')} />
            {t.show.historyRecord}
          </button>
        </h2>
        {!open && (q.isPending ? <Skeleton className="h-4 w-40" /> : !q.isError && summary && <p className="text-xs text-muted-foreground">{summary}</p>)}
      </CardHeader>
      <CardContent id={bodyId} hidden={!open}>
        {open && <RecordHistory {...props} />}
      </CardContent>
    </Card>
  )
}
