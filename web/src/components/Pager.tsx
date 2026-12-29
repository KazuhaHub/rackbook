import { ChevronLeft, ChevronRight } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { NativeSelect } from '@/components/ui/native-select'
import { t } from '@/i18n'
import { PAGE_SIZES, type Page } from '@/lib/tableView'

/** The rows-per-page choice of a table. */
export function PageSizeSelect({ size, onSize }: { size: number; onSize: (n: number) => void }) {
  return (
    <label className="flex items-center gap-1.5 text-xs whitespace-nowrap text-muted-foreground">
      {t.show.perPage}
      <NativeSelect value={size} onChange={(e) => onSize(Number(e.target.value))} className="h-8 w-20 text-sm">
        {PAGE_SIZES.map((n) => (
          <option key={n} value={n}>
            {n === 0 ? t.show.pageAll : n}
          </option>
        ))}
      </NativeSelect>
    </label>
  )
}

// aria-disabled, not disabled: the button that was pressed to reach the first or last page keeps the focus
const END = 'aria-disabled:cursor-default aria-disabled:opacity-50'

/** Under a table: which rows are shown, and the previous and next page. `total` counts the rows before the search. */
export function Pager({ view, total, onPage, children }: { view: Page<unknown>; total: number; onPage: (page: number) => void; children?: React.ReactNode }) {
  return (
    <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground tabular-nums">
      <span>{t.show.pageRange(view.from, view.to, view.total, total)}</span>
      <span className="flex flex-wrap items-center gap-3">
        {children}
        {view.pages > 1 && (
          <span className="flex items-center gap-1">
            <Button variant="outline" size="icon-sm" className={END} aria-label={t.show.prevPage} aria-disabled={view.page <= 1} onClick={() => view.page > 1 && onPage(view.page - 1)}>
              <ChevronLeft />
            </Button>
            <span className="px-1">
              {view.page} / {view.pages}
            </span>
            <Button variant="outline" size="icon-sm" className={END} aria-label={t.show.nextPage} aria-disabled={view.page >= view.pages} onClick={() => view.page < view.pages && onPage(view.page + 1)}>
              <ChevronRight />
            </Button>
          </span>
        )}
      </span>
    </div>
  )
}
