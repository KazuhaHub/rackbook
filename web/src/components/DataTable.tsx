// Tables of the console: every row of a table is one line and equally high; see "Tables" in docs/design.md.
import { Fragment, useState, type MouseEvent, type ReactNode } from 'react'
import { ChevronDown, ChevronUp } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { OWN_CLICK } from '@/hooks/use-row-nav'
import { t } from '@/i18n'
import { HEAD_ROW } from '@/lib/rowClasses'
import { fitCount } from '@/lib/tableView'
import { cn } from '@/lib/utils'

export { HEAD_ROW, ROW, ROW_DENSE } from '@/lib/rowClasses'

/** The width of the table's box below which a column is taken away: lg 512 px, 2xl 672 px, 4xl 896 px, 5xl 1024 px. */
type From = 'lg' | '2xl' | '4xl' | '5xl'

// The cell stays, without width: in a fixed table the panel's colSpan has to match. Written out so that Tailwind finds them.
const FROM: Record<From, string> = {
  lg: '@max-lg:w-0 @max-lg:overflow-hidden @max-lg:p-0 @max-lg:[&>*]:hidden',
  '2xl': '@max-2xl:w-0 @max-2xl:overflow-hidden @max-2xl:p-0 @max-2xl:[&>*]:hidden',
  '4xl': '@max-4xl:w-0 @max-4xl:overflow-hidden @max-4xl:p-0 @max-4xl:[&>*]:hidden',
  '5xl': '@max-5xl:w-0 @max-5xl:overflow-hidden @max-5xl:p-0 @max-5xl:[&>*]:hidden',
}

export function DataTable({ label, children, className, boxClassName }: { label: string; children: ReactNode; className?: string; boxClassName?: string }) {
  return (
    <div className={cn('@container overflow-x-auto rounded-xl border bg-card shadow-xs', boxClassName)}>
      <table aria-label={label} className={cn('w-full table-fixed border-collapse text-sm', className)}>
        {children}
      </table>
    </div>
  )
}

export function Thead({ children }: { children: ReactNode }) {
  return (
    <thead className="bg-muted/60">
      <tr className={HEAD_ROW}>{children}</tr>
    </thead>
  )
}

/** A column head; its width (w-40 …) comes in className, the one column without a width takes the rest. */
export function Th({ from, className, children, srOnly }: { from?: From; className?: string; children?: ReactNode; srOnly?: boolean }) {
  return (
    <th scope="col" className={cn('h-10 truncate px-3 font-semibold', className, from && FROM[from])}>
      <span className={srOnly ? 'sr-only' : undefined} title={typeof children === 'string' && !srOnly ? children : undefined}>
        {children}
      </span>
    </th>
  )
}

/**
 * A cell of one line: text is cut off and given as a title. `plain` is for cells with buttons, checkboxes or Values,
 * whose focus rings a truncating box would clip.
 */
export function Td({ from, className, title, plain, children }: { from?: From; className?: string; title?: string; plain?: boolean; children?: ReactNode }) {
  return (
    <td className={cn('px-3', className, from && FROM[from])}>
      <div className={plain ? 'flex min-w-0 items-center gap-1.5' : 'truncate'} title={title ?? (typeof children === 'string' ? children : undefined)}>
        {children}
      </div>
    </td>
  )
}

/** Which rows have their panel open, by id. */
export function useOpenRows() {
  const [rows, setRows] = useState<ReadonlySet<string>>(() => new Set())
  const set = (id: string, open: boolean | 'toggle') =>
    setRows((was) => {
      const want = open === 'toggle' ? !was.has(id) : open
      if (want === was.has(id)) return was
      const next = new Set(was)
      if (want) next.add(id)
      else next.delete(id)
      return next
    })
  return {
    isOpen: (id: string) => rows.has(id),
    toggle: (id: string) => set(id, 'toggle'),
    open: (id: string) => set(id, true),
    close: (id: string) => set(id, false),
  }
}

export function DetailsTh() {
  return (
    <Th className="w-12 px-1.5 @2xl:w-24" srOnly>
      {t.table.details}
    </Th>
  )
}

/** The button that opens a row's panel; `name` tells the rows' buttons apart for a screen reader. */
export function DetailsTd({ open, panel, name, onToggle, size = 'sm' }: { open: boolean; panel: string; name: string; onToggle: () => void; size?: 'sm' | 'xs' }) {
  return (
    <td className="px-1.5">
      <div className="flex justify-end">
        <Button type="button" size={size} variant="ghost" className="px-2" aria-expanded={open} aria-controls={panel} aria-label={`${t.table.details}${t.common.colon}${name}`} onClick={onToggle}>
          <span className="hidden @2xl:inline">{t.table.details}</span>
          {open ? <ChevronUp aria-hidden /> : <ChevronDown aria-hidden />}
        </Button>
      </div>
    </td>
  )
}

/** The panel under a row: everything the row cannot hold. Its content is only made while it is open. */
export function PanelRow({ id, open, colSpan, children }: { id: string; open: boolean; colSpan: number; children: ReactNode }) {
  return (
    <tr id={id} hidden={!open} data-row-panel>
      <td colSpan={colSpan} className="border-t bg-muted/30 p-0">
        {open && <div className="space-y-3 p-3 text-xs whitespace-normal">{children}</div>}
      </td>
    </tr>
  )
}

/** Props for a <tr> that opens its panel on a click; links, controls, selected text and popovers keep their own. */
export function rowToggle(onToggle: () => void) {
  return {
    onClick(e: MouseEvent<HTMLElement>) {
      // a click in a popover rendered in a portal bubbles through React but is not in the row
      if (e.defaultPrevented || e.button !== 0 || !e.currentTarget.contains(e.target as Node)) return
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return
      if ((e.target as HTMLElement).closest(OWN_CLICK)) return
      const sel = window.getSelection()
      if (sel && !sel.isCollapsed && sel.anchorNode && e.currentTarget.contains(sel.anchorNode)) return
      onToggle()
    },
  }
}

/** The fields of a panel; a value that is missing shows as a dash. */
export function Facts({ items }: { items: [label: string, value: ReactNode][] }) {
  return (
    <dl className="grid gap-x-3 gap-y-0.5 @md:grid-cols-[8rem_minmax(0,1fr)]">
      {items.map(([label, value]) => (
        <Fragment key={label}>
          <dt className="mt-1.5 text-muted-foreground first:mt-0 @md:mt-0">{label}</dt>
          <dd className="min-w-0 break-words">{value === undefined || value === null || value === '' ? '—' : value}</dd>
        </Fragment>
      ))}
    </dl>
  )
}

/**
 * Several values on one line: the first that fit the budget (in characters), then "+N", which opens a popover with all
 * of them. `inButton` is for use inside another button, where "+N" is only text and that button leads to the values.
 */
export function Values({ items, budget = 24, inButton, label }: { items: { text: string; node: ReactNode }[]; budget?: number; inButton?: boolean; label: string }) {
  if (!items.length) return <span className="text-muted-foreground">—</span>
  const fit = fitCount(
    items.map((i) => i.text),
    budget,
  )
  const rest = items.length - fit
  return (
    <span className="inline-flex max-w-full items-center gap-1 whitespace-nowrap" title={inButton ? items.map((i) => i.text).join(t.common.listSep) : undefined}>
      {items.slice(0, fit).map((item, i) => (
        <span key={i} className="max-w-44 min-w-0 truncate" title={inButton ? undefined : item.text}>
          {item.node}
        </span>
      ))}
      {rest > 0 &&
        (inButton ? (
          <span className="shrink-0 text-xs text-muted-foreground">{t.table.more(rest)}</span>
        ) : (
          <Popover>
            <PopoverTrigger
              aria-label={t.table.showAll(label, items.length)}
              className="h-5 shrink-0 cursor-pointer rounded-full border bg-background px-1.5 text-xs text-muted-foreground hover:bg-muted focus-visible:outline-2 focus-visible:outline-ring"
            >
              {t.table.more(rest)}
            </PopoverTrigger>
            <PopoverContent>
              <div className="flex max-h-64 flex-wrap items-center gap-1 overflow-auto">
                {items.map((item, i) => (
                  <span key={i} className="max-w-full break-words">
                    {item.node}
                  </span>
                ))}
              </div>
            </PopoverContent>
          </Popover>
        ))}
    </span>
  )
}
