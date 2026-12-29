import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { Badge } from '@/components/ui/badge'
import { Values } from '@/components/DataTable'
import { t } from '@/i18n'
import { countryName, flagEmoji, subdivisionCountry } from '@/lib/countryDisplay'
import { displayText, isTbd } from '@/lib/display'
import { enumColorClass } from '@/lib/enumColors'
import { enumValues, itemEnum } from '@/lib/fieldKind'
import { enumOption } from '@/lib/labels'
import { looksMono, recordHref, str } from '@/lib/ledger'
import { formatItem, formatPlain, objectItems, type Prop } from '@/lib/objectItems'
import type { RefLookup } from '@/lib/hooks'
import { cn } from '@/lib/utils'
import { EnumIcon } from './EnumIcon'

export function BoolBadge({ value }: { value: boolean }) {
  return value ? (
    <Badge className="bg-success/15 text-success dark:bg-success/20">{t.common.yes}</Badge>
  ) : (
    <Badge variant="outline" className="text-muted-foreground">
      {t.common.no}
    </Badge>
  )
}

/** The placeholder for an unknown value: a word in the viewer's language, muted; the stored value is `tbd`. */
export function TbdText() {
  return (
    <span className="text-muted-foreground italic" title="tbd">
      {t.placeholder.tbd}
    </span>
  )
}

// A badge of a list cell is cut off at the cell's width, and wraps in the popover that lists all values.
const cutBadge =
  'max-w-full in-data-[slot=popover-content]:h-auto in-data-[slot=popover-content]:min-h-5 in-data-[slot=popover-content]:shrink in-data-[slot=popover-content]:whitespace-normal'
const cutText = 'truncate in-data-[slot=popover-content]:break-all in-data-[slot=popover-content]:whitespace-normal'

/**
 * An enum value: its label in the current language with its icon and colour; the icon is decoration, the text carries
 * the meaning. `cut` is for table cells, where a label that does not fit is cut off.
 */
export function EnumBadge({ schema, value, cut, className }: { schema: Prop; value: string; cut?: boolean; className?: string }) {
  const o = enumOption(schema, value)
  const full = o.label === o.value ? o.label : `${o.label} (${o.value})`
  return (
    <Badge variant="secondary" className={cn('font-normal', o.color && enumColorClass[o.color], cut && cutBadge, className)} title={o.label === o.value ? undefined : o.value}>
      <EnumIcon name={o.icon} />
      {cut ? (
        <span className={cutText} title={full}>
          {o.label}
        </span>
      ) : (
        o.label
      )}
    </Badge>
  )
}

function CountryText({ code }: { code: string }) {
  return (
    <span title={code}>
      <span aria-hidden>{flagEmoji(code)}</span> {countryName(code)}
    </span>
  )
}

function SubdivisionText({ code }: { code: string }) {
  const country = subdivisionCountry(code)
  return (
    <span className="font-mono text-[0.8125rem]" title={country ? countryName(country) : undefined}>
      {country && <span aria-hidden>{flagEmoji(country)} </span>}
      {code}
    </span>
  )
}

/** A scalar string with a known meaning (country, subdivision, placeholder); null when it is plain text. */
function formatted(schema: Prop | undefined, s: string) {
  if (isTbd(s)) return <TbdText />
  const f = schema?.format ?? (schema?.items as Prop | undefined)?.format
  if (f === 'country' && /^[A-Z]{2}$/.test(s)) return <CountryText code={s} />
  if (f === 'subdivision' && /^[A-Z]{2}-/.test(s)) return <SubdivisionText code={s} />
  return null
}

/** The text a plain list value is shown as; what the row's character budget is counted with. */
function shownText(schema: Prop | undefined, v: string | number) {
  const s = String(v)
  if (typeof v !== 'string') return s
  if (schema && itemEnum(schema)?.includes(s)) return enumOption(schema, s).label
  if (isTbd(s)) return t.placeholder.tbd
  const f = schema?.format ?? (schema?.items as Prop | undefined)?.format
  return f === 'country' && /^[A-Z]{2}$/.test(s) ? `${flagEmoji(s)} ${countryName(s)}` : s
}

/**
 * Renders one field value. `lookup` is given for reference fields; `variant` is
 * "cell" (table: one line, what does not fit is cut off or behind "+N") or "detail" (everything).
 */
export function CellValue({
  value,
  lookup,
  variant = 'cell',
  schema,
  inButton,
  inList,
  label,
}: {
  value: unknown
  lookup?: RefLookup
  /** the property's schema, to format arrays of objects */
  schema?: Prop
  variant?: 'cell' | 'detail'
  /** the cell is inside a button: "+N" of a list is text, not a second button */
  inButton?: boolean
  /** one value of a list, which cuts it off itself */
  inList?: boolean
  /** the field's title, to name the "+N" button of a list */
  label?: string
}) {
  if (value === undefined || value === null || value === '') return <span className="text-muted-foreground/60">—</span>
  if (typeof value === 'boolean') return <BoolBadge value={value} />
  const cell = variant === 'cell'
  const capped = cell && !inList
  if (Array.isArray(value)) {
    const list = (items: { text: string; node: ReactNode }[]) =>
      cell ? (
        <Values items={items} inButton={inButton} label={label ?? items.map((i) => i.text).join(t.common.listSep)} />
      ) : (
        <span className="inline-flex flex-wrap gap-1">{items.map((i) => i.node)}</span>
      )
    // items that are flat objects ({protocol, port}): one badge each, "TCP 443", a note as tooltip
    if (!lookup && value.length && value.every((v) => v && typeof v === 'object' && !Array.isArray(v))) {
      const spec = schema ? objectItems(schema) : undefined
      return list(
        value.map((v, i) => {
          const f = spec ? formatItem(v, spec, (s, x) => displayText(s, x)) : { text: formatPlain(v), title: undefined }
          return {
            text: f.text,
            node: (
              <Badge key={i} variant="secondary" className={cn('font-mono font-normal', cell && cutBadge)} title={cell && f.title ? `${f.text} · ${f.title}` : f.title}>
                {cell ? <span className={cutText}>{f.text}</span> : f.text}
              </Badge>
            ),
          }
        }),
      )
    }
    // a list of plain values (tags) reads best as small badges
    if (!lookup && value.every((v) => typeof v === 'string' || typeof v === 'number')) {
      const listed = schema ? itemEnum(schema) : undefined
      return list(
        value.map((v, i) => {
          const inner = (typeof v === 'string' && formatted(schema, v)) || String(v)
          return {
            text: shownText(schema, v),
            node:
              schema && listed?.includes(String(v)) ? (
                <EnumBadge key={i} schema={schema} value={String(v)} cut={cell} />
              ) : (
                <Badge key={i} variant="secondary" className={cn('font-normal', cell && cutBadge)}>
                  {cell ? <span className={cutText}>{inner}</span> : inner}
                </Badge>
              ),
          }
        }),
      )
    }
    return list(value.map((v, i) => ({ text: str(v), node: <CellValue key={i} value={v} lookup={lookup} variant={variant} inList /> })))
  }
  const s = str(value)
  if (!lookup && typeof value === 'string') {
    if (schema && enumValues(schema)?.includes(s)) return <EnumBadge schema={schema} value={s} cut={cell} className={cell ? 'max-w-72' : undefined} />
    const f = formatted(schema, s)
    if (f) return f
  }
  if (lookup) {
    if (lookup.allow.includes(s) && !lookup.map.has(s)) {
      if (!cell) return <Badge variant="secondary" className="font-mono">{s}</Badge>
      return (
        <Badge variant="secondary" className={cn('font-mono', cutBadge, capped && 'max-w-72')}>
          <span className={cutText} title={s}>
            {s}
          </span>
        </Badge>
      )
    }
    const id = lookup.map.get(s)
    if (id !== undefined) {
      return (
        <Link
          to={recordHref(lookup.to, id)}
          className={cn(
            'font-mono text-[0.8125rem] text-sky-700 underline decoration-sky-700/30 underline-offset-4 hover:decoration-current dark:text-sky-300 dark:decoration-sky-300/30',
            // the focus ring is drawn inside: the box that cuts the text off would clip it
            cell && 'focus-visible:outline-2 focus-visible:-outline-offset-2',
            capped && 'inline-block max-w-72 truncate align-middle',
          )}
          title={capped ? s : undefined}
          onClick={(e) => e.stopPropagation()}
        >
          {s}
        </Link>
      )
    }
    // dangling reference: shown as plain text, flagged
    return (
      <span className={cn('font-mono text-[0.8125rem] text-destructive', capped && 'block max-w-72 truncate')} title={capped ? s : undefined}>
        {s}
      </span>
    )
  }
  if (variant === 'detail') {
    return <span className={cn('whitespace-pre-wrap break-words', looksMono(s) && 'font-mono text-[0.8125rem]')}>{s}</span>
  }
  // one line; line breaks collapse to spaces, and the record page the row opens has the text as written
  return (
    <span className={cn(looksMono(s) && 'font-mono text-[0.8125rem]', capped && 'block max-w-72 truncate')} title={capped ? s : undefined}>
      {s}
    </span>
  )
}
