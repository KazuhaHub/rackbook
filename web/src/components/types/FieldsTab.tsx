import { ArrowDown, ArrowUp, KeyRound, Pencil, Plus, SlidersHorizontal, Trash2 } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { EmptyState } from '@/components/common'
import { DataTable, ROW, Td, Th, Thead } from '@/components/DataTable'
import { t } from '@/i18n'
import { fieldTypeLabel, type TypeDef } from '@/lib/typedef'
import { fieldDefTitle } from '@/lib/labels'
import { cn } from '@/lib/utils'

function Dot() {
  return (
    <>
      <span aria-hidden className="text-primary">
        ●
      </span>
      <span className="sr-only">{t.common.yes}</span>
    </>
  )
}

export function FieldsTab({
  draft,
  update,
  onEdit,
  onAdd,
  onRemove,
}: {
  draft: TypeDef
  update: (fn: (d: TypeDef) => TypeDef) => void
  onEdit: (name: string) => void
  onAdd: () => void
  onRemove: (name: string) => void
}) {
  const move = (i: number, by: -1 | 1) =>
    update((d) => {
      const fields = [...d.fields]
      ;[fields[i], fields[i + by]] = [fields[i + by], fields[i]]
      return { ...d, fields }
    })

  if (draft.fields.length === 0) {
    return (
      <EmptyState
        title={t.types.fields.empty}
        body={t.types.fields.emptyHint}
        action={
          <Button onClick={onAdd}>
            <Plus /> {t.types.fields.add}
          </Button>
        }
      />
    )
  }
  return (
    <div className="space-y-3">
      <DataTable label={t.types.tabs.fields}>
        <Thead>
          <Th>{t.types.fields.name}</Th>
          <Th from="4xl" className="w-40">
            {t.types.fields.title}
          </Th>
          <Th from="lg" className="w-40">
            {t.types.fields.type}
          </Th>
          {(
            [
              [t.types.fields.required, 'w-22'],
              [t.types.fields.unique, 'w-18'],
              [t.types.fields.list, 'w-22'],
              [t.types.fields.facet, 'w-18'],
            ] as const
          ).map(([h, width]) => (
            <Th key={h} from="2xl" className={width}>
              {h}
            </Th>
          ))}
          <Th className="w-32 px-1.5" srOnly>
            {t.types.fields.edit}
          </Th>
        </Thead>
        <tbody>
          {draft.fields.map((f, i) => {
            const to = f.type === 'ref' && f.ref ? `→ ${f.ref.to}.${f.ref.toField}` : ''
            const type = [fieldTypeLabel(f.type), to, f.advanced ? t.types.fields.advanced : ''].filter(Boolean).join(' ')
            const named = (what: string) => `${what}${t.common.colon}${f.name}`
            return (
              <tr key={f.name || `new-${i}`} style={{ '--i': i } as React.CSSProperties} className={cn(ROW, 'rb-row-in transition-colors hover:bg-muted/30')}>
                <Td plain>
                  <button type="button" className="flex min-w-0 items-center gap-1.5 font-mono text-[0.8125rem] hover:underline" title={f.name} onClick={() => onEdit(f.name)}>
                    <span className="truncate">{f.name}</span>
                    {draft.key.includes(f.name) && <KeyRound className="size-3 shrink-0 text-muted-foreground" aria-label={t.types.fields.inKey} />}
                  </button>
                </Td>
                <Td from="4xl" title={fieldDefTitle(f) || undefined}>
                  {fieldDefTitle(f) || <span className="text-muted-foreground">—</span>}
                </Td>
                <Td from="lg" plain>
                  <span className="flex min-w-0 items-center gap-1.5" title={type}>
                    <Badge variant="secondary" className="min-w-0 shrink">
                      <span className="truncate">{fieldTypeLabel(f.type)}</span>
                    </Badge>
                    {to && <span className="min-w-0 shrink-[999] truncate font-mono text-xs text-muted-foreground">{to}</span>}
                    {f.advanced && (
                      <span className="shrink-0" title={t.types.fields.advancedHint}>
                        <SlidersHorizontal aria-hidden className="size-3.5 text-muted-foreground" />
                        <span className="sr-only">{t.types.fields.advanced}</span>
                      </span>
                    )}
                  </span>
                </Td>
                <Td from="2xl">{f.required ? <Dot /> : ''}</Td>
                <Td from="2xl">{f.unique ? <Dot /> : ''}</Td>
                <Td from="2xl">{draft.list.includes(f.name) ? <Dot /> : ''}</Td>
                <Td from="2xl">{draft.facets.some((x) => x.field === f.name) ? <Dot /> : ''}</Td>
                <td className="px-1.5">
                  <div className="flex justify-end">
                    <Button variant="ghost" size="icon-sm" aria-label={named(t.types.fields.moveUp)} disabled={i === 0} onClick={() => move(i, -1)}>
                      <ArrowUp />
                    </Button>
                    <Button variant="ghost" size="icon-sm" aria-label={named(t.types.fields.moveDown)} disabled={i === draft.fields.length - 1} onClick={() => move(i, 1)}>
                      <ArrowDown />
                    </Button>
                    <Button variant="ghost" size="icon-sm" aria-label={named(t.types.fields.edit)} onClick={() => onEdit(f.name)}>
                      <Pencil />
                    </Button>
                    <Button variant="ghost" size="icon-sm" aria-label={named(t.types.fields.remove)} onClick={() => onRemove(f.name)}>
                      <Trash2 />
                    </Button>
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </DataTable>
      <Button variant="outline" onClick={onAdd}>
        <Plus /> {t.types.fields.add}
      </Button>
    </div>
  )
}
