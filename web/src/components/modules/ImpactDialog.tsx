import { useState } from 'react'
import { AlertTriangle } from 'lucide-react'
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { t } from '@/i18n'
import type { Affected, Impact } from '@/lib/modules'
import { cn } from '@/lib/utils'

function List({ rows }: { rows: Affected[] }) {
  // a cut label opens to the whole label and id, by click, touch or keyboard
  const [open, setOpen] = useState('')
  return (
    <ul className="max-h-48 divide-y overflow-auto rounded-lg border text-sm">
      {rows.map((r) => (
        <li key={r.id} className={cn('flex items-center justify-between gap-3 px-3', open === r.id ? 'min-h-9 py-1.5' : 'h-9')}>
          <button
            type="button"
            className={cn('min-w-0 cursor-pointer text-left font-mono text-xs', open === r.id ? 'break-all' : 'truncate')}
            title={`${r.label} (${r.id})`}
            aria-expanded={open === r.id}
            onClick={() => setOpen(open === r.id ? '' : r.id)}
          >
            {open === r.id ? `${r.label} (${r.id})` : r.label}
          </button>
          <span className="flex shrink-0 items-center gap-2 text-xs whitespace-nowrap text-muted-foreground">
            {r.expires}
            <Badge variant={r.effect === 'frozen' ? 'secondary' : 'destructive'}>{r.effect === 'frozen' ? t.modules.impact.frozen : t.modules.impact.maybeRevoked}</Badge>
          </span>
        </li>
      ))}
    </ul>
  )
}

/**
 * Asks before a change that can freeze or retire records, and lists them.
 * impact is undefined while the preview is being computed.
 */
export function ImpactDialog({
  open,
  impact,
  error,
  saving,
  onConfirm,
  onCancel,
}: {
  open: boolean
  impact?: Impact
  error?: string
  saving: boolean
  onConfirm: () => void
  onCancel: () => void
}) {
  const frozen = impact?.records.filter((r) => r.effect === 'frozen') ?? []
  const maybe = impact?.records.filter((r) => r.effect === 'maybe_revoked') ?? []
  const none = !!impact && impact.records.length === 0
  return (
    <AlertDialog open={open} onOpenChange={(o) => !o && !saving && onCancel()}>
      <AlertDialogContent className="max-h-[90svh] overflow-y-auto data-[size=default]:sm:max-w-lg">
        <AlertDialogHeader>
          <AlertDialogTitle className="flex items-center gap-2">
            {!none && <AlertTriangle className="size-5 text-amber-600" />}
            {none ? t.modules.impact.titleNone : t.modules.impact.title}
          </AlertDialogTitle>
          <AlertDialogDescription className="sr-only">{t.modules.impact.title}</AlertDialogDescription>
        </AlertDialogHeader>
        <div className="space-y-3 text-sm">
          {!impact && !error && <p className="text-muted-foreground">{t.modules.impact.loading}</p>}
          {error && <p className="rounded-md bg-destructive/10 px-3 py-2 text-destructive">{error}</p>}
          {none && <p className="text-muted-foreground">{t.modules.impact.none}</p>}
          {frozen.length > 0 && (
            <>
              <p>{t.modules.impact.bodyFrozen}</p>
              <List rows={frozen} />
            </>
          )}
          {maybe.length > 0 && (
            <>
              <p>{t.modules.impact.bodyRevoke}</p>
              <List rows={maybe} />
            </>
          )}
        </div>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={saving}>{t.modules.impact.cancel}</AlertDialogCancel>
          <Button disabled={!impact || saving} onClick={onConfirm}>
            {saving ? t.modules.settings.saving : t.modules.impact.confirm}
          </Button>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
