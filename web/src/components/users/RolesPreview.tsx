import { CircleAlert, TriangleAlert } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { DiffView } from '@/components/types/DiffView'
import { roleLabel } from '@/components/layout/UserMenu'
import { t } from '@/i18n'
import { ApiError, errorMessage } from '@/lib/api'
import type { EntryNote, RolesCap, RolesPreview } from '@/lib/rolesApi'
import type { ListName } from '@/lib/rolesDraft'

/** The words for one note of an entry, in the current language. */
export function noteText(n: EntryNote): string {
  const R = t.auth.rolesEditor
  if (n.code === 'also_in') return R.alsoIn(R.lists[n.also as ListName] ?? n.also ?? '')
  if (n.code === 'invalid') return `${R.notes.invalid}${t.common.colon}${n.message}`
  return R.notes[n.code] ?? n.message
}

/** "Admin (by name)": the role and where it comes from. */
function capText(c: RolesCap): string {
  const R = t.auth.rolesEditor
  const from = c.roleFrom.map((k) => R.from[k] ?? k).join(t.common.clauseSep)
  const base = c.role === 'none' ? R.noAccess : roleLabel(c.role)
  const role = from && c.role !== 'none' ? `${base}${R.fromWrap(from)}` : base
  return c.auditor ? `${role}${R.andAuditor}` : role
}

/** The message of a failed request, by the code the server answered. */
export function failureText(e: unknown): string {
  if (e instanceof ApiError) {
    const known = t.auth.rolesEditor.refusals[e.code]
    if (known) return known
    if (e.code === 'unsupported') return t.auth.rolesEditor.unsupported(e.message)
  }
  return errorMessage(e)
}

/** What a preview says: a refusal, the warnings and the diff. self: the "You will be" line, for the editor of the whole lists. */
export function RolesPreviewBody({ p, self }: { p: RolesPreview; self?: boolean }) {
  const R = t.auth.rolesEditor
  return (
    <>
      {p.refusal && (
        <Alert variant="destructive">
          <CircleAlert />
          <AlertTitle>{R.refusedTitle}</AlertTitle>
          <AlertDescription>{R.refusals[p.refusal.code] ?? p.refusal.message}</AlertDescription>
        </Alert>
      )}
      {self && p.you.after && (
        <p className="text-sm" data-testid="you-will-be">
          <span className="font-medium">{R.youWillBe(capText(p.you.after))}</span>
          {p.you.now && capText(p.you.now) !== capText(p.you.after) && <span className="text-muted-foreground"> · {R.youNow(capText(p.you.now))}</span>}
        </p>
      )}
      {p.warnings.length > 0 && (
        <div className="space-y-1">
          <h4 className="text-xs font-semibold text-muted-foreground">{R.warnings}</h4>
          <ul className="space-y-1">
            {p.warnings.map((w, i) => (
              <li key={i} className="flex items-start gap-1.5 text-sm text-amber-700 dark:text-amber-400">
                <TriangleAlert className="mt-0.5 size-3.5 shrink-0" />
                <span className="min-w-0">
                  <code className="font-mono text-xs break-all">{w.entry}</code>
                  {t.common.colon}
                  {noteText(w.note)}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {p.changed ? (
        <div className="space-y-1.5">
          <h4 className="text-xs font-semibold text-muted-foreground">
            {R.diffTitle}
            {t.common.colon}
            <code className="font-mono">{p.file}</code>
          </h4>
          <DiffView diff={p.diff} className="max-h-[24rem]" />
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">{R.noChanges}</p>
      )}
    </>
  )
}
