import { useState } from 'react'
import { Link } from 'react-router'
import { toast } from 'sonner'
import { ChevronRight } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import { UnsavedGuard } from '@/components/UnsavedGuard'
import { t } from '@/i18n'
import { ApiError, errorMessage } from '@/lib/api'
import { applyPlan, certNames, newCaQuery, recordName, recordNames, type CertInfo, type CertRecord, type CertRow, type FieldChange } from '@/lib/certMonitors'
import { fieldTitle } from '@/lib/labels'
import type { ModuleView } from '@/lib/modules'
import type { Collection } from '@/lib/types'
import type { CertActions } from './certActions'

export function shownValue(v: unknown): string {
  if (Array.isArray(v)) return v.map(String).join(t.common.listSep) || '—'
  if (typeof v === 'boolean') return v ? t.common.yes : t.common.no
  return v === undefined || v === null || v === '' ? '—' : String(v)
}

/** The names of a certificate; a list the report cut short says how many are left out. */
export const namesText = (cert: CertInfo) => shownValue(certNames(cert)) + (cert.more_names ? ` ${t.modules.certs.moreNames(cert.more_names)}` : '')

function Changes({ changes, col }: { changes: FieldChange[]; col: Collection }) {
  return (
    <dl className="divide-y rounded-lg border">
      {changes.map((ch) => (
        <div key={ch.field} className="grid gap-x-3 px-3 py-1.5 sm:grid-cols-[8rem_minmax(0,1fr)]">
          <dt className="text-xs text-muted-foreground">{fieldTitle(col.schema.properties?.[ch.field], ch.field)}</dt>
          <dd className="min-w-0 font-mono text-xs break-all">
            <span className="text-muted-foreground">
              {t.modules.certs.before}
              {t.common.colon}
              {shownValue(ch.from)}
            </span>
            <br />
            {t.modules.certs.after}
            {t.common.colon}
            {shownValue(ch.to)}
          </dd>
        </div>
      ))}
    </dl>
  )
}

type Common = { module: ModuleView; col: Collection; records: CertRecord[]; actions: CertActions; onClose: () => void; finalFocus: () => HTMLElement | true }

const planInput = (module: ModuleView, col: Collection) => ({ module: { name: module.name, fields: module.fields }, properties: Object.keys(col.schema.properties ?? {}) })

/** Handover and "Accept this certificate": what changes in the record, then one save. `row` and `records` are as they were opened. */
export function ApplyDialog({ row, accept, certs, module, col, records, actions, onClose, finalFocus }: Common & { row: CertRow; accept: boolean; certs: CertInfo[] }) {
  const c = t.modules.certs
  const [writeNames, setWriteNames] = useState(false)
  const [noCdn, setNoCdn] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  // the record was changed elsewhere: this dialog shows what it was, so it cannot save any more
  const [changed, setChanged] = useState(false)
  // the sources as they were when the dialog was opened
  const [seen] = useState(certs)
  const plan = applyPlan({ row, records, ...planInput(module, col), writeNames })
  if (!plan) return null
  const { cert } = plan

  const save = async () => {
    setSaving(true)
    setError('')
    try {
      const r = await actions.record(plan.record, plan.data)
      if (r.pullRequest) toast.info(c.savedPr)
      else toast.success(c.handedOver(1))
      await actions.after(!r.pullRequest)
      onClose()
    } catch (e) {
      // a reopened dialog gets the record as it is now
      await actions.after(false)
      setSaving(false)
      if (e instanceof ApiError && e.code === 'conflict') setChanged(true)
      else setError(errorMessage(e))
    }
  }
  const mixed = plan.blocked === 'mixed'

  return (
    <Dialog open onOpenChange={(o) => !o && !saving && onClose()}>
      <DialogContent showCloseButton={false} finalFocus={finalFocus} className="max-h-[90svh] grid-cols-[minmax(0,1fr)] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle className="leading-snug break-words">
            {accept ? c.accept : c.handOver}
            {t.common.colon}
            {row.label}
          </DialogTitle>
          <DialogDescription>{accept ? c.states[row.stateKey] : c.handOverHint}</DialogDescription>
        </DialogHeader>
        {accept && <p className="text-xs text-muted-foreground">{c.handOverHint}</p>}
        {plan.blocked === 'untrusted' && (
          <div role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-destructive">
            <p>{c.states.untrusted}</p>
            <p className="text-xs">
              {c.notTrusted}
              {row.nameUncovered && ` · ${c.nameNotCovered}`}
            </p>
          </div>
        )}
        {mixed && (
          <div className="space-y-1.5">
            <p role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-destructive">
              {c.mixedSources}
            </p>
            <ul className="divide-y rounded-lg border text-xs">
              {(row.check?.sources ?? []).map((s, i) => {
                const of = s.cert === undefined ? undefined : seen[s.cert]
                return (
                  of && (
                    <li key={i} className="px-3 py-1.5 break-all">
                      <span className="font-mono">{s.target}</span>
                      <div className="text-muted-foreground">
                        {of.not_after.slice(0, 10)} · {namesText(of)}
                        {s.trusted === false && !of.self_signed && <span className="text-destructive"> · {c.notTrusted}</span>}
                      </div>
                    </li>
                  )
                )
              })}
            </ul>
          </div>
        )}
        {cert && !mixed && (
          <dl className="grid gap-x-3 gap-y-1 text-xs sm:grid-cols-[8rem_minmax(0,1fr)]">
            <dt className="text-muted-foreground">{c.names}</dt>
            <dd className="break-all">{namesText(cert)}</dd>
            <dt className="text-muted-foreground">{c.issuer}</dt>
            <dd className="break-all">{cert.self_signed ? c.selfSigned : cert.issuer}</dd>
            <dt className="text-muted-foreground">{c.fingerprint}</dt>
            <dd className="font-mono break-all">{cert.fingerprint}</dd>
          </dl>
        )}
        {!mixed && <Changes changes={plan.changes} col={col} />}

        {!mixed && plan.namesDiffer && (
          <div className="space-y-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2">
            {cert && (
              <p className="text-xs break-all">
                <span className="font-medium">{c.names}</span>
                <br />
                {c.before}
                {t.common.colon}
                {shownValue(recordNames(plan.record.data))}
                <br />
                {c.after}
                {t.common.colon}
                {namesText(cert)}
              </p>
            )}
            {plan.canWriteNames ? (
              <>
                <div className="flex items-start gap-2">
                  <Checkbox id="apply-names" checked={writeNames} onCheckedChange={(v) => setWriteNames(!!v)} />
                  <Label htmlFor="apply-names" className="leading-snug">
                    {c.useNames}
                  </Label>
                </div>
                {!writeNames && <p className="text-xs">{c.namesKept}</p>}
              </>
            ) : (
              <p className="text-xs">{c.namesCannot}</p>
            )}
          </div>
        )}

        {!mixed && plan.lookAlikes.length > 0 && (
          <div className="space-y-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2">
            <p>{c.lookAlike}</p>
            <div className="grid gap-2 sm:grid-cols-2">
              {[plan.record, ...plan.lookAlikes].map((r) => (
                <dl key={r.id} className="min-w-0 rounded-md border bg-card p-2 text-xs">
                  <dt className="font-mono font-medium break-all">{recordName(r)}</dt>
                  <dd className="break-all text-muted-foreground">{[r.data.expires, shownValue(recordNames(r.data)), r.data.source].filter(Boolean).map(String).join(' · ')}</dd>
                </dl>
              ))}
            </div>
          </div>
        )}

        {plan.blocked === 'issuer_missing' && cert && (
          <p role="alert" className="rounded-md bg-destructive/10 px-3 py-2">
            <Link to={`/c/${encodeURIComponent(col.name)}/-/new?${newCaQuery(cert, Object.keys(col.schema.properties ?? {}))}`} className="underline underline-offset-2">
              {c.createCa}
            </Link>
          </p>
        )}
        {plan.blocked === 'no_certificate' && <p role="alert">{c.states.read_failed}</p>}

        {plan.confirmNoCdn && !plan.blocked && (
          <div className="flex items-start gap-2">
            <Checkbox id="apply-nocdn" checked={noCdn} onCheckedChange={(v) => setNoCdn(!!v)} />
            <Label htmlFor="apply-nocdn" className="leading-snug">
              {c.noCdn}
            </Label>
          </div>
        )}
        {changed && (
          <p role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-destructive">
            {c.recordChanged}
          </p>
        )}
        {error && (
          <p role="alert" className="rounded-md bg-destructive/10 px-3 py-2 break-words text-destructive">
            {error}
          </p>
        )}
        <DialogFooter>
          <Button variant="outline" disabled={saving} onClick={onClose}>
            {t.form.cancel}
          </Button>
          <Button disabled={saving || changed || !!plan.blocked || (plan.confirmNoCdn && !noCdn)} onClick={save}>
            {saving ? t.modules.settings.saving : accept ? c.accept : c.handOver}
          </Button>
        </DialogFooter>
        <UnsavedGuard dirty={false} committing={saving} />
      </DialogContent>
    </Dialog>
  )
}

/** "Hand over all that match": the changes are listed first; then one commit per record, stopping at the first that is refused. */
export function HandoverAllDialog({ rows, module, col, records, actions, onClose, finalFocus }: Common & { rows: CertRow[] }) {
  const c = t.modules.certs
  const [done, setDone] = useState<number | null>(null)
  const [error, setError] = useState<{ record: string; message: string } | null>(null)
  const plans = rows.flatMap((row) => {
    const plan = applyPlan({ row, records, ...planInput(module, col) })
    return plan && !plan.blocked && !plan.confirmNoCdn ? [{ row, plan }] : []
  })
  const saving = done !== null && !error

  const save = async () => {
    setDone(0)
    let saved = 0
    let changed = false
    for (const { row, plan } of plans) {
      try {
        const r = await actions.record(plan.record, plan.data)
        changed ||= !r.pullRequest
        setDone(++saved)
      } catch (e) {
        setError({ record: row.label, message: errorMessage(e) })
        await actions.after(changed)
        return
      }
    }
    toast[changed ? 'success' : 'info'](changed ? c.handedOver(saved) : c.savedPr)
    await actions.after(changed)
    onClose()
  }

  return (
    <Dialog open onOpenChange={(o) => !o && !saving && onClose()}>
      <DialogContent showCloseButton={false} finalFocus={finalFocus} className="flex max-h-[90svh] flex-col sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{c.handOverAll}</DialogTitle>
          <DialogDescription>
            {c.handOverHint} {c.handOverAllBody}
          </DialogDescription>
        </DialogHeader>
        <ul tabIndex={0} className="min-h-0 flex-1 divide-y overflow-y-auto rounded-lg border outline-none focus-visible:ring-3 focus-visible:ring-ring/50">
          {plans.map(({ row, plan }) => {
            const fields = plan.changes.map((ch) => fieldTitle(col.schema.properties?.[ch.field], ch.field)).join(t.common.listSep)
            return (
              // one line for each record; what changes in it opens under the line
              <li key={row.id} className="text-xs">
                <details className="group">
                  <summary className="flex h-9 cursor-pointer list-none items-center gap-2 px-3 outline-none focus-visible:ring-3 focus-visible:ring-ring/50 focus-visible:ring-inset [&::-webkit-details-marker]:hidden">
                    <ChevronRight aria-hidden className="size-3.5 shrink-0 group-open:rotate-90" />
                    <span className="min-w-0 truncate font-mono font-medium" title={row.label}>
                      {row.label}
                    </span>
                    <span className="ml-auto max-w-[60%] shrink-0 truncate text-muted-foreground" title={fields}>
                      {fields}
                    </span>
                  </summary>
                  <div className="px-3 pb-2 pl-8">
                    {plan.changes.map((ch) => (
                      <div key={ch.field} className="break-all text-muted-foreground">
                        {fieldTitle(col.schema.properties?.[ch.field], ch.field)}
                        {t.common.colon}
                        {shownValue(ch.from)} → {shownValue(ch.to)}
                      </div>
                    ))}
                  </div>
                </details>
              </li>
            )
          })}
        </ul>
        {saving && (
          <p role="status" className="tabular-nums">
            {done} / {plans.length}
          </p>
        )}
        {error && (
          <div role="alert" className="rounded-md bg-destructive/10 px-3 py-2 break-words text-destructive">
            <p>{c.handOverFailed(error.record)}</p>
            <p className="text-xs">{error.message}</p>
            {!!done && <p className="text-xs">{c.handedOver(done)}</p>}
          </div>
        )}
        <DialogFooter className="shrink-0">
          <Button variant="outline" disabled={saving} onClick={onClose}>
            {t.form.cancel}
          </Button>
          <Button disabled={done !== null || !plans.length} onClick={save}>
            {saving ? t.modules.settings.saving : `${c.handOverAll}${t.common.paren(String(plans.length))}`}
          </Button>
        </DialogFooter>
        <UnsavedGuard dirty={false} committing={saving} />
      </DialogContent>
    </Dialog>
  )
}
