import { useId, useRef, useState } from 'react'
import { Link } from 'react-router'
import { Plus, X } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog'
import { Combobox, ComboboxContent, ComboboxEmpty, ComboboxInput, ComboboxItem, ComboboxList } from '@/components/ui/combobox'
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { UnsavedGuard } from '@/components/UnsavedGuard'
import { t } from '@/i18n'
import { ApiError, errorMessage } from '@/lib/api'
import {
  alsoHere,
  draftErrors,
  draftOf,
  emptyOnline,
  fileAllowed,
  monitorOf,
  monitorsOf,
  recordChoices,
  recordName,
  siteName,
  upsertMonitor,
  type CertRecord,
  type CertsDetail,
  type FormError,
  type MonitorDraft,
  type OnlineDraft,
} from '@/lib/certMonitors'
import type { EditBase } from '@/lib/modules'
import type { CertActions } from './certActions'

type Item = { value: string; label: string; hint: string }

const itemOf = (r: CertRecord): Item => ({ value: r.id, label: recordName(r), hint: typeof r.data.expires === 'string' ? r.data.expires : '' })

// certificates first: a credentials collection holds keys and passwords too
const rank = (r: CertRecord) => (['certificate', 'ca'].includes(String(r.data.kind)) ? 0 : 1)

// one empty box of each, ready to type into; empty boxes are left out of what is saved
const withBoxes = (d: MonitorDraft): MonitorDraft => ({ ...d, files: d.files.length ? d.files : [''], online: d.online.length ? d.online : [emptyOnline()] })

/** A new monitor (editing undefined) or one being changed. */
export type MonitorEdit = { draft: MonitorDraft; editing?: string }

export function CertMonitorDialog({
  edit,
  latest,
  records,
  detail,
  actions,
  reload,
  onClose,
  collection,
  finalFocus,
}: {
  edit: MonitorEdit
  /** the settings as the server has them now */
  latest: EditBase
  records: CertRecord[]
  detail: CertsDetail | null
  actions: CertActions
  reload: () => Promise<unknown>
  onClose: () => void
  /** of the records, for the link to a new one */
  collection: string
  finalFocus: () => HTMLElement | true
}) {
  const c = t.modules.certs
  // the settings this edit started from: a change made elsewhere is refused, not overwritten
  const [base, setBase] = useState(latest)
  const [first, setFirst] = useState(() => JSON.stringify(monitorOf(edit.draft)))
  const [draft, setDraft] = useState<MonitorDraft>(() => withBoxes(edit.draft))
  // what "Load latest settings" found done to the monitor being edited
  const [elsewhere, setElsewhere] = useState<'changed' | 'gone'>()
  const [tried, setTried] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [conflict, setConflict] = useState(false)
  const [asking, setAsking] = useState(false)
  const form = useRef<HTMLFormElement>(null)
  const listId = useId()

  const monitors = monitorsOf(base.settings)
  const errors = draftErrors(draft, monitors, edit.editing)
  const dirty = JSON.stringify(monitorOf(draft)) !== first
  // what is missing is only said after a try to save; what is wrong, as it is typed
  const visible = errors.filter((e) => tried || (e.code !== 'noRecord' && e.code !== 'needSource'))
  const errorFor = (field: FormError['field'], index?: number) => visible.find((e) => e.field === field && e.index === index)
  const message = (e: FormError | undefined, id: string) =>
    e && (
      <p id={id} role="alert" className="text-xs text-destructive">
        {c.formErrors[e.code]}
      </p>
    )

  const choices = recordChoices(records, monitors, edit.editing)
    .sort((a, b) => rank(a) - rank(b) || recordName(a).localeCompare(recordName(b)))
    .map(itemOf)
  const selected = choices.find((i) => i.value === draft.record) ?? (draft.record ? { value: draft.record, label: draft.record, hint: '' } : null)

  const set = (p: Partial<MonitorDraft>) => setDraft((d) => ({ ...d, ...p }))
  const setFile = (i: number, v: string) => set({ files: draft.files.map((f, j) => (j === i ? v : f)) })
  const setOnline = (i: number, p: Partial<OnlineDraft>) => set({ online: draft.online.map((o, j) => (j === i ? { ...o, ...p } : o)) })
  const certAt = (path: string) => {
    const f = detail?.found?.find((x) => x.path === path.trim())
    return f?.cert === undefined ? undefined : detail?.certs[f.cert]
  }

  // what is missing from the form as a whole is said at its first box
  const noSource = tried && !!errorFor('sources')
  const sourcesId = 'cert-sources-error'
  // Tab leaves the box without a choice: a name typed in full is one
  const chooseTyped = (text: string) => {
    const hits = choices.filter((i) => i.label === text.trim())
    if (hits.length === 1 && hits[0].value !== draft.record) set({ record: hits[0].value })
  }

  const close = () => {
    if (saving) return
    if (dirty) setAsking(true)
    else onClose()
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    e.stopPropagation()
    setTried(true)
    if (errors.length) {
      requestAnimationFrame(() => form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus())
      return
    }
    setSaving(true)
    setError('')
    try {
      await actions.settings(base.version, upsertMonitor(base.settings, monitorOf(draft), edit.editing))
      onClose()
    } catch (err) {
      setSaving(false)
      if (err instanceof ApiError && err.code === 'conflict') {
        setConflict(true)
        void reload()
      } else setError(errorMessage(err))
    }
  }

  // after a refused save the new settings are fetched; taking them keeps what was typed
  const stale = latest.version !== base.version
  const loadLatest = () => {
    setConflict(false)
    setBase(latest)
    if (edit.editing === undefined) return
    const find = (s: EditBase) => monitorsOf(s.settings).find((m) => m.record === edit.editing)
    const now = find(latest)
    if (JSON.stringify(now) === JSON.stringify(find(base))) return
    setElsewhere(now ? 'changed' : 'gone')
    // saving what the form holds would undo the other change
    if (now) {
      setDraft(withBoxes(draftOf(now)))
      setFirst(JSON.stringify(monitorOf(draftOf(now))))
      setTried(false)
    }
  }

  return (
    <Dialog open onOpenChange={(o) => !o && close()}>
      <DialogContent showCloseButton={false} finalFocus={finalFocus} className="max-h-[90svh] grid-cols-[minmax(0,1fr)] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>{edit.editing === undefined ? c.add : `${c.edit}${t.common.colon}${selected?.label ?? edit.editing}`}</DialogTitle>
        </DialogHeader>
        <p className="text-xs text-muted-foreground">{c.eitherHint}</p>
        <form ref={form} className="space-y-5" onSubmit={submit} noValidate>
          <div className="space-y-1.5">
            <Label htmlFor="cert-record">{c.record}</Label>
            <Combobox
              autoHighlight
              items={choices}
              value={selected}
              itemToStringLabel={(i: Item) => i.label}
              isItemEqualToValue={(a: Item, b: Item) => a.value === b.value}
              onValueChange={(i: Item | null) => set({ record: i?.value ?? '' })}
            >
              <ComboboxInput
                id="cert-record"
                placeholder={c.recordPlaceholder}
                aria-invalid={!!errorFor('record')}
                aria-describedby={errorFor('record') ? 'cert-record-error' : undefined}
                triggerLabel={c.showRecords}
                onBlur={(e) => chooseTyped(e.currentTarget.value)}
                className="w-full"
                // with its list closed, Escape would empty the box; here it is for closing the dialog
                onKeyDown={(e) => {
                  if (e.key === 'Tab') chooseTyped(e.currentTarget.value)
                  if (e.key === 'Escape' && e.currentTarget.getAttribute('aria-expanded') !== 'true') e.preventBaseUIHandler()
                }}
              />
              <ComboboxContent>
                <ComboboxEmpty className="flex-col items-center gap-1">
                  {c.noRecords}
                  <Link to={`/c/${encodeURIComponent(collection)}/-/new`} className="underline underline-offset-2">
                    {c.newRecord}
                  </Link>
                </ComboboxEmpty>
                <ComboboxList>
                  {(i: Item) => (
                    <ComboboxItem key={i.value} value={i}>
                      <span className="min-w-0 truncate font-mono text-xs">{i.label}</span>
                      <span className="ml-auto text-xs text-muted-foreground">{i.hint}</span>
                    </ComboboxItem>
                  )}
                </ComboboxList>
              </ComboboxContent>
            </Combobox>
            {message(errorFor('record'), 'cert-record-error')}
          </div>

          <fieldset className="space-y-2">
            <legend className="mb-1.5 text-sm font-medium">{c.file}</legend>
            {draft.files.map((f, i) => {
              const host = siteName(certAt(f))
              const bad = errorFor('files', i)
              return (
                <div key={i} className="space-y-1">
                  <div className="flex items-center gap-1">
                    <Input
                      aria-label={c.file}
                      aria-invalid={!!bad || (i === 0 && noSource)}
                      aria-describedby={bad ? `cert-file-${i}-error` : i === 0 && noSource ? sourcesId : undefined}
                      list={listId}
                      value={f}
                      onChange={(e) => setFile(i, e.target.value)}
                      placeholder={c.filePlaceholder}
                      autoComplete="off"
                      spellCheck={false}
                      className="font-mono text-xs"
                    />
                    <Button type="button" size="icon-sm" variant="ghost" aria-label={`${c.removeFile}${f ? `${t.common.colon}${f}` : ''}`} onClick={() => set({ files: draft.files.filter((_, j) => j !== i) })}>
                      <X />
                    </Button>
                  </div>
                  {message(bad, `cert-file-${i}-error`)}
                  {!bad && f.trim() && !fileAllowed(f.trim(), detail?.allow) && <p className="text-xs text-amber-700 dark:text-amber-400">{c.fileNotAllowed}</p>}
                  {host && !draft.online.some((o) => o.host === host && o.connect === '127.0.0.1') && (
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      onClick={() => {
                        const filled = draft.online.filter((o) => o.host || o.port || o.serverName || o.connect)
                        const next = alsoHere({ ...draft, online: filled }, host)
                        setDraft(next)
                      }}
                    >
                      <Plus /> {c.alsoOnline}
                      {t.common.paren(host)}
                    </Button>
                  )}
                </div>
              )
            })}
            <datalist id={listId}>
              {(detail?.found ?? []).filter((f) => !f.error).map((f) => (
                <option key={f.path} value={f.path} />
              ))}
            </datalist>
            <Button type="button" size="sm" variant="ghost" onClick={() => set({ files: [...draft.files, ''] })}>
              <Plus /> {c.addFile}
            </Button>
            {!!detail?.allow?.length && (
              <p className="text-xs text-muted-foreground">
                {c.allowHint} <span className="font-mono break-all">{detail.allow.join(t.common.listSep)}</span>
              </p>
            )}
            {draft.files.some((f) => f.trim()) && !draft.online.some((o) => o.host.trim()) && <p className="text-xs text-amber-700 dark:text-amber-400">{c.fileOnlyHint}</p>}
          </fieldset>

          <fieldset className="space-y-2">
            <legend className="mb-1.5 text-sm font-medium">{c.online}</legend>
            {draft.online.map((o, i) => {
              const bad = errorFor('online', i)
              const id = `cert-online-${o.key ?? i}`
              const errorId = `${id}-error`
              // the input that is wrong, and what says why
              const wrong = (part: NonNullable<FormError['part']>) => {
                const here = bad?.part === part
                const none = part === 'host' && i === 0 && noSource && !draft.files.length
                return { 'aria-invalid': here || none, 'aria-describedby': here ? errorId : none ? sourcesId : undefined }
              }
              return (
                <div key={o.key ?? i} className="space-y-2 rounded-lg border p-2">
                  <div className="flex items-end gap-1">
                    <div className="min-w-0 flex-1 space-y-1">
                      <Label htmlFor={id} className="text-xs">
                        {c.host}
                      </Label>
                      <Input id={id} {...wrong('host')} value={o.host} onChange={(e) => setOnline(i, { host: e.target.value })} placeholder="www.example.org" autoComplete="off" spellCheck={false} className="font-mono text-xs" />
                    </div>
                    <Button type="button" size="icon-sm" variant="ghost" aria-label={`${c.remove}${t.common.colon}${o.host || c.online}`} onClick={() => set({ online: draft.online.filter((_, j) => j !== i) })}>
                      <X />
                    </Button>
                  </div>
                  <Button
                    type="button"
                    size="xs"
                    variant="link"
                    className="px-0"
                    aria-expanded={!!o.open}
                    onClick={() => setOnline(i, { open: !o.open })}
                  >
                    {c.advanced}
                  </Button>
                  {(o.open || (bad && bad.part !== 'host')) && (
                    <div className="grid gap-3 sm:grid-cols-[6rem_minmax(0,1fr)]">
                      <div className="space-y-1">
                        <Label htmlFor={`${id}-port`} className="text-xs">
                          {c.port}
                        </Label>
                        <Input id={`${id}-port`} {...wrong('port')} inputMode="numeric" value={o.port} onChange={(e) => setOnline(i, { port: e.target.value })} placeholder="443" autoComplete="off" className="font-mono text-xs" />
                      </div>
                      <div className="space-y-1">
                        <Label htmlFor={`${id}-sni`} className="text-xs">
                          {c.serverName}
                        </Label>
                        <Input id={`${id}-sni`} {...wrong('serverName')} value={o.serverName} onChange={(e) => setOnline(i, { serverName: e.target.value })} autoComplete="off" spellCheck={false} className="font-mono text-xs" />
                        <p className="text-xs text-muted-foreground">{c.serverNameHint}</p>
                      </div>
                      <div className="space-y-1 sm:col-span-2">
                        <Label htmlFor={`${id}-connect`} className="text-xs">
                          {c.connect}
                        </Label>
                        <Input id={`${id}-connect`} {...wrong('connect')} value={o.connect} onChange={(e) => setOnline(i, { connect: e.target.value })} autoComplete="off" spellCheck={false} className="font-mono text-xs" />
                        <p className="text-xs text-muted-foreground">{c.connectHint}</p>
                      </div>
                    </div>
                  )}
                  {message(bad, errorId)}
                </div>
              )
            })}
            <Button type="button" size="sm" variant="ghost" onClick={() => set({ online: [...draft.online, emptyOnline()] })}>
              <Plus /> {c.addAddress}
            </Button>
          </fieldset>

          {message(errorFor('sources'), sourcesId)}
          {elsewhere && (
            <p role="alert" className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2">
              {elsewhere === 'gone' ? c.monitorGone : c.monitorReloaded}
            </p>
          )}
          {(conflict || (stale && !saving)) && (
            <div role="alert" className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2">
              <p className="font-medium">{t.modules.settings.conflictTitle}</p>
              <Button type="button" size="sm" variant="outline" className="mt-2" disabled={!stale} onClick={loadLatest}>
                {t.modules.settings.conflictLoad}
              </Button>
            </div>
          )}
          {error && (
            <p role="alert" className="rounded-md bg-destructive/10 px-3 py-2 break-words text-destructive">
              {error}
            </p>
          )}
          <DialogFooter>
            <Button type="button" variant="outline" disabled={saving} onClick={close}>
              {t.form.cancel}
            </Button>
            <Button type="submit" disabled={saving || stale || (edit.editing !== undefined && !dirty && elsewhere !== 'gone')}>
              {saving ? t.modules.settings.saving : c.save}
            </Button>
          </DialogFooter>
        </form>
        {/* inside the dialog, so that these questions take the focus over it */}
        <UnsavedGuard dirty={dirty} committing={saving} />
        <AlertDialog open={asking} onOpenChange={setAsking}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{t.leave.title}</AlertDialogTitle>
              <AlertDialogDescription>{t.leave.body}</AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>{t.leave.stay}</AlertDialogCancel>
              <AlertDialogAction variant="destructive" onClick={onClose}>
                {t.leave.leave}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </DialogContent>
    </Dialog>
  )
}
