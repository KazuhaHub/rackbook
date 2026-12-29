import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router'
import { useCreate, useOne, useUpdate } from '@refinedev/core'
import { toast } from 'sonner'
import { AlertTriangle, ChevronRight, Lock, Save } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { CappedList } from '@/components/CappedList'
import { NotFound, PageHeader } from '@/components/common'
import { RecordForm } from '@/components/RecordForm'
import { RecordIssues } from '@/components/RecordIssues'
import { UnsavedGuard } from '@/components/UnsavedGuard'
import type { RestoreDraft } from '@/components/RestoreDialog'
import { t } from '@/i18n'
import { ApiError, errorMessage } from '@/lib/api'
import { canEdit, fieldTitle, idFromPath, moduleFor, pointerToPath, recordHref, recordLabel, schemaProps, str } from '@/lib/ledger'
import type { CheckError, Collection, LedgerRecord } from '@/lib/types'
import { useAfterWrite, useCollection, useMeta, useRecordIssues } from '@/providers/meta'
import { issueTarget, issueText } from '@/lib/issues'
import { afterSaveHref, RETURN_PARAM, recordReturn } from '@/lib/recordUrl'
import { certCheckHref } from '@/lib/certMonitors'
import { prefillData } from '@/lib/prefill'
import { displayId } from '@/lib/recordId'
import { holdConfirmed, type SecretHold } from '@/lib/secretHold'
import { getAtPath, pointerSegments, sameData, setAtPath, shortHash, unresolvedHidden, type HiddenChoice } from '@/lib/versionValue'
import { collectionDescription, collectionTitle, collectionTitleOf } from '@/lib/labels'

export default function RecordFormPage({ mode }: { mode: 'create' | 'edit' }) {
  const { collection } = useParams()
  const id = idFromPath(useLocation().pathname)
  const col = useCollection(collection)
  const { meta } = useMeta()
  if (!col) return <NotFound />
  const base = `/c/${encodeURIComponent(col.name)}`
  if (!canEdit(meta)) {
    return (
      <div>
        <PageHeader title={collectionTitle(col)} />
        <Alert>
          <Lock />
          <AlertTitle>{t.user.readOnly}</AlertTitle>
          <AlertDescription>{t.form.readOnlyBlocked}</AlertDescription>
        </Alert>
        <Button variant="outline" className="mt-4" render={<Link to={base} />}>
          {t.notFound.backToList}
        </Button>
      </div>
    )
  }
  if (mode === 'create') return <Editor key="new" col={col} mode="create" />
  return <EditLoader key={col.name + '/' + id} col={col} id={id ?? ''} />
}

function EditLoader({ col, id }: { col: Collection; id: string }) {
  const { query, result } = useOne<LedgerRecord>({ resource: col.name, id, queryOptions: { retry: false } })
  const base = `/c/${encodeURIComponent(col.name)}`
  if (query.isLoading) return <Skeleton className="h-64 w-full" />
  if (!result) {
    return (
      <NotFound title={t.notFound.recordTitle} body={t.notFound.recordBody} backTo={base} backLabel={t.notFound.backToList} />
    )
  }
  return <Editor col={col} mode="edit" id={id} initial={result} />
}

function ConflictPanel({
  err,
  col,
  mode,
  onReload,
  onKeepMine,
}: {
  err: ApiError
  col: Collection
  mode: 'create' | 'edit'
  onReload: () => void
  onKeepMine: () => void
}) {
  const cur = err.current
  const text = cur === null ? t.errors.conflictDeleted : mode === 'create' ? t.errors.conflictExists : t.errors.conflictChanged
  return (
    <Alert variant="destructive" className="mb-4">
      <AlertTriangle />
      <AlertTitle>{t.errors.conflictTitle}</AlertTitle>
      <AlertDescription>
        <p>{text}</p>
        {cur && (
          <div className="mt-3 rounded-md border bg-background/60 p-3 text-foreground">
            <div className="mb-1 text-xs font-medium text-muted-foreground">{t.errors.currentVersion}</div>
            <dl className="grid grid-cols-[minmax(5rem,9rem)_minmax(0,1fr)] gap-x-4 gap-y-1 text-sm">
              {schemaProps(col)
                .filter(([k]) => cur.data[k] !== undefined)
                .map(([k]) => (
                  <div key={k} className="contents">
                    <dt className="text-muted-foreground">{fieldTitle(col, k)}</dt>
                    <dd className="break-words">{str(cur.data[k])}</dd>
                  </div>
                ))}
            </dl>
          </div>
        )}
        <div className="mt-3 flex flex-wrap gap-2">
          {cur && mode === 'edit' && (
            <>
              <Button size="sm" variant="outline" onClick={onReload}>
                {t.errors.reload}
              </Button>
              <Button size="sm" variant="outline" onClick={onKeepMine}>
                {t.errors.overwrite}
              </Button>
            </>
          )}
          {cur && mode === 'create' && (
            <Button size="sm" variant="outline" render={<Link to={recordHref(col.name, cur.id)} />}>
              {recordLabel(col, cur)}
            </Button>
          )}
        </div>
      </AlertDescription>
    </Alert>
  )
}

function Editor({
  col,
  mode,
  id,
  initial,
}: {
  col: Collection
  mode: 'create' | 'edit'
  id?: string
  initial?: LedgerRecord
}) {
  const navigate = useNavigate()
  const afterWrite = useAfterWrite()
  const { meta, byName } = useMeta()
  const managedBy = mode === 'edit' ? moduleFor(meta, col.name, initial?.data.source) : undefined
  const [sp] = useSearchParams()
  // a version that could not be restored as it is arrives here to be fixed and saved as an ordinary edit
  const restore = (useLocation().state as { restore?: RestoreDraft } | null)?.restore
  // where the person came from, for a record added from another record's page
  const returnTo = mode === 'create' ? recordReturn(sp.get(RETURN_PARAM), byName) : undefined
  const [data, setData] = useState<Record<string, unknown>>(() => {
    if (restore) return structuredClone(restore.data)
    if (initial) return structuredClone(initial.data)
    // ?field=value pre-fills a new record ("add related" on a detail page, "New record" for a certificate)
    return prefillData(sp, col.schema.properties ?? {}, RETURN_PARAM)
  })
  // what counts as unchanged: the form as it was opened, with the defaults it fills in by itself
  const [baseline, setBaseline] = useState(data)
  const edited = useRef(false)
  const [pendingText, setPendingText] = useState(false)
  // where to go after a save
  const [leaveTo, setLeaveTo] = useState<string | null>(null)
  const [hash, setHash] = useState(initial?.hash ?? '')
  // what was decided about each value the old version hid
  const [choices, setChoices] = useState<Record<string, HiddenChoice>>({})
  const hiddenPaths = restore?.hiddenPaths ?? []
  const undecided = restore ? unresolvedHidden(hiddenPaths, choices, data, restore.data) : []
  const [serverErrors, setServerErrors] = useState<CheckError[]>(() => restore?.issues ?? [])
  // the problems of an old version, shown before anything was sent
  const [fromRestore, setFromRestore] = useState(() => !!restore?.issues?.length)
  const [conflict, setConflict] = useState<ApiError | null>(null)
  const [banner, setBanner] = useState<string | null>(null)
  // the server held the write: it looks like a secret (heuristic); the editor may confirm it is not
  const [hold, setHold] = useState<SecretHold | null>(null)
  const [clientInvalid, setClientInvalid] = useState<string[] | null>(null)
  const alertsRef = useRef<HTMLDivElement>(null)
  const showAlerts = () => requestAnimationFrame(() => alertsRef.current?.scrollIntoView({ block: 'center', behavior: 'smooth' }))
  const create = useCreate()
  const update = useUpdate()
  const pending = create.mutation.isPending || update.mutation.isPending
  const base = `/c/${encodeURIComponent(col.name)}`
  const cancelTo = returnTo ?? (mode === 'edit' && id !== undefined ? `${base}/${encodeURIComponent(id)}` : base)
  const dirty = !leaveTo && (!sameData(data, baseline) || pendingText || Object.keys(choices).length > 0)
  // after the guard has seen that nothing is left to lose
  useEffect(() => {
    if (leaveTo) void navigate(leaveTo, { replace: true })
  }, [leaveTo, navigate])

  // the record's validation problems, until the field they are about is changed
  const check = useRecordIssues(col.name, mode === 'edit' && !restore ? id : undefined)
  const checkIssues = useMemo(
    () =>
      check.issues.filter((e) => {
        const top = issueTarget(e)[0]
        return top === undefined || sameData(data[top], baseline[top])
      }),
    [check.issues, data, baseline],
  )
  const [attempted, setAttempted] = useState(false)
  const wanted = mode === 'edit' ? (sp.get('field') ?? '') : ''
  const focusPath = useMemo(() => (check.issues.length ? pointerSegments(wanted) : undefined), [check.issues, wanted])
  const problemsRef = useRef<HTMLDivElement>(null)
  const focusProblems = useCallback(() => problemsRef.current?.focus(), [])

  const onDone = (res: any) => {
    const r = res.data as { id: string; commit?: string; pullRequest?: boolean }
    if (r.pullRequest) toast.info(t.inline.pr)
    else toast.success(mode === 'create' ? t.form.created(r.commit ?? '') : t.form.saved(r.commit ?? ''))
    void afterWrite()
    setLeaveTo(afterSaveHref({ collection: col.name, id: mode === 'edit' ? id : undefined, savedId: r.id, pr: r.pullRequest, returnTo }))
  }
  const onError = (e: unknown, sent: unknown) => {
    setServerErrors([])
    setConflict(null)
    setBanner(null)
    setHold(e instanceof ApiError && e.code === 'secret_suspected' ? { sent, ticked: false } : null)
    showAlerts()
    if (e instanceof ApiError) {
      if (e.statusCode === 422) return setServerErrors(e.errors.length ? e.errors : [{ message: e.message }])
      if (e.statusCode === 409) return setConflict(e)
    }
    setBanner(errorMessage(e))
  }

  const submit = (d: Record<string, unknown>) => {
    if (restore && unresolvedHidden(hiddenPaths, choices, d, restore.data).length > 0) {
      setBanner(t.history.hiddenBlocked)
      showAlerts()
      return
    }
    setAttempted(true)
    setFromRestore(false)
    setClientInvalid(null)
    setServerErrors([])
    setConflict(null)
    setBanner(null)
    const opts = { successNotification: false as const, errorNotification: false as const }
    const confirm = holdConfirmed(hold, d) ? { confirm_not_secret: true } : {}
    const done = { onSuccess: onDone, onError: (e: unknown) => onError(e, d) }
    if (mode === 'create') {
      create.mutate({ resource: col.name, values: { data: d, ...confirm }, ...opts }, done)
    } else {
      update.mutate({ resource: col.name, id: id!, values: { data: d, hash, ...confirm }, ...opts }, done)
    }
  }

  const title = mode === 'create' ? t.form.createTitle(collectionTitle(col)) : t.form.editTitle(initial ? recordLabel(col, initial) : collectionTitle(col))

  return (
    <div className="mx-auto max-w-3xl">
      <PageHeader
        eyebrow={
          <span className="flex items-center gap-1">
            <Link to={base} className="hover:text-foreground hover:underline">
              {collectionTitle(col)}
            </Link>
            <ChevronRight className="size-3" />
          </span>
        }
        title={title}
        description={collectionDescription(col)}
      />

      {managedBy && (
        <Alert className="mb-4">
          <AlertTriangle />
          <AlertTitle>{t.expiryForm.moduleTitle}</AlertTitle>
          <AlertDescription>
            {managedBy.type === 'certs' ? (
              // the certificate sync writes only after a check that succeeds
              <>
                <p>{t.modules.certs.recordNotice(managedBy.name, managedBy.fields.map((f) => fieldTitle(col, f)).join(t.common.listSep))}</p>
                {meta.user?.canAdmin && (
                  <Link to={certCheckHref(managedBy.name, id!)} className="underline underline-offset-2 hover:text-foreground">
                    {t.modules.certs.recordNoticeLink}
                  </Link>
                )}
              </>
            ) : (
              t.expiryForm.moduleBody(managedBy.name, managedBy.fields.map((f) => fieldTitle(col, f)).join(t.common.listSep))
            )}
          </AlertDescription>
        </Alert>
      )}
      {restore && (
        <Alert className="mb-4">
          <AlertTriangle />
          <AlertTitle>{t.history.needsEditTitle}</AlertTitle>
          <AlertDescription>
            <p>{t.history.needsEdit(shortHash(restore.commit))}</p>
            {restore.hiddenPaths.length > 0 && <p className="mt-1">{t.history.needsEditHidden(restore.hiddenPaths.length)}</p>}
          </AlertDescription>
        </Alert>
      )}
      {restore && hiddenPaths.length > 0 && (
        <Alert className="mb-4">
          <AlertTriangle />
          <AlertTitle>{t.history.hiddenTitle}</AlertTitle>
          <AlertDescription>
            <p>{t.history.hiddenBody}</p>
            <ul className="mt-2 space-y-2">
              {hiddenPaths.map((p) => {
                const segs = pointerSegments(p)
                const entered = !undecided.includes(p) && !choices[p]
                const state = choices[p] ?? (entered ? 'entered' : 'pending')
                return (
                  <li key={p} className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
                    <code className="min-w-0 font-mono text-xs break-all">{segs.length ? segs.join(' › ') : t.history.hiddenWhole}</code>
                    <span className="text-xs">{t.history.hiddenState[state]}</span>
                    {mode === 'edit' && (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        onClick={() => {
                          edited.current = true
                          setData((d) => setAtPath(d, segs, getAtPath(initial?.data, segs)))
                          setChoices((c) => ({ ...c, [p]: 'keep' }))
                        }}
                      >
                        {t.history.hiddenKeep}
                      </Button>
                    )}
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        edited.current = true
                        setData((d) => setAtPath(d, segs, getAtPath(restore.data, segs)))
                        setChoices((c) => ({ ...c, [p]: 'empty' }))
                      }}
                    >
                      {t.history.hiddenEmpty}
                    </Button>
                  </li>
                )
              })}
            </ul>
          </AlertDescription>
        </Alert>
      )}
      {!attempted && <RecordIssues col={col} issues={checkIssues} alertRef={problemsRef} />}
      {wanted && check.settled && check.issues.length === 0 && (
        <p role="status" className="mb-4 rounded-md border bg-muted/40 px-3 py-2 text-sm">
          {t.problems.gone}
        </p>
      )}
      <div ref={alertsRef} className="scroll-mt-20" />
      {conflict && (
        <ConflictPanel
          err={conflict}
          col={col}
          mode={mode}
          onReload={() => {
            if (conflict.current) {
              const current = structuredClone(conflict.current.data)
              edited.current = false
              setData(current)
              setBaseline(current)
              setChoices({})
              setHash(conflict.current.hash)
            }
            setConflict(null)
          }}
          onKeepMine={() => {
            if (conflict.current) {
              edited.current = true
              setBaseline(structuredClone(conflict.current.data))
              setHash(conflict.current.hash)
            }
            setConflict(null)
          }}
        />
      )}
      {banner && (
        <Alert variant="destructive" className="mb-4">
          <AlertTriangle />
          <AlertTitle>{t.errors.generic}</AlertTitle>
          <AlertDescription>{banner}</AlertDescription>
        </Alert>
      )}
      {serverErrors.length > 0 && (
        <Alert variant="destructive" className="mb-4">
          <AlertTriangle />
          <AlertTitle>{hold ? t.errors.suspectedTitle : fromRestore ? t.history.issuesTitle : t.errors.summaryTitle}</AlertTitle>
          <AlertDescription>
            <p>{hold ? t.errors.suspectedBody : fromRestore ? t.history.issuesBody : t.errors.summaryBody}</p>
            {/* a changed record is a new question: it has to be sent once more first */}
            {hold && sameData(hold.sent, data) && (
              <div className="mt-2 flex items-center gap-2">
                <Checkbox id="not-a-secret" checked={hold.ticked} onCheckedChange={(v) => setHold({ ...hold, ticked: v === true })} />
                <Label htmlFor="not-a-secret">{t.errors.notASecret}</Label>
              </div>
            )}
            <CappedList
              className="mt-2 list-disc space-y-0.5 pl-5"
              items={serverErrors.map((e) => {
                const own = !e.collection || e.collection === col.name
                const other = e.collection ? byName.get(e.collection) : undefined
                const f = own ? pointerToPath(e.path)[0] : undefined
                return (
                  <>
                    {!own && (
                      <span className="font-medium">
                        {collectionTitleOf(other, e.collection ?? '')}
                        {e.id ? ` ${displayId(e.id)}` : ''}{t.common.colon}
                      </span>
                    )}
                    {f && <span className="font-medium">{fieldTitle(col, f)}{t.common.colon}</span>}
                    {issueText(e, meta.collections)}
                  </>
                )
              })}
            />
          </AlertDescription>
        </Alert>
      )}
      {clientInvalid && (
        <Alert variant="destructive" className="mb-4">
          <AlertTriangle />
          <AlertDescription>
            <p>{t.form.clientInvalid}</p>
            {clientInvalid.length > 0 && (
              <CappedList className="mt-2 list-disc space-y-0.5 pl-5" items={clientInvalid} />
            )}
          </AlertDescription>
        </Alert>
      )}

      <Card className="rb-form">
        <CardContent>
          <RecordForm
            col={col}
            formId="rb-record-form"
            formData={data}
            onChange={(d, byUser) => {
              if (byUser) edited.current = true
              else if (!edited.current) setBaseline(d)
              setData(d)
            }}
            onSubmit={submit}
            checkIssues={checkIssues}
            focusPath={focusPath}
            onFocusMissing={focusProblems}
            onPending={setPendingText}
            onInvalid={(messages) => {
              setAttempted(true)
              setClientInvalid(messages)
              showAlerts()
            }}
            serverErrors={serverErrors}
            disabled={pending}
          />
        </CardContent>
      </Card>

      <div className="sticky bottom-0 z-20 -mx-4 mt-4 flex items-center justify-end gap-2 border-t bg-background/90 px-4 py-3 backdrop-blur sm:-mx-6 sm:px-6">
        <Button variant="ghost" render={<Link to={cancelTo} />}>
          {t.form.cancel}
        </Button>
        <Button type="submit" form="rb-record-form" disabled={pending || undecided.length > 0}>
          <Save /> {pending ? t.form.saving : t.form.save}
        </Button>
      </div>
      {/* no onRenew: record values can hold secrets and are not kept in the browser's storage */}
      <UnsavedGuard dirty={dirty} committing={pending && !leaveTo} />
    </div>
  )
}
