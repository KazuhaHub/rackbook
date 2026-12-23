import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link, useLocation, useNavigate, useParams, useSearchParams } from 'react-router'
import { useDelete, useOne } from '@refinedev/core'
import { toast } from 'sonner'
import { ChevronRight, Pencil, Trash2 } from 'lucide-react'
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
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsIndicator, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { BackrefTable } from '@/components/BackrefTable'
import { CollectionIcon } from '@/components/CollectionIcon'
import { CappedList } from '@/components/CappedList'
import { CellValue } from '@/components/CellValue'
import { NotFound, PageHeader } from '@/components/common'
import { HistoryCard } from '@/components/HistoryCard'
import { RecordIssues } from '@/components/RecordIssues'
import { t } from '@/i18n'
import { ApiError, errorMessage } from '@/lib/api'
import { pickTab, splitGeneric, tabHash, type GenericRule } from '@/lib/backrefs'
import { useRefLookups } from '@/lib/hooks'
import { issueTarget, issueText, placeOf } from '@/lib/issues'
import { canEdit, fieldTitle, idFromPath, recordHref, recordLabel, schemaProps, sourceLabel, str } from '@/lib/ledger'
import { backrefTitle, collectionTitle, collectionTitleOf, fieldDescription } from '@/lib/labels'
import { displayId } from '@/lib/recordId'
import { pointerSegments } from '@/lib/versionValue'
import { cn } from '@/lib/utils'
import type { Backref, Collection, LedgerRecord, RecordWithBackrefs } from '@/lib/types'
import { useAfterWrite, useCollection, useMeta, useRecordIssues } from '@/providers/meta'

type BackTab = { key: string; col: Collection; backrefs: Backref[]; records: LedgerRecord[]; label: string; generic: boolean }

export default function RecordShow() {
  const { collection } = useParams()
  const id = idFromPath(useLocation().pathname)
  const col = useCollection(collection)
  if (!col || id === undefined) return <NotFound />
  return <Show key={col.name + '/' + id} col={col} id={id} />
}

function Show({ col, id }: { col: Collection; id: string }) {
  const { meta, byName } = useMeta()
  const navigate = useNavigate()
  const afterWrite = useAfterWrite()
  const lookups = useRefLookups(col)
  const editable = canEdit(meta)
  const [confirm, setConfirm] = useState(false)
  const [deleteError, setDeleteError] = useState<string | null>(null)
  const [blockedBy, setBlockedBy] = useState<{ collection: string; id: string; field: string }[]>([])
  const { query, result } = useOne<RecordWithBackrefs>({
    resource: col.name,
    id,
    queryOptions: { retry: false },
  })
  const del = useDelete()
  const { hash } = useLocation()
  const tabScroller = useRef<HTMLDivElement>(null)

  // keep the selected tab in view when the tab bar scrolls sideways (a shared link may name a tab off screen)
  useEffect(() => {
    const box = tabScroller.current
    const el = box?.querySelector<HTMLElement>('[role="tab"][data-active]')
    if (box && el) box.scrollLeft = Math.max(0, el.offsetLeft - (box.clientWidth - el.offsetWidth) / 2)
  }, [hash, query.isLoading])

  const { issues, settled } = useRecordIssues(col.name, id)
  // ?field=<JSON pointer> comes from the problems page: go to that field, or to the list of problems
  const [sp] = useSearchParams()
  const wanted = pointerSegments(sp.get('field') ?? '')[0]
  const focused = useRef<string>(undefined)
  const alertRef = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!wanted || !settled || query.isLoading || focused.current === wanted) return
    focused.current = wanted
    const el = document.getElementById(`rb-field-${wanted}`) ?? alertRef.current
    el?.scrollIntoView({ block: 'center' })
    el?.focus({ preventScroll: true })
  }, [wanted, settled, query.isLoading])

  const base = `/c/${encodeURIComponent(col.name)}`
  if (query.isLoading) {
    return (
      <div className="space-y-3">
        <Skeleton className="h-8 w-64" />
        <Skeleton className="h-48 w-full" />
        <Skeleton className="h-9 w-72" />
        <Skeleton className="h-40 w-full" />
      </div>
    )
  }
  if (query.isError || !result) {
    const notFound = query.error instanceof ApiError && query.error.statusCode === 404
    return notFound || !query.error ? (
      <NotFound title={t.notFound.recordTitle} body={t.notFound.recordBody} backTo={base} backLabel={t.notFound.backToList} />
    ) : (
      <NotFound title={t.errors.generic} body={errorMessage(query.error)} backTo={base} backLabel={t.notFound.backToList} />
    )
  }

  const rec = result
  const label = recordLabel(col, rec)
  const props = schemaProps(col)
  const showSource = 'source' in (col.schema.properties ?? {}) || rec.data.source !== undefined
  const extra = Object.keys(rec.data).filter((k) => !col.schema.properties?.[k])
  const backGroups = new Map<string, Backref[]>()
  for (const b of col.backrefs ?? []) backGroups.set(b.collection, [...(backGroups.get(b.collection) ?? []), b])

  // One tab per collection that references this record; the records that apply to every record
  // (a reference field holding an allowed literal such as "all") get their own tab after them.
  const own: BackTab[] = []
  const general: BackTab[] = []
  for (const [name, brs] of backGroups) {
    const other = byName.get(name)
    if (!other) continue
    const rules: GenericRule[] = []
    for (const b of brs) {
      const ref = (other.refs ?? []).find((x) => x.field === b.field)
      if (ref) rules.push({ field: b.field, allow: ref.allow ?? [], parentValue: str(rec.data[ref.toField]) })
    }
    const split = splitGeneric(rec.backrefs?.[name] ?? [], rules)
    const title = brs.map((b) => backrefTitle(b)).find(Boolean) || collectionTitle(other)
    if (split.own.length > 0 || split.generic.length === 0 || editable) {
      own.push({ key: tabHash({ collection: name, generic: false }).slice(1), col: other, backrefs: brs, records: split.own, label: title, generic: false })
    }
    if (split.generic.length > 0) {
      general.push({ key: tabHash({ collection: name, generic: true }).slice(1), col: other, backrefs: brs, records: split.generic, label: t.show.genericTab(title), generic: true })
    }
  }
  const tabs = [...own, ...general]
  const active = tabs[pickTab(hash, tabs.map((x) => ({ collection: x.col.name, generic: x.generic })))]

  /** The value of one field, marked and followed by its messages when it has problems. */
  const value = (field: string, shown: ReactNode) => {
    const own = issues.filter((e) => issueTarget(e)[0] === field)
    return (
      <dd id={`rb-field-${field}`} tabIndex={-1} className={cn('min-w-0 scroll-mt-20 rounded-sm text-sm outline-none focus-visible:ring-3 focus-visible:ring-ring/50', own.length > 0 && 'border-l-2 border-destructive pl-3')}>
        {shown}
        {own.length > 0 && (
          <CappedList
            className="mt-1 space-y-1 text-xs font-medium break-words text-destructive"
            items={own.map((e) => {
              // where inside the field, for a nested one
              const place = placeOf(issueTarget(e), col.schema, 1)
              return `${place ? place + t.common.colon : ''}${issueText(e, meta.collections)}`
            })}
          />
        )}
      </dd>
    )
  }

  const doDelete = (clearReferences = false) => {
    setDeleteError(null)
    del.mutate(
      { resource: col.name, id, values: { hash: rec.hash, clearReferences }, successNotification: false, errorNotification: false },
      {
        onSuccess: (res) => {
          setConfirm(false)
          void afterWrite()
          const r = res.data as { commit?: string; pullRequest?: boolean }
          if (r.pullRequest) {
            // the record is still there until the pull request is merged
            toast.info(t.inline.pr)
            return
          }
          // a collection without a key cannot list its deleted records
          const restorable = !!r.commit && !!col.key?.length
          toast.success(t.show.deleted(r.commit ?? ''), {
            duration: 10_000,
            description: clearReferences ? t.show.refsStayCleared : undefined,
            action: restorable ? { label: t.history.deleted.restore, onClick: () => void navigate(`${base}/-/deleted`, { state: { restore: id } }) } : undefined,
          })
          navigate(base)
        },
        onError: (e) => {
          const err = e as unknown
          // still referenced: list who points at it and offer to clear those references in the same commit
          if (err instanceof ApiError && err.code === 'referenced') setBlockedBy(err.body?.references ?? [])
          setDeleteError(errorMessage(e))
        },
      },
    )
  }

  return (
    <div>
      <PageHeader
        eyebrow={
          <span className="flex items-center gap-1">
            <Link to={base} className="hover:text-foreground hover:underline">
              {collectionTitle(col)}
            </Link>
            <ChevronRight className="size-3" />
          </span>
        }
        title={label}
        actions={
          editable && (
            <>
              <Button variant="outline" render={<Link to={`${base}/${encodeURIComponent(id)}/edit`} />}>
                <Pencil /> {t.show.edit}
              </Button>
              <Button
                variant="destructive"
                onClick={() => {
                  // what an earlier attempt found is not carried into this one
                  setBlockedBy([])
                  setDeleteError(null)
                  setConfirm(true)
                }}
              >
                <Trash2 /> {t.show.delete}
              </Button>
            </>
          )
        }
      />

      <RecordIssues col={col} issues={issues} linked={editable} alertRef={alertRef} />

      <div className="grid grid-cols-[minmax(0,1fr)] gap-5 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <Card className="min-w-0">
          <CardHeader>
            <CardTitle>{t.show.fields}</CardTitle>
          </CardHeader>
          <CardContent>
            <dl className="grid gap-x-8 gap-y-5 sm:grid-cols-[minmax(7rem,12rem)_minmax(0,1fr)]">
              {props.map(([field, schema]) => (
                <div key={field} className="contents">
                  <dt className="text-sm text-muted-foreground" title={fieldDescription(schema) || field}>
                    {fieldTitle(col, field)}
                  </dt>
                  {value(field, <CellValue value={rec.data[field]} lookup={lookups[field]} variant="detail" schema={schema} />)}
                </div>
              ))}
              {extra.map((field) => (
                <div key={field} className="contents">
                  <dt className="font-mono text-xs text-muted-foreground" title={t.show.extraFields}>
                    {field}
                  </dt>
                  {value(field, <CellValue value={rec.data[field]} variant="detail" />)}
                </div>
              ))}
            </dl>
          </CardContent>
        </Card>

        {/* beside the fields on a wide screen, last on a narrow one, so that the related records follow the fields */}
        <div className="order-last self-start rounded-xl border p-4 text-xs text-muted-foreground xl:order-none">
          {showSource && (
            <div className="flex items-center justify-between gap-3 py-0.5">
              <span>{t.expiring.source}</span>
              <Badge variant="outline">{sourceLabel(rec.data.source)}</Badge>
            </div>
          )}
          <div className="flex justify-between gap-3 py-0.5">
            <span>{t.show.id}</span>
            <span className="min-w-0 truncate font-mono" title={displayId(rec.id)}>{displayId(rec.id)}</span>
          </div>
          <div className="flex justify-between gap-3 py-0.5">
            <span>{t.show.hash}</span>
            <span className="font-mono">{rec.hash}</span>
          </div>
        </div>

        {active && (
          <section aria-label={t.show.backrefs} className="min-w-0 xl:col-span-2">
            <Card>
              <CardContent>
                <Tabs value={active.key} onValueChange={(v) => navigate({ hash: '#' + String(v) }, { replace: true })}>
                  <div ref={tabScroller} className="-mx-1 overflow-x-auto px-1 pb-1">
                    <TabsList className="w-max">
                      <TabsIndicator />
                      {tabs.map((x) => (
                        <TabsTrigger key={x.key} value={x.key}>
                          {!x.generic && <CollectionIcon col={x.col} className="size-4 text-muted-foreground" />}
                          {x.label}
                          <Badge variant="secondary" className="px-1.5 tabular-nums">
                            {x.records.length}
                          </Badge>
                        </TabsTrigger>
                      ))}
                    </TabsList>
                  </div>
                  <TabsContent value={active.key}>
                    <BackrefTable
                      key={active.key}
                      col={active.col}
                      backrefs={active.backrefs}
                      records={active.records}
                      parent={rec}
                      editable={editable}
                      generic={active.generic}
                      returnTo={`${recordHref(col.name, rec.id)}#${active.key}`}
                      onChanged={() => void query.refetch()}
                    />
                  </TabsContent>
                </Tabs>
              </CardContent>
            </Card>
          </section>
        )}

        <div className="min-w-0 xl:col-span-2">
          <HistoryCard col={col} id={id} hash={rec.hash} editable={editable} onRestored={() => void query.refetch()} />
        </div>
      </div>

      <AlertDialog
        open={confirm}
        onOpenChange={(o) => {
          setConfirm(o)
          if (!o) {
            setBlockedBy([])
            setDeleteError(null)
          }
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t.show.deleteTitle}</AlertDialogTitle>
            <AlertDialogDescription>{t.show.deleteBody(label)}</AlertDialogDescription>
          </AlertDialogHeader>
          {deleteError && (
            <div className="space-y-2 rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
              <p>{blockedBy.length ? t.refs.deleteBlockedTitle : deleteError}</p>
              {blockedBy.length > 0 && (
                <>
                  <p className="text-xs text-foreground/80">{t.refs.deleteBlockedBody}</p>
                  <ul className="max-h-40 space-y-1 overflow-y-auto text-xs">
                    {blockedBy.map((r) => (
                      <li key={`${r.collection}/${r.id}/${r.field}`}>
                        <Link to={recordHref(r.collection, r.id)} className="font-mono text-brand hover:underline" onClick={() => setConfirm(false)}>
                          {collectionTitleOf(byName.get(r.collection), r.collection)} · {displayId(r.id)}
                        </Link>
                        <span className="text-muted-foreground"> {t.common.paren(fieldTitle(byName.get(r.collection) ?? col, r.field))}</span>
                      </li>
                    ))}
                  </ul>
                  <p className="text-xs text-muted-foreground">{t.refs.clearHint}</p>
                </>
              )}
            </div>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel>{t.show.cancel}</AlertDialogCancel>
            {blockedBy.length > 0 ? (
              <Button variant="destructive" disabled={del.mutation.isPending} onClick={() => doDelete(true)}>
                {del.mutation.isPending ? t.show.deleting : t.refs.clearAndDelete}
              </Button>
            ) : (
              <Button variant="destructive" disabled={del.mutation.isPending} onClick={() => doDelete()}>
                {del.mutation.isPending ? t.show.deleting : t.show.deleteConfirm}
              </Button>
            )}
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
