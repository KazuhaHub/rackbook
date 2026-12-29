import { Fragment, useState } from 'react'
import { Link } from 'react-router'
import { Copy, KeyRound, Plus, ShieldAlert, Trash2 } from 'lucide-react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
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
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { ActionError } from '@/components/ActionError'
import { EmptyState, PageHeader } from '@/components/common'
import { DataTable, DetailsTd, DetailsTh, Facts, PanelRow, ROW, rowToggle, Td, Th, Thead, useOpenRows } from '@/components/DataTable'
import { t } from '@/i18n'
import { formatDate, formatDateTime } from '@/i18n/format'
import { apiFetch, errorMessage } from '@/lib/api'
import type { ApiToken, CreatedToken } from '@/lib/types'
import { useMeta } from '@/providers/meta'
import { collectionTitle, collectionTitleOf } from '@/lib/labels'
import { cn } from '@/lib/utils'

type List = { tokens: ApiToken[]; mcpUrl: string }

const field = 'h-9 w-full rounded-lg border border-input bg-transparent px-3 text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50'

function when(s?: string) {
  if (!s) return '—'
  const d = new Date(s)
  return Number.isNaN(d.getTime()) ? s : formatDateTime(d)
}

function day(s: string) {
  const d = new Date(s)
  return Number.isNaN(d.getTime()) ? s : formatDate(d)
}

function CopyBox({ label, value }: { label: string; value: string }) {
  return (
    <div className="space-y-1.5">
      <div className="flex items-center justify-between">
        <Label>{label}</Label>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          onClick={() => navigator.clipboard.writeText(value).then(() => toast.success(t.tokens.copied))}
        >
          <Copy /> {t.tokens.copy}
        </Button>
      </div>
      <pre className="max-h-48 overflow-auto rounded-lg border bg-muted/50 p-3 font-mono text-xs break-all whitespace-pre-wrap">{value}</pre>
    </div>
  )
}

function CreateDialog({ open, onOpenChange, onCreated }: { open: boolean; onOpenChange: (o: boolean) => void; onCreated: (c: CreatedToken) => void }) {
  const { meta } = useMeta()
  const [name, setName] = useState('')
  const [scope, setScope] = useState<'read' | 'write'>('read')
  const [cols, setCols] = useState<string[]>([])
  const [acts, setActs] = useState<string[]>([])
  const [mode, setMode] = useState<'pr' | 'push'>('pr')
  const [days, setDays] = useState(90)
  const toggle = (list: string[], set: (v: string[]) => void, v: string) => set(list.includes(v) ? list.filter((x) => x !== v) : [...list, v])
  const write = scope === 'write'
  const m = useMutation({
    mutationFn: () =>
      apiFetch<CreatedToken>('/admin/tokens', {
        method: 'POST',
        body: JSON.stringify({
          name: name.trim(),
          scope,
          collections: write ? cols : [],
          actions: write ? acts : [],
          writeMode: write ? mode : '',
          expiresDays: days,
        }),
      }),
    onSuccess: (c) => {
      setName('')
      setCols([])
      setActs([])
      setMode('pr')
      setScope('read')
      onCreated(c)
    },
  })
  // not while the request runs: the secret in its answer would be lost
  const changeOpen = (o: boolean) => {
    if (m.isPending) return
    if (!o) m.reset()
    onOpenChange(o)
  }
  const pushNeedsCols = write && mode === 'push' && cols.length === 0
  return (
    <Dialog open={open} onOpenChange={changeOpen}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{t.tokens.create}</DialogTitle>
          <DialogDescription>{t.tokens.description}</DialogDescription>
        </DialogHeader>
        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault()
            m.mutate()
          }}
        >
          <div className="space-y-1.5">
            <Label htmlFor="tk-name">{t.tokens.name}</Label>
            <Input id="tk-name" value={name} onChange={(e) => setName(e.target.value)} placeholder="ci-bot" autoComplete="off" required />
            <p className="text-xs text-muted-foreground">{t.tokens.nameHint}</p>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <Label htmlFor="tk-scope">{t.tokens.scope}</Label>
              <select id="tk-scope" className={field} value={scope} onChange={(e) => setScope(e.target.value as 'read' | 'write')}>
                <option value="read">{t.tokens.scopes.read}</option>
                <option value="write">{t.tokens.scopes.write}</option>
              </select>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="tk-exp">{t.tokens.expires}</Label>
              <select id="tk-exp" className={field} value={days} onChange={(e) => setDays(Number(e.target.value))}>
                {t.tokens.expiresOptions.map((o) => (
                  <option key={o.days} value={o.days}>
                    {o.label}
                  </option>
                ))}
              </select>
            </div>
          </div>
          {write && (
            <>
              <p className="text-xs text-muted-foreground">{t.tokens.scopeHint}</p>
              <fieldset className="space-y-1.5">
                <legend className="mb-1.5 text-sm font-medium">{t.tokens.collections}</legend>
                <div className="flex flex-wrap gap-x-4 gap-y-1.5">
                  {meta.collections.map((c) => (
                    <label key={c.name} className="flex items-center gap-1.5 text-sm">
                      <input type="checkbox" checked={cols.includes(c.name)} onChange={() => toggle(cols, setCols, c.name)} /> {collectionTitle(c)}
                    </label>
                  ))}
                </div>
              </fieldset>
              <fieldset className="space-y-1.5">
                <legend className="mb-1.5 text-sm font-medium">{t.tokens.actions}</legend>
                <div className="flex flex-wrap gap-x-4 gap-y-1.5">
                  {Object.entries(t.tokens.actionNames).map(([k, label]) => (
                    <label key={k} className="flex items-center gap-1.5 text-sm">
                      <input type="checkbox" checked={acts.includes(k)} onChange={() => toggle(acts, setActs, k)} /> {label}
                    </label>
                  ))}
                </div>
              </fieldset>
              <div className="space-y-1.5">
                <Label htmlFor="tk-mode">{t.tokens.writeMode}</Label>
                <select id="tk-mode" className={field} value={mode} onChange={(e) => setMode(e.target.value as 'pr' | 'push')}>
                  <option value="pr">{t.tokens.writeModes.pr}</option>
                  <option value="push">{t.tokens.writeModes.push}</option>
                </select>
                {pushNeedsCols && <p className="text-xs text-destructive">{t.tokens.pushNeedsCollections}</p>}
              </div>
            </>
          )}
          <ActionError error={m.error} again={t.tokens.submit} />
          <DialogFooter>
            <Button type="button" variant="outline" disabled={m.isPending} onClick={() => changeOpen(false)}>
              {t.tokens.cancel}
            </Button>
            <Button type="submit" disabled={m.isPending || !name.trim() || pushNeedsCols}>
              {m.isPending ? t.tokens.submitting : t.tokens.submit}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function SecretDialog({ created, onClose }: { created: CreatedToken | null; onClose: () => void }) {
  // only "I've saved it" closes it: the token cannot be shown again
  return (
    <Dialog open={!!created} onOpenChange={() => {}}>
      <DialogContent showCloseButton={false} className="max-h-[90svh] overflow-y-auto sm:max-w-xl">
        {created && (
          <>
            <DialogHeader>
              <DialogTitle>{t.tokens.secretTitle}</DialogTitle>
              <DialogDescription>{t.tokens.secretBody}</DialogDescription>
            </DialogHeader>
            <div className="space-y-4">
              <CopyBox label={t.tokens.secret} value={created.secret} />
              <CopyBox label={t.tokens.mcpSnippet} value={JSON.stringify(created.snippet, null, 2)} />
              <CopyBox label={t.tokens.claudeCode} value={created.claudeCode} />
              {created.pullRequest && <p className="text-sm text-muted-foreground">{t.tokens.prNotice}</p>}
            </div>
            <DialogFooter>
              <Button onClick={onClose}>{t.tokens.done}</Button>
            </DialogFooter>
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}

export default function Tokens() {
  const qc = useQueryClient()
  const { byName } = useMeta()
  const q = useQuery({ queryKey: ['rb', 'tokens'], queryFn: () => apiFetch<List>('/admin/tokens') })
  const [creating, setCreating] = useState(false)
  const [created, setCreated] = useState<CreatedToken | null>(null)
  const [revoking, setRevoking] = useState<ApiToken | null>(null)
  const [error, setError] = useState('')
  const rows = useOpenRows()
  const revoke = useMutation({
    mutationFn: (n: string) => apiFetch('/admin/tokens/' + encodeURIComponent(n), { method: 'DELETE' }),
    onSuccess: (_, n) => {
      toast.success(t.tokens.revoked(n))
      setRevoking(null)
      qc.invalidateQueries({ queryKey: ['rb', 'tokens'] })
    },
    onError: (e) => setError(errorMessage(e)),
  })
  const tokens = q.data?.tokens ?? []

  return (
    <div>
      <PageHeader
        title={t.tokens.title}
        description={t.tokens.description}
        actions={
          <Button size="sm" onClick={() => setCreating(true)}>
            <Plus /> {t.tokens.create}
          </Button>
        }
      />
      {q.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : q.isError ? (
        <EmptyState icon={<ShieldAlert className="size-8" />} title={t.errors.generic} body={errorMessage(q.error)} />
      ) : tokens.length === 0 ? (
        <EmptyState icon={<KeyRound className="size-8" />} title={t.tokens.empty} body={t.tokens.emptyBody} />
      ) : (
        <DataTable label={t.tokens.title}>
          <Thead>
            <Th>{t.tokens.name}</Th>
            <Th className="w-24">{t.tokens.statusLabel}</Th>
            <Th from="2xl" className="w-32">
              {t.tokens.scope}
            </Th>
            <Th from="2xl" className="w-32">
              {t.tokens.expiresAt}
            </Th>
            <Th from="4xl" className="w-32">
              <span title={t.tokens.lastUsedHint}>{t.tokens.lastUsed}</span>
            </Th>
            <DetailsTh />
          </Thead>
          <tbody>
            {tokens.map((k, i) => {
              const open = rows.isOpen(k.name)
              const panel = `token-${i}`
              const warnings = k.warnings.map((w) => t.tokens.warnings[w] ?? w)
              const warned = `${t.tokens.warningsLabel}${t.common.colon}${warnings.join(t.common.listSep)}`
              const status = <Badge variant={k.status === 'active' ? 'secondary' : 'outline'}>{t.tokens.status[k.status]}</Badge>
              const never = t.tokens.expiresOptions[0].label
              const limits =
                k.scope === 'write' ? (
                  <>
                    <div>{k.collections?.length ? k.collections.map((c) => collectionTitleOf(byName.get(c), c)).join(t.common.listSep) : t.tokens.allCollections}</div>
                    <div className="text-muted-foreground">
                      {(k.actions?.length ? k.actions : ['create', 'update', 'delete']).map((a) => t.tokens.actionNames[a] ?? a).join(' / ')}
                      {' · '}
                      {k.writeMode === 'push' ? t.tokens.writeModesShort.push : t.tokens.writeModesShort.pr}
                    </div>
                  </>
                ) : undefined
              return (
                <Fragment key={k.name}>
                  <tr className={cn(ROW, 'cursor-pointer hover:bg-muted/50')} {...rowToggle(() => rows.toggle(k.name))}>
                    <Td plain>
                      <span className="min-w-0 truncate font-medium" title={k.name}>
                        {k.name}
                      </span>
                      {warnings.length > 0 && (
                        <span className="shrink-0" title={warned}>
                          <ShieldAlert aria-hidden className="size-4 text-amber-600 dark:text-amber-400" />
                          <span className="sr-only">{warned}</span>
                        </span>
                      )}
                    </Td>
                    <Td title={t.tokens.status[k.status]}>{status}</Td>
                    <Td from="2xl">{t.tokens.scopes[k.scope]}</Td>
                    <Td from="2xl" title={k.expires ? when(k.expires) : never}>
                      {k.expires ? day(k.expires) : never}
                    </Td>
                    <Td from="4xl" title={`${k.lastUsed ? when(k.lastUsed) : t.tokens.never} · ${t.tokens.lastUsedHint}`}>
                      {k.lastUsed ? day(k.lastUsed) : t.tokens.never}
                    </Td>
                    <DetailsTd open={open} panel={panel} name={k.name} onToggle={() => rows.toggle(k.name)} />
                  </tr>
                  <PanelRow id={panel} open={open} colSpan={6}>
                    {warnings.map((w) => (
                      <p key={w} className="flex items-start gap-1.5 break-words text-amber-700 dark:text-amber-400">
                        <ShieldAlert aria-hidden className="mt-0.5 size-3.5 shrink-0" /> <span className="min-w-0">{w}</span>
                      </p>
                    ))}
                    <Facts
                      items={[
                        [t.tokens.name, <span className="break-all">{k.name}</span>],
                        [t.tokens.statusLabel, status],
                        [t.tokens.prefix, <span className="font-mono">{k.prefix}…</span>],
                        [
                          t.tokens.module,
                          k.module && (
                            <Link to={`/modules/${encodeURIComponent(k.module)}`} className="underline underline-offset-2" title={t.tokens.moduleHint(k.module)}>
                              {k.module}
                            </Link>
                          ),
                        ],
                        [t.tokens.scope, t.tokens.scopes[k.scope]],
                        [t.tokens.limits, limits],
                        [t.tokens.createdBy, k.createdBy && <span className="break-all">{k.createdBy}</span>],
                        [t.tokens.created, when(k.created)],
                        [t.tokens.expiresAt, k.expires ? when(k.expires) : never],
                        [t.tokens.lastUsed, k.lastUsed ? when(k.lastUsed) : t.tokens.never],
                      ]}
                    />
                    {k.status === 'active' && (
                      <Button variant="outline" size="sm" aria-label={`${t.tokens.revoke}${t.common.colon}${k.name}`} onClick={() => (setError(''), setRevoking(k))}>
                        <Trash2 /> {t.tokens.revoke}
                      </Button>
                    )}
                  </PanelRow>
                </Fragment>
              )
            })}
          </tbody>
        </DataTable>
      )}
      <CreateDialog
        open={creating}
        onOpenChange={setCreating}
        onCreated={(c) => {
          setCreating(false)
          setCreated(c)
          qc.invalidateQueries({ queryKey: ['rb', 'tokens'] })
        }}
      />
      <SecretDialog created={created} onClose={() => setCreated(null)} />
      <AlertDialog open={!!revoking} onOpenChange={(o) => !o && setRevoking(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{revoking && t.tokens.revokeTitle(revoking.name)}</AlertDialogTitle>
            <AlertDialogDescription>{t.tokens.revokeBody}</AlertDialogDescription>
          </AlertDialogHeader>
          {error && <p className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">{error}</p>}
          <AlertDialogFooter>
            <AlertDialogCancel>{t.tokens.cancel}</AlertDialogCancel>
            <Button variant="destructive" disabled={revoke.isPending} onClick={() => revoking && revoke.mutate(revoking.name)}>
              {revoke.isPending ? t.tokens.revoking : t.tokens.revoke}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
