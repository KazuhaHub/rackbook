import { useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Check, CircleAlert, Copy, Ellipsis, KeyRound, Link2, RefreshCw, ShieldAlert, TriangleAlert, UserPlus } from 'lucide-react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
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
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { NativeSelect } from '@/components/ui/native-select'
import { Skeleton } from '@/components/ui/skeleton'
import { ActionError } from '@/components/ActionError'
import { EmptyState } from '@/components/common'
import { roleLabel } from '@/components/layout/UserMenu'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import {
  accountAction,
  accountError,
  accountsKey,
  inviteAccount,
  useAccounts,
  type AccountsView,
  type Action,
  type Link,
  type OpResult,
  type Row,
} from '@/lib/accountsApi'
import { ApiError } from '@/lib/api'

/** The words for what became of the role an invite asked for (a code of the server, never its sentence). */
function roleErrorText(code: string): string {
  return t.accounts.errors[code] ?? (t.auth.rolesEditor.refusals[code] as string | undefined) ?? t.accounts.users.invite_dialog.roleFailed
}

/** Assigning a role can also be refused with a code of the roles editor. */
function assignError(e: unknown): string {
  const roles = t.auth.rolesEditor.refusals
  return e instanceof ApiError && !t.accounts.errors[e.code] && roles[e.code] ? (roles[e.code] as string) : accountError(e)
}

type Confirm = { user: Row; action: 'disable' | 'enable' | 'remove' | 'end-sessions' | 'unlock' }

/** Users → Local accounts (docs/design-local-accounts.md, 5 and 12): the accounts, and what an administrator does to them. */
export function LocalUsers() {
  const U = t.accounts.users
  const q = useAccounts(true)
  const qc = useQueryClient()
  const [inviting, setInviting] = useState(false)
  const [resetting, setResetting] = useState<Row | null>(null)
  const [assigning, setAssigning] = useState<Row | null>(null)
  const [confirm, setConfirm] = useState<Confirm | null>(null)
  const [link, setLink] = useState<Link | null>(null)
  const [busyUser, setBusyUser] = useState('')
  const [failed, setFailed] = useState<{ username: string; action: Action; error: unknown } | null>(null)

  const refresh = () => qc.invalidateQueries({ queryKey: accountsKey })

  if (q.isPending) return <Skeleton className="h-40 w-full" />
  if (q.isError) {
    return (
      <EmptyState
        icon={<CircleAlert className="size-8" />}
        title={U.loadFailed}
        body={accountError(q.error)}
        action={
          <Button variant="outline" onClick={() => void q.refetch()}>
            {U.retry}
          </Button>
        }
      />
    )
  }
  const v = q.data
  if (!v.available) {
    return (
      <Alert>
        <ShieldAlert />
        <AlertDescription>{U.unavailable}</AlertDescription>
      </Alert>
    )
  }

  const announce = (r: OpResult, action: string) => {
    if (r.revoked) {
      toast.success(U.revokedLine(r.revoked.tokens, r.revoked.grants))
      if (r.revoked.pending) toast.warning(U.revocations.stillPending)
    } else toast.success(U.done[action] ?? U.assigned)
  }

  const act = async (user: Row, action: Action, body: Record<string, unknown> = {}) => {
    setBusyUser(user.username)
    setFailed(null)
    try {
      const r = await accountAction(user.username, action, body)
      await refresh()
      return r
    } catch (e) {
      // a refusal that carries the row after the attempt (revocations still pending): show it too
      if (e instanceof ApiError && e.body?.account) void refresh()
      setFailed({ username: user.username, action, error: e })
      return null
    } finally {
      setBusyUser('')
    }
  }

  const runConfirmed = async () => {
    if (!confirm) return
    const c = confirm
    const r = await act(c.user, c.action)
    if (!r) return // the dialog stays and says why
    setConfirm(null)
    announce(r, c.action)
  }
  const closeConfirm = () => {
    setConfirm(null)
    setFailed(null)
  }

  const retry = async (user: Row) => {
    const r = await act(user, 'revocations')
    if (r?.revoked) {
      toast.success(U.revocations.done(r.revoked.tokens, r.revoked.grants))
      if (r.revoked.pending) toast.warning(U.revocations.stillPending)
    }
  }

  return (
    <div>
      <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
        <p className="max-w-3xl text-sm text-muted-foreground">{U.description}</p>
        <Button onClick={() => setInviting(true)} disabled={!v.auditUp}>
          <UserPlus /> {U.invite}
        </Button>
      </div>
      <div className="mb-4 space-y-3">
        {!v.auditUp && (
          <Alert variant="destructive" data-testid="audit-down">
            <TriangleAlert />
            <AlertDescription>{U.auditDown}</AlertDescription>
          </Alert>
        )}
        {v.ssoOnly && (
          <Alert>
            <ShieldAlert />
            <AlertDescription>{U.ssoOnly}</AlertDescription>
          </Alert>
        )}
        {v.evidence.length > 0 && (
          <Alert data-testid="evidence">
            <TriangleAlert />
            <AlertDescription>{U.evidence(v.evidence.length)}</AlertDescription>
          </Alert>
        )}
      </div>

      {v.accounts.length === 0 ? (
        <EmptyState icon={<KeyRound className="size-8" />} title={U.empty} />
      ) : (
        <ul className="divide-y rounded-xl border bg-card shadow-xs" data-testid="accounts">
          {v.accounts.map((a) => (
            <AccountItem
              key={a.username}
              a={a}
              v={v}
              busy={busyUser === a.username}
              auditUp={v.auditUp}
              onAction={(action) => (action === 'reset' ? setResetting(a) : action === 'assign' ? setAssigning(a) : setConfirm({ user: a, action }))}
              onRetry={() => void retry(a)}
              retryError={failed?.username === a.username && failed.action === 'revocations' ? failed.error : null}
            />
          ))}
        </ul>
      )}

      <InviteDialog
        open={inviting}
        v={v}
        onClose={() => setInviting(false)}
        onDone={(r) => {
          setInviting(false)
          void refresh()
          if (r.link) setLink(r.link)
          if (r.role && !r.role.assigned) toast.warning(roleErrorText(r.role.error ?? ''))
        }}
      />
      <ResetDialog
        user={resetting}
        onClose={() => setResetting(null)}
        onDone={(r) => {
          setResetting(null)
          void refresh()
          if (r.link) setLink(r.link)
          if (r.revoked?.pending) toast.warning(U.revocations.stillPending)
        }}
      />
      <AssignDialog
        user={assigning}
        onClose={() => setAssigning(null)}
        onDone={() => {
          setAssigning(null)
          void refresh()
          toast.success(U.assigned)
        }}
      />
      <LinkDialog link={link} onClose={() => setLink(null)} />

      <AlertDialog open={confirm !== null} onOpenChange={(o) => !o && !busyUser && closeConfirm()}>
        <AlertDialogContent>
          {confirm && <ConfirmBody c={confirm} />}
          {confirm && failed?.username === confirm.user.username && failed.action === confirm.action && (
            <ActionError error={failed.error} again={U.actions[confirm.action === 'end-sessions' ? 'endSessions' : confirm.action]} text={accountError} />
          )}
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busyUser !== ''}>{U.confirm.cancel}</AlertDialogCancel>
            <Button variant={confirm?.action === 'remove' || confirm?.action === 'disable' ? 'destructive' : 'default'} onClick={() => void runConfirmed()} disabled={busyUser !== ''} aria-busy={busyUser !== ''}>
              {busyUser !== '' ? U.confirm.working : confirm ? U.actions[confirm.action === 'end-sessions' ? 'endSessions' : confirm.action] : ''}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}

function ConfirmBody({ c }: { c: Confirm }) {
  const C = t.accounts.users.confirm
  const u = c.user.username
  const text = {
    disable: [C.disableTitle(u), C.disableBody],
    enable: [C.enableTitle(u), C.enableBody],
    remove: [C.removeTitle(u), C.removeBody],
    'end-sessions': [C.endTitle(u), C.endBody],
    unlock: [C.unlockTitle(u), C.unlockBody],
  }[c.action]
  return (
    <AlertDialogHeader>
      <AlertDialogTitle>{text[0]}</AlertDialogTitle>
      <AlertDialogDescription>{text[1]}</AlertDialogDescription>
    </AlertDialogHeader>
  )
}

type MenuAction = 'reset' | 'unlock' | 'disable' | 'enable' | 'remove' | 'end-sessions' | 'assign'

function stateVariant(s: string): 'default' | 'secondary' | 'destructive' | 'outline' {
  if (s === 'active') return 'default'
  if (s === 'disabled' || s === 'removed' || s === 'restricted' || s === 'passkey_only') return 'destructive'
  return 'secondary'
}

function AccountItem({ a, v, busy, auditUp, onAction, onRetry, retryError }: { a: Row; v: AccountsView; busy: boolean; auditUp: boolean; onAction: (a: MenuAction) => void; onRetry: () => void; retryError: unknown }) {
  const U = t.accounts.users
  const live = a.state === 'active' || a.state === 'restricted' || a.state === 'passkey_only'
  const pend = a.revocations.tokens.length + a.revocations.grants.length > 0 || !!a.revocations.all
  const actions: [MenuAction, boolean][] = []
  if (a.state !== 'removed') {
    if (!a.self) {
      if (a.state !== 'disabled') actions.push(['reset', false])
    }
    if (live && (a.state !== 'active' || a.locked || a.totpLocked)) actions.push(['unlock', false])
    if (live && !a.self) actions.push(['end-sessions', false])
    if (a.state === 'disabled') actions.push(['enable', false])
    if (!a.self && a.state !== 'disabled') actions.push(['disable', true])
    if (!a.self) actions.push(['remove', true])
  }
  return (
    <li className="min-w-0 space-y-2 px-4 py-3" data-testid={`account-${a.username}`}>
      <div className="flex items-start gap-x-3">
        <div className="min-w-0 flex-1 space-y-1.5">
          <div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-mono text-[0.8125rem] break-all">{a.username}</span>
              {a.self && <Badge variant="outline">{U.you}</Badge>}
            </div>
            {a.name && <div className="text-xs break-words text-muted-foreground">{a.name}</div>}
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge variant={stateVariant(a.state)}>{U.states[a.state] ?? a.state}</Badge>
            {a.pending?.held && <Badge variant="outline">{U.flags.link_held}</Badge>}
            {a.pending && !a.pending.issued && <Badge variant="outline">{U.flags.link_none}</Badge>}
            {a.pending?.issued && a.pending.expired && <Badge variant="outline">{U.flags.link_expired}</Badge>}
            {a.locked && a.lockedUntil && <Badge variant="destructive">{U.flags.locked(formatDateTime(a.lockedUntil))}</Badge>}
            {a.totpLocked && <Badge variant="destructive">{U.flags.totp_locked}</Badge>}
          </div>
        </div>
        {actions.length > 0 && (
          <DropdownMenu>
            <DropdownMenuTrigger render={<Button variant="ghost" size="icon-sm" className="shrink-0" disabled={busy || !auditUp} aria-label={U.actions.menu(a.username)} title={U.actions.menu(a.username)} />}>
              <Ellipsis />
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {actions.map(([act, danger], i) => (
                <div key={act}>
                  {danger && i > 0 && !actions[i - 1][1] && <DropdownMenuSeparator />}
                  <DropdownMenuItem variant={danger ? 'destructive' : undefined} onClick={() => onAction(act)}>
                    {U.actions[act === 'end-sessions' ? 'endSessions' : (act as 'reset')]}
                  </DropdownMenuItem>
                </div>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>
        )}
      </div>
      <dl className="grid grid-cols-1 gap-x-6 gap-y-1 text-xs text-muted-foreground sm:grid-cols-3">
        <div className="min-w-0">
          <dt className="sr-only">{U.columns.role}</dt>
          <dd className="flex flex-wrap items-center gap-1.5">
            {a.role ? (
              <>
                <Badge variant={a.role === 'admin' ? 'default' : 'secondary'}>{roleLabel(a.role)}</Badge>
                {!a.roleEntry && <span>{U.wildcardRole(roleLabel(a.role))}</span>}
              </>
            ) : (
              <>
                <Badge variant="destructive">{U.noRole}</Badge>
                {v.canAssignRole && a.state !== 'removed' && (
                  <Button variant="link" size="xs" className="h-auto p-0" onClick={() => onAction('assign')} disabled={!auditUp}>
                    {U.assign}
                  </Button>
                )}
              </>
            )}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="sr-only">{U.columns.factors}</dt>
          <dd>
            {[a.hasPassword ? U.factors.password : '', a.totp ? U.factors.totp : '', a.passkeys > 0 ? U.factors.passkeys(a.passkeys) : ''].filter(Boolean).join(t.common.listSep) || U.factors.none}
          </dd>
        </div>
        <div className="min-w-0">
          <dt className="sr-only">{U.columns.lastSignIn}</dt>
          <dd>{a.lastLogin ? formatDateTime(a.lastLogin.time) : U.never}</dd>
        </div>
      </dl>
      {pend && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-md bg-muted/60 px-3 py-2 text-xs" data-testid="revocations">
          <span className="min-w-0 flex-1 basis-56">
            <strong className="font-medium">{U.revocations.title}</strong> {U.revocations.body(a.revocations.tokens.length, a.revocations.grants.length, !!a.revocations.all)} {U.revocations.blocked}
          </span>
          {v.revoker && (
            <Button variant="outline" size="sm" onClick={onRetry} disabled={busy || !auditUp}>
              <RefreshCw /> {busy ? U.revocations.retrying : U.revocations.retry}
            </Button>
          )}
          {retryError != null && (
            <div className="w-full">
              <ActionError error={retryError} again={U.revocations.retry} text={accountError} />
            </div>
          )}
        </div>
      )}
    </li>
  )
}

function InviteDialog({ open, v, onClose, onDone }: { open: boolean; v: AccountsView; onClose: () => void; onDone: (r: OpResult) => void }) {
  const D = t.accounts.users.invite_dialog
  const [username, setUsername] = useState('')
  const [name, setName] = useState('')
  const [role, setRole] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const valid = /^[a-z][a-z0-9._-]{0,31}$/.test(username)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!valid || busy) return
    setBusy(true)
    setError(null)
    try {
      const r = await inviteAccount(username, name.trim(), role)
      setUsername('')
      setName('')
      setRole('')
      onDone(r)
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }
  const close = () => {
    setError(null)
    onClose()
  }
  return (
    <Dialog open={open} onOpenChange={(o) => !o && !busy && close()}>
      <DialogContent>
        <form onSubmit={submit} className="space-y-4" noValidate>
          <DialogHeader>
            <DialogTitle>{D.title}</DialogTitle>
            <DialogDescription>{D.body}</DialogDescription>
          </DialogHeader>
          <div className="space-y-1.5">
            <Label htmlFor="inv-user">{D.username}</Label>
            <Input id="inv-user" value={username} onChange={(e) => setUsername(e.target.value.toLowerCase())} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={32} aria-invalid={username !== '' && !valid} />
            <p className="text-xs text-muted-foreground">{D.usernameHint}</p>
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="inv-name">{D.name}</Label>
            <Input id="inv-name" value={name} onChange={(e) => setName(e.target.value)} autoComplete="off" maxLength={100} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="inv-role">{D.role}</Label>
            <NativeSelect id="inv-role" value={role} onChange={(e) => setRole(e.target.value)} disabled={!v.canAssignRole}>
              <option value="">{D.noRole}</option>
              {(['viewer', 'editor', 'admin'] as const).map((r) => (
                <option key={r} value={r}>
                  {roleLabel(r)}
                </option>
              ))}
            </NativeSelect>
            <p className="text-xs text-muted-foreground">{v.canAssignRole ? D.roleHint : D.roleUnavailable}</p>
          </div>
          <p className="text-xs text-muted-foreground">{D.lifetime(Math.round(v.inviteTtl / 3600))}</p>
          <ActionError error={error} again={D.submit} text={accountError} />
          <DialogFooter>
            <Button type="button" variant="outline" onClick={close} disabled={busy}>
              {D.cancel}
            </Button>
            <Button type="submit" disabled={!valid || busy} aria-busy={busy}>
              <Link2 /> {busy ? D.working : D.submit}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function ResetDialog({ user, onClose, onDone }: { user: Row | null; onClose: () => void; onDone: (r: OpResult) => void }) {
  const D = t.accounts.users.reset
  const [scope, setScope] = useState<'password' | 'second_factor' | 'all'>('password')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const invited = user?.state === 'invited'
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!user || busy) return
    setBusy(true)
    setError(null)
    try {
      onDone(await accountAction(user.username, 'reset', { scope: invited ? 'all' : scope }))
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }
  const close = () => {
    setError(null)
    onClose()
  }
  return (
    <Dialog open={user !== null} onOpenChange={(o) => !o && !busy && close()}>
      <DialogContent>
        {user && (
          <form onSubmit={submit} className="space-y-4" noValidate>
            <DialogHeader>
              <DialogTitle>{D.title(user.username)}</DialogTitle>
              <DialogDescription>{D.body}</DialogDescription>
            </DialogHeader>
            {!invited && (
              <fieldset className="space-y-2">
                {(['password', 'second_factor', 'all'] as const).map((s) => (
                  <label key={s} className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-sm ${scope === s ? 'border-primary bg-primary/5' : ''}`}>
                    <input type="radio" name="reset-scope" className="mt-1" checked={scope === s} onChange={() => setScope(s)} />
                    <span className="min-w-0">
                      <span className="block font-medium">{D[s]}</span>
                      <span className="block text-xs text-muted-foreground">{D[`${s}Body` as 'passwordBody']}</span>
                    </span>
                  </label>
                ))}
              </fieldset>
            )}
            {(scope === 'all' || invited) && (
              <Alert variant="destructive">
                <TriangleAlert />
                <AlertDescription>{D.allWarning}</AlertDescription>
              </Alert>
            )}
            <ActionError error={error} again={scope === 'all' || invited ? D.submitAll : D.submit} text={accountError} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={close} disabled={busy}>
                {D.cancel}
              </Button>
              <Button type="submit" variant={scope === 'all' || invited ? 'destructive' : 'default'} disabled={busy} aria-busy={busy}>
                {busy ? D.working : scope === 'all' || invited ? D.submitAll : D.submit}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

function AssignDialog({ user, onClose, onDone }: { user: Row | null; onClose: () => void; onDone: () => void }) {
  const U = t.accounts.users
  const [role, setRole] = useState('viewer')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!user || busy) return
    setBusy(true)
    setError(null)
    try {
      await accountAction(user.username, 'role', { role })
      onDone()
    } catch (err) {
      setError(err)
    } finally {
      setBusy(false)
    }
  }
  const close = () => {
    setError(null)
    onClose()
  }
  return (
    <Dialog open={user !== null} onOpenChange={(o) => !o && !busy && close()}>
      <DialogContent>
        {user && (
          <form onSubmit={submit} className="space-y-4" noValidate>
            <DialogHeader>
              <DialogTitle>{U.assignTitle(user.username)}</DialogTitle>
              <DialogDescription>{U.assignBody}</DialogDescription>
            </DialogHeader>
            <div className="space-y-1.5">
              <Label htmlFor="assign-role">{U.invite_dialog.role}</Label>
              <NativeSelect id="assign-role" value={role} onChange={(e) => setRole(e.target.value)}>
                {(['viewer', 'editor', 'admin'] as const).map((r) => (
                  <option key={r} value={r}>
                    {roleLabel(r)}
                  </option>
                ))}
              </NativeSelect>
            </div>
            <ActionError error={error} again={U.assign} text={assignError} />
            <DialogFooter>
              <Button type="button" variant="outline" onClick={close} disabled={busy}>
                {U.invite_dialog.cancel}
              </Button>
              <Button type="submit" disabled={busy} aria-busy={busy}>
                {busy ? U.confirm.working : U.assign}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

/** The link of an invite or a reset, shown once: it lives in this component's props and nowhere else. */
function LinkDialog({ link, onClose }: { link: Link | null; onClose: () => void }) {
  const L = t.accounts.users.link
  const [copied, setCopied] = useState(false)
  const copy = async () => {
    if (!link) return
    try {
      await navigator.clipboard.writeText(link.url)
      setCopied(true)
    } catch {
      // clipboard blocked: the link is on screen, and selecting it copies it
    }
  }
  return (
    <AlertDialog
      open={link !== null}
      onOpenChange={() => {
        // only "I have copied it" closes it: the link cannot be shown again
      }}
    >
      <AlertDialogContent data-testid="link-dialog">
        {link && (
          <>
            <AlertDialogHeader>
              <AlertDialogTitle>{link.kind === 'invite' ? L.inviteTitle(link.username) : L.resetTitle(link.username)}</AlertDialogTitle>
              <AlertDialogDescription>{L.once}</AlertDialogDescription>
            </AlertDialogHeader>
            <div className="space-y-2">
              {link.kind === 'reset' && <p className="text-sm">{L.scope[link.scope ?? 'all'] ?? ''}</p>}
              <div className="flex flex-wrap gap-2">
                <Input readOnly value={link.url} aria-label={L.copy} className="min-w-0 flex-1 basis-56 font-mono text-xs" onFocus={(e) => e.currentTarget.select()} data-testid="link-url" />
                <Button type="button" variant="outline" onClick={() => void copy()}>
                  {copied ? <Check /> : <Copy />}
                  {copied ? L.copied : L.copy}
                </Button>
              </div>
              <p className="text-xs text-muted-foreground">{L.expires(formatDateTime(link.expires))}</p>
              <p className="text-xs text-muted-foreground">{L.note}</p>
            </div>
            <AlertDialogFooter>
              <Button
                onClick={() => {
                  setCopied(false)
                  onClose()
                }}
              >
                {L.done}
              </Button>
            </AlertDialogFooter>
          </>
        )}
      </AlertDialogContent>
    </AlertDialog>
  )
}
