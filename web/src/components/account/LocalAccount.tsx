import { useState, type FormEvent, type ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Check, CircleAlert, Copy, Fingerprint, KeyRound, LogOut, Pencil, PlugZap, Plus, ShieldCheck, Smartphone, Trash2, TriangleAlert } from 'lucide-react'
import { toast } from 'sonner'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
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
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { GrantsList } from '@/components/GrantsList'
import { EmptyState, PageHeader } from '@/components/common'
import { roleLabel } from '@/components/layout/UserMenu'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import {
  accountError,
  beginPasskey,
  beginTOTP,
  changePassword,
  endSessions,
  finishPasskey,
  finishTOTP,
  mineKey,
  noticesSeen,
  removePasskey,
  removeTOTP,
  renamePasskey,
  useMine,
  type Mine,
  type MyPasskey,
} from '@/lib/accountsApi'
import { apiFetch } from '@/lib/api'
import { logout } from '@/lib/auth'
import { createCredential, isCancelled, passkeysSupported } from '@/lib/webauthn'
import { useMeta } from '@/providers/meta'

// A cancelled browser prompt is not a failure of the server: it has its own words, kept apart from the codes.
const CANCELLED = '\u0000cancelled'
class CancelledError extends Error {}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[6.5rem_minmax(0,1fr)] items-baseline gap-3 border-b py-2.5 text-sm last:border-0 sm:grid-cols-[8rem_minmax(0,1fr)]">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  )
}

function Problem({ children }: { children: ReactNode }) {
  return (
    <p role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
      {children}
    </p>
  )
}

/** My account of a local account (docs/design-local-accounts.md, 5.12 and 12): details, password, second factors, sessions. */
export function LocalAccount() {
  const A = t.accounts.mine
  const { meta } = useMeta()
  const q = useMine(true)
  const header = (
    <PageHeader
      icon={<ShieldCheck />}
      title={t.auth.account.title}
      description={A.description}
      actions={
        <Button variant="outline" size="sm" onClick={() => void logout()}>
          <LogOut /> {t.auth.account.logout}
        </Button>
      }
    />
  )
  if (q.isPending) {
    return (
      <div className="max-w-3xl">
        {header}
        <Skeleton className="h-64 w-full" />
      </div>
    )
  }
  if (q.isError) {
    return (
      <div className="max-w-3xl">
        {header}
        <EmptyState icon={<CircleAlert className="size-8" />} title={t.accounts.users.loadFailed} body={accountError(q.error)} />
      </div>
    )
  }
  const m = q.data
  const factors = (m.totp ? 1 : 0) + m.passkeys.length
  return (
    <div className="max-w-3xl space-y-6">
      {header}
      <Notices m={m} />
      <Details m={m} role={meta.user?.role} />
      <PasswordCard m={m} />
      <TOTPCard m={m} last={factors <= 1} />
      <PasskeysCard m={m} last={factors <= 1} />
      <SessionsCard m={m} />
      {meta.oauthServer && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <PlugZap className="size-4" /> {t.oauth.grants.title}
            </CardTitle>
            <CardDescription>{t.oauth.grants.hint}</CardDescription>
          </CardHeader>
          <CardContent>
            <GrantsList scope="account" />
          </CardContent>
        </Card>
      )}
    </div>
  )
}

/** Runs a change, words a refusal by its code, and reloads My account. */
function useChange() {
  const qc = useQueryClient()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const run = async (fn: () => Promise<unknown>, done?: string): Promise<boolean> => {
    setBusy(true)
    setError('')
    try {
      const r = (await fn()) as { signed_out?: boolean } | undefined
      if (r?.signed_out) {
        // the change was made, but the sessions ended meanwhile: say so, and go to the sign-in
        toast.success(t.accounts.errors.changed_signed_out)
        window.setTimeout(() => window.location.assign('/auth/login'), 2500)
        return true
      }
      if (done) toast.success(done)
      await qc.invalidateQueries({ queryKey: mineKey })
      return true
    } catch (e) {
      setError(e instanceof CancelledError ? CANCELLED : (ruleError(e) ?? accountError(e)))
      return false
    } finally {
      setBusy(false)
    }
  }
  return { busy, error, setError, run }
}

function Notices({ m }: { m: Mine }) {
  const A = t.accounts.mine
  const qc = useQueryClient()
  const when = (s: string) => formatDateTime(s)
  const dismiss = async () => {
    try {
      await noticesSeen(m.notices[m.notices.length - 1].time)
      await qc.invalidateQueries({ queryKey: mineKey })
    } catch (e) {
      toast.error(accountError(e))
    }
  }
  return (
    <>
      {m.warnings.map((w) => {
        const text = A.warnings[w]
        const s = typeof text === 'function' ? text(when(m.lastSecondFactorFailure?.time ?? m.created), m.lastSecondFactorFailure?.addr ?? '') : text
        return (
          <Alert key={w} data-testid={`warning-${w}`}>
            <TriangleAlert />
            <AlertDescription>{s}</AlertDescription>
          </Alert>
        )
      })}
      {m.notices.length > 0 && (
        <Alert data-testid="notices">
          <CircleAlert />
          <AlertTitle>{A.notices.title}</AlertTitle>
          <AlertDescription>
            <ul className="space-y-1">
              {m.notices.map((n) => (
                <li key={n.time + n.kind}>{A.notices.line(A.notices.kinds[n.kind] ?? n.kind, A.notices.by(n.by ?? ''), when(n.time))}</li>
              ))}
            </ul>
            <Button variant="outline" size="sm" className="mt-2" onClick={() => void dismiss()}>
              {A.notices.dismiss}
            </Button>
          </AlertDescription>
        </Alert>
      )}
    </>
  )
}

function Details({ m, role }: { m: Mine; role?: string }) {
  const A = t.accounts.mine
  return (
    <Card>
      <CardHeader>
        <CardTitle>{A.details}</CardTitle>
      </CardHeader>
      <CardContent>
        <dl>
          <Row label={A.username}>
            <span className="font-mono text-[0.8125rem]">{m.username}</span>
          </Row>
          {m.name && <Row label={A.name}>{m.name}</Row>}
          <Row label={A.role}>
            <Badge variant={role === 'admin' ? 'default' : 'secondary'}>{roleLabel(role) || A.roleNone}</Badge>
          </Row>
          <Row label={A.state}>{A.states[m.state] ?? m.state}</Row>
          <Row label={A.created}>{formatDateTime(m.created)}</Row>
          <Row label={A.lastSignIn}>{m.lastLogin ? A.from(formatDateTime(m.lastLogin.time), m.lastLogin.addr ?? '') : A.never}</Row>
        </dl>
      </CardContent>
    </Card>
  )
}

function PasswordCard({ m }: { m: Mine }) {
  const A = t.accounts.mine.password
  const { busy, error, setError, run } = useChange()
  const [open, setOpen] = useState(false)
  const [pw, setPw] = useState('')
  const [again, setAgain] = useState('')
  const close = () => {
    setOpen(false)
    setPw('')
    setAgain('')
    setError('')
  }
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (busy) return
    if (pw.length < m.minLength) return setError(t.accounts.rules.too_short(m.minLength))
    if (pw !== again) return setError(A.mismatch)
    setError('')
    const ok = await run(() => changePassword(pw), A.changed)
    if (ok) close()
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <KeyRound className="size-4" /> {A.title}
        </CardTitle>
        <CardDescription>{A.body}</CardDescription>
      </CardHeader>
      <CardContent>
        {!open ? (
          <Button variant="outline" onClick={() => setOpen(true)}>
            {A.change}
          </Button>
        ) : (
          <form onSubmit={submit} className="max-w-sm space-y-3" noValidate>
            <input type="text" name="username" value={m.username} autoComplete="username" readOnly hidden aria-hidden />
            <div className="space-y-1.5">
              <Label htmlFor="pw-new">{A.newPassword}</Label>
              <Input id="pw-new" type="password" value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" required />
              <p className="text-xs text-muted-foreground">{A.hint(m.minLength)}</p>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="pw-again">{A.again}</Label>
              <Input id="pw-again" type="password" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" required />
            </div>
            {error && <Problem>{error}</Problem>}
            <div className="flex flex-wrap gap-2">
              <Button type="submit" disabled={busy} aria-busy={busy}>
                {busy ? A.saving : A.save}
              </Button>
              <Button type="button" variant="outline" onClick={close} disabled={busy}>
                {A.cancel}
              </Button>
            </div>
          </form>
        )}
      </CardContent>
    </Card>
  )
}

/** A refusal of a password the rules refuse names its rule: the words for it. */
export function ruleError(e: unknown): string | undefined {
  const body = (e as { body?: { error?: string; rule?: string; min?: number } } | null)?.body
  if (body?.error !== 'password_rules') return undefined
  const f = t.accounts.rules[String(body.rule)] ?? t.accounts.rules.too_short
  return f(Number(body.min) || 12)
}

function TOTPCard({ m, last }: { m: Mine; last: boolean }) {
  const A = t.accounts.mine.totp
  const { busy, error, setError, run } = useChange()
  const [enrol, setEnrol] = useState<{ enrol: string; secret: string; uri: string } | null>(null)
  const [code, setCode] = useState('')
  const [copied, setCopied] = useState(false)
  const [removing, setRemoving] = useState(false)
  const start = async () => {
    setError('')
    const ok = await run(async () => setEnrol(await beginTOTP()))
    if (!ok) setEnrol(null)
  }
  const stop = () => {
    setEnrol(null)
    setCode('')
    setError('')
  }
  const copy = async () => {
    if (!enrol) return
    try {
      await navigator.clipboard.writeText(enrol.secret)
      setCopied(true)
    } catch {
      // clipboard blocked: the secret is on screen to be typed
    }
  }
  const confirm = async (e: FormEvent) => {
    e.preventDefault()
    if (!enrol || busy) return
    if (await run(() => finishTOTP(enrol.enrol, code), A.saved)) stop()
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Smartphone className="size-4" /> {A.title}
        </CardTitle>
        <CardDescription>{A.body}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        {m.totp ? <p className="text-sm">{A.added(formatDateTime(m.totp))}</p> : <p className="text-sm text-muted-foreground">{A.none}</p>}
        {!enrol && (
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" onClick={() => void start()} disabled={busy}>
              {m.totp ? A.replace : A.add}
            </Button>
            {m.totp && (
              <Button variant="ghost" onClick={() => setRemoving(true)} disabled={last}>
                <Trash2 /> {A.remove}
              </Button>
            )}
          </div>
        )}
        {m.totp && last && <p className="text-xs text-muted-foreground">{t.accounts.mine.lastFactor}</p>}
        {enrol && (
          <form onSubmit={confirm} className="max-w-md space-y-3" noValidate>
            <p className="text-sm">{A.replaceBody}</p>
            <div className="space-y-1.5">
              <Label htmlFor="totp-secret">{A.secret}</Label>
              <div className="flex gap-2">
                <Input id="totp-secret" readOnly value={enrol.secret} className="min-w-0 font-mono text-xs" onFocus={(e) => e.currentTarget.select()} />
                <Button type="button" variant="outline" onClick={() => void copy()}>
                  {copied ? <Check /> : <Copy />}
                  {copied ? A.copied : A.copy}
                </Button>
              </div>
              <a className="text-xs text-primary underline-offset-4 hover:underline" href={enrol.uri}>
                {A.openApp}
              </a>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="totp-code">{A.code}</Label>
              <Input id="totp-code" value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))} inputMode="numeric" autoComplete="one-time-code" maxLength={6} placeholder="123456" className="tracking-widest tabular-nums" />
            </div>
            {error && <Problem>{error}</Problem>}
            <div className="flex flex-wrap gap-2">
              <Button type="submit" disabled={busy || code.length !== 6} aria-busy={busy}>
                {busy ? A.confirming : A.confirm}
              </Button>
              <Button type="button" variant="outline" onClick={stop} disabled={busy}>
                {A.cancel}
              </Button>
            </div>
          </form>
        )}
        {!enrol && error && <Problem>{error}</Problem>}
      </CardContent>
      <AlertDialog open={removing} onOpenChange={setRemoving}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{A.removeTitle}</AlertDialogTitle>
            <AlertDialogDescription>{A.removeBody}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{A.cancel}</AlertDialogCancel>
            <Button
              variant="destructive"
              onClick={() => {
                setRemoving(false)
                void run(() => removeTOTP(), A.removed)
              }}
            >
              {A.remove}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  )
}

function PasskeysCard({ m, last }: { m: Mine; last: boolean }) {
  const A = t.accounts.mine.passkeys
  const { busy, error, setError, run } = useChange()
  const [name, setName] = useState('')
  const [renaming, setRenaming] = useState<{ id: string; name: string } | null>(null)
  const [removing, setRemoving] = useState<MyPasskey | null>(null)
  const full = m.passkeys.length >= m.maxPasskeys
  const add = async () => {
    setError('')
    const ok = await run(async () => {
      const begin = await beginPasskey()
      let cred: Record<string, unknown>
      try {
        cred = await createCredential(begin.options)
      } catch (e) {
        throw isCancelled(e) ? new CancelledError() : e
      }
      await finishPasskey(begin.ceremony, cred, name.trim())
    }, A.saved)
    if (ok) setName('')
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Fingerprint className="size-4" /> {A.title}
        </CardTitle>
        <CardDescription>{A.body}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {m.passkeys.length === 0 ? (
          <p className="rounded-lg border border-dashed px-4 py-5 text-center text-sm text-muted-foreground">{A.empty}</p>
        ) : (
          <ul className="divide-y rounded-lg border">
            {m.passkeys.map((k) => (
              <li key={k.id} className="flex flex-wrap items-center gap-x-3 gap-y-2 px-4 py-3">
                <KeyRound className="size-4 shrink-0 text-muted-foreground" />
                <div className="min-w-0 flex-1 basis-40">
                  {renaming?.id === k.id ? (
                    <form
                      className="flex flex-wrap gap-2"
                      onSubmit={(e) => {
                        e.preventDefault()
                        const next = renaming.name.trim()
                        if (next) void run(() => renamePasskey(k.id, next), A.renamed).then((ok) => ok && setRenaming(null))
                      }}
                    >
                      <Input aria-label={A.rename} value={renaming.name} maxLength={60} onChange={(e) => setRenaming({ id: k.id, name: e.target.value })} className="min-w-0 flex-1" autoFocus />
                      <Button type="submit" size="sm" disabled={busy}>
                        {A.save}
                      </Button>
                      <Button type="button" size="sm" variant="outline" onClick={() => setRenaming(null)}>
                        {A.cancel}
                      </Button>
                    </form>
                  ) : (
                    <>
                      <div className="truncate text-sm font-medium">{k.name}</div>
                      <div className="text-xs text-muted-foreground">
                        {A.added(formatDateTime(k.added))}
                        {k.backupEligible ? ` · ${A.synced}` : ''}
                      </div>
                    </>
                  )}
                </div>
                {renaming?.id !== k.id && (
                  <div className="flex gap-1">
                    <Button variant="ghost" size="sm" onClick={() => setRenaming({ id: k.id, name: k.name })}>
                      <Pencil /> {A.rename}
                    </Button>
                    <Button variant="ghost" size="sm" onClick={() => setRemoving(k)} disabled={last}>
                      <Trash2 /> {A.remove}
                    </Button>
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
        {m.passkeys.length > 0 && last && <p className="text-xs text-muted-foreground">{t.accounts.mine.lastFactor}</p>}
        {!passkeysSupported() ? (
          <p className="text-sm text-muted-foreground">{A.unsupported}</p>
        ) : full ? (
          <p className="text-sm text-muted-foreground">{A.limit(m.maxPasskeys)}</p>
        ) : (
          <form
            className="flex flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              void add()
            }}
          >
            <div className="min-w-0 flex-1 basis-48 space-y-1.5">
              <Label htmlFor="pk-name">{A.name}</Label>
              <Input id="pk-name" value={name} maxLength={60} placeholder={A.namePlaceholder} onChange={(e) => setName(e.target.value)} autoComplete="off" />
            </div>
            <Button type="submit" disabled={busy} aria-busy={busy}>
              <Plus /> {busy ? A.adding : A.add}
            </Button>
          </form>
        )}
        {error && <Problem>{error === CANCELLED ? A.cancelled : error}</Problem>}
      </CardContent>
      <AlertDialog open={removing !== null} onOpenChange={(o) => !o && setRemoving(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{A.removeTitle}</AlertDialogTitle>
            <AlertDialogDescription>{A.removeBody(removing?.name ?? '')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{A.cancel}</AlertDialogCancel>
            <Button
              variant="destructive"
              onClick={() => {
                const k = removing
                setRemoving(null)
                if (k) void run(() => removePasskey(k.id), A.removed)
              }}
            >
              {A.remove}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  )
}

function SessionsCard({ m }: { m: Mine }) {
  const A = t.accounts.mine.sessions
  const [open, setOpen] = useState(false)
  const [revoke, setRevoke] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const owned = m.tokens.length + m.grants.length
  // the warning is read again when the dialog opens, so that it reflects the current network and state; if that fails it is shown, to be safe
  const [locksOut, setLocksOut] = useState(m.signOutLocksOut)
  const openDialog = () => {
    setLocksOut(m.signOutLocksOut)
    setOpen(true)
    apiFetch<Mine>('/account/local').then(
      (fresh) => setLocksOut(fresh.signOutLocksOut),
      () => setLocksOut(true),
    )
  }
  const out = async () => {
    setBusy(true)
    setError('')
    try {
      await endSessions(revoke && owned > 0)
      window.location.assign('/auth/login')
    } catch (e) {
      setError(accountError(e))
      setBusy(false)
    }
  }
  const pending = m.revocations.tokens.length + m.revocations.grants.length
  return (
    <Card>
      <CardHeader>
        <CardTitle>{A.title}</CardTitle>
        <CardDescription>{A.note}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <dl>
          <Row label={A.thisSession}>
            <p>{A.started(formatDateTime(m.session.issued))}</p>
            <p className="text-muted-foreground">{A.confirmed(formatDateTime(m.session.authAt))}</p>
            {m.session.factor && <p className="text-muted-foreground">{A.factor(t.accounts.factors[m.session.factor] ?? m.session.factor)}</p>}
          </Row>
        </dl>
        {(pending > 0 || m.revocations.all) && <p className="text-xs text-muted-foreground">{A.pending}</p>}
        <Button variant="outline" onClick={openDialog}>
          <LogOut /> {A.signOut}
        </Button>
      </CardContent>
      <AlertDialog open={open} onOpenChange={(o) => !busy && setOpen(o)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{A.dialogTitle}</AlertDialogTitle>
            <AlertDialogDescription>{A.dialogBody}</AlertDialogDescription>
          </AlertDialogHeader>
          {locksOut && (
            <Alert variant="destructive" data-testid="locks-out">
              <TriangleAlert />
              <AlertDescription>{A.locksOut}</AlertDescription>
            </Alert>
          )}
          <div className="space-y-2">
            <div className="flex items-start gap-2">
              <Checkbox id="end-revoke" checked={revoke && owned > 0} disabled={owned === 0} onCheckedChange={(v) => setRevoke(v === true)} className="mt-0.5" />
              <div className="min-w-0 space-y-1">
                <Label htmlFor="end-revoke">{A.revoke}</Label>
                <p className="text-xs text-muted-foreground">{owned > 0 ? A.revokeList(m.tokens.length, m.grants.length) : A.revokeNone}</p>
                {m.tokens.length > 0 && <p className="break-words font-mono text-xs">{m.tokens.join(t.common.listSep)}</p>}
              </div>
            </div>
            {error && <Problem>{error}</Problem>}
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>{A.cancel}</AlertDialogCancel>
            <Button variant="destructive" onClick={() => void out()} disabled={busy} aria-busy={busy}>
              {busy ? A.working : A.confirm}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  )
}
