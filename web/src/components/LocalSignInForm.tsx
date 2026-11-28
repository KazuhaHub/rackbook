import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Fingerprint, LogIn } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Captcha } from '@/components/Captcha'
import { t } from '@/i18n'
import { mintAttempt, stale, type Attempt } from '@/lib/captcha'
import { errorText, postJSON, safeReturn, useAuthConfig } from '@/lib/localAuth'
import { getCredential, isCancelled, passkeysSupported } from '@/lib/webauthn'

type Props = {
  /** login asks for the username; reauth is for the person who is signed in */
  kind: 'login' | 'reauth'
  ret: string
  autoFocus?: boolean
  /** called with the page to go to, after the server has set the session */
  onDone?: (to: string) => void
}

/**
 * The one-step form: username, password and the second factor in one request, one answer for every failure
 * ("Username, password or code is wrong"): it never says which part was wrong.
 *
 * With the CAPTCHA on (auth.captcha) a sign-in carries an attempt, minted by the server when the page loads and again after
 * every answer (an attempt is used once). When the attempt says a CAPTCHA is needed the page shows it and holds the sign-in
 * until it is solved.
 */
export function LocalSignInForm({ kind, ret, autoFocus, onDone }: Props) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [withPasskey, setWithPasskey] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const url = kind === 'login' ? '/auth/local/login' : '/auth/local/reauth'
  const L = t.auth.local
  const { data: cfg } = useAuthConfig()
  // the CAPTCHA belongs to the sign-in; a person who is signed in and confirms again is not asked
  const capOn = kind === 'login' && !!cfg?.captcha?.login
  const [attempt, setAttempt] = useState<Attempt | null>(null)
  const [solve, setSolve] = useState('')
  const [generation, setGeneration] = useState(0)
  const latest = useRef(0)

  // mints an attempt and keeps it for the next submit; force asks for a CAPTCHA (after the server answered captcha_required)
  const mint = async (force = false): Promise<Attempt | null> => {
    const n = ++latest.current
    const r = await mintAttempt(kind === 'login' ? 'login' : 'reauth', force)
    if (n !== latest.current) return r.attempt ?? null // a newer one was asked for meanwhile; this one is still good to use
    setSolve('')
    setGeneration((g) => g + 1)
    setAttempt(r.attempt ?? null)
    if (r.error) setError(errorText(r.error))
    return r.attempt ?? null
  }
  useEffect(() => {
    if (!capOn) return
    let gone = false
    void mintAttempt('login').then((r) => {
      if (gone) return
      setAttempt(r.attempt ?? null)
      setGeneration((g) => g + 1)
      if (r.error) setError(errorText(r.error))
    })
    return () => {
      gone = true
    }
  }, [capOn])

  const finish = (to: unknown) => {
    const dest = safeReturn(to)
    if (onDone) onDone(dest)
    else window.location.assign(dest)
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (busy) return
    setBusy(true)
    setError('')
    try {
      const body: Record<string, unknown> = { password, return: ret }
      if (kind === 'login') body.username = username
      // the attempt: always with the CAPTCHA on, and for a passkey (its challenge is in the attempt)
      let att: Attempt | null = null
      if (capOn || withPasskey) {
        att = capOn && !stale(attempt) ? attempt : null
        if (!att) {
          att = await mint()
          if (!att) {
            setError(L.errors.internal)
            return
          }
        }
        if (att.challenge && !solve) {
          setAttempt(att)
          setError(L.captcha.solveFirst)
          return
        }
        body.attempt = att.token
        if (att.challenge) body.captcha = solve
      }
      if (withPasskey && att) {
        try {
          body.passkey = await getCredential(att.passkey as Parameters<typeof getCredential>[0])
        } catch (err) {
          setError(isCancelled(err) ? L.passkeyCancelled : L.passkeyFailed)
          return
        }
      } else {
        body.code = code
      }
      const res = await postJSON(url, body)
      if (res.ok) {
        finish(res.data.return)
        return
      }
      // the attempt is spent, whatever the answer was: a new one, which says whether a CAPTCHA is needed now
      if (capOn) {
        setAttempt(null)
        void mint(res.data.error === 'captcha_required')
      }
      if (res.status === 401 && res.data.error === 'login_required' && kind === 'reauth') {
        window.location.assign('/auth/login?return=' + encodeURIComponent(ret))
        return
      }
      setError(errorText(res.data.error))
      setCode('')
    } finally {
      setBusy(false)
    }
  }

  const label = kind === 'login' ? L.signIn : t.auth.local.reauth.submit
  const working = kind === 'login' ? L.signingIn : t.auth.local.reauth.working
  return (
    <form onSubmit={submit} className="space-y-3" noValidate>
      {kind === 'login' && (
        <div className="space-y-1.5">
          <Label htmlFor="ls-user">{L.username}</Label>
          <Input
            id="ls-user"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoComplete="username"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            autoFocus={autoFocus}
            required
          />
        </div>
      )}
      <div className="space-y-1.5">
        <Label htmlFor="ls-pass">{L.password}</Label>
        <Input id="ls-pass" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />
      </div>
      {!withPasskey ? (
        <div className="space-y-1.5">
          <Label htmlFor="ls-code">{L.code}</Label>
          <Input
            id="ls-code"
            value={code}
            onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
            inputMode="numeric"
            autoComplete="one-time-code"
            maxLength={6}
            placeholder="123456"
            aria-describedby="ls-code-hint"
            className="tracking-widest tabular-nums"
          />
          <p id="ls-code-hint" className="text-xs text-muted-foreground">
            {L.codeHint}
          </p>
        </div>
      ) : (
        <p className="rounded-md bg-muted px-3 py-2 text-sm text-muted-foreground">{busy ? L.passkeyWorking : L.passkeyHint}</p>
      )}
      {capOn && attempt?.challenge && <Captcha key={generation} challenge={attempt.challenge} value={solve} onChange={setSolve} disabled={busy} />}
      {error && (
        <p role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">
          {error}
        </p>
      )}
      <Button type="submit" size="lg" className="h-10 w-full" disabled={busy} aria-busy={busy}>
        <LogIn />
        {busy ? working : label}
      </Button>
      {passkeysSupported() ? (
        <Button
          type="button"
          variant="ghost"
          className="w-full"
          disabled={busy}
          onClick={() => {
            setWithPasskey((v) => !v)
            setError('')
          }}
        >
          <Fingerprint />
          {withPasskey ? L.useCode : L.usePasskey}
        </Button>
      ) : null}
    </form>
  )
}
