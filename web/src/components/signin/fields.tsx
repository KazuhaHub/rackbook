import { useId, useState, type ReactNode } from 'react'
import { ChevronRight, Info, TriangleAlert } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { t } from '@/i18n'
import { formatNumber } from '@/i18n/format'
import { bound, type Bounds, type SecretName, type SecretView, type SecretIntent } from '@/lib/signinApi'
import { formatDuration, type Problems } from '@/lib/signinDraft'

/**
 * One titled block of the page. fold: closed until asked for, showing what is inside; force opens it (a setting that is changed or
 * wrong must be seen) and it stays open afterwards, so typing an old value back does not close it under the cursor.
 */
export function Section({ title, fold, children }: { title: string; fold?: { summary: string; force: boolean }; children: ReactNode }) {
  const id = useId()
  const bodyId = useId()
  const [open, setOpen] = useState(false)
  if (fold?.force && !open) setOpen(true)
  const shown = !fold || open || fold.force
  return (
    <section className="min-w-0 space-y-4 rounded-xl border bg-card p-4 shadow-xs" aria-labelledby={id}>
      <h3 id={id} className="text-sm font-semibold">
        {fold && !fold.force ? (
          <button type="button" className="flex w-full items-center gap-1.5 rounded-sm text-left outline-none focus-visible:ring-3 focus-visible:ring-ring/50" aria-expanded={shown} aria-controls={bodyId} onClick={() => setOpen(!open)}>
            <ChevronRight className={`size-4 shrink-0 transition-transform ${shown ? 'rotate-90' : ''}`} />
            {title}
          </button>
        ) : (
          title
        )}
      </h3>
      {!shown && <p className="text-xs text-muted-foreground">{fold?.summary}</p>}
      <div id={bodyId} hidden={!shown} className="space-y-4">
        {children}
      </div>
    </section>
  )
}

/** A label, a control and the words under it. */
export function Field({ label, help, error, htmlFor, children }: { label: string; help?: ReactNode; error?: string; htmlFor: string; children: ReactNode }) {
  return (
    <div className="min-w-0 space-y-1.5">
      <Label htmlFor={htmlFor}>{label}</Label>
      {children}
      {error ? (
        <p role="alert" className="text-xs text-destructive">
          {error}
        </p>
      ) : null}
      {help ? <p className="text-xs text-muted-foreground">{help}</p> : null}
    </div>
  )
}

/** A switch with its label and help, as one row. */
export function ToggleRow({ id, label, help, checked, disabled, onChange }: { id: string; label: string; help?: ReactNode; checked: boolean; disabled?: boolean; onChange: (v: boolean) => void }) {
  return (
    <div className="flex min-w-0 items-start gap-3">
      <Switch id={id} checked={checked} disabled={disabled} onCheckedChange={onChange} className="mt-0.5" />
      <div className="min-w-0 space-y-1">
        <Label htmlFor={id}>{label}</Label>
        {help ? <p className="text-xs text-muted-foreground">{help}</p> : null}
      </div>
    </div>
  )
}

export function problemText(code: Problems[string] | undefined, key: string, bounds: Bounds | undefined, isDuration: boolean): string | undefined {
  if (!code) return undefined
  const P = t.signin.problems
  if (code === 'range' || code === 'duration') {
    const b = bound(bounds, key)
    if (code === 'duration') return P.duration
    if (!b) return P.required
    return isDuration ? P.range(formatDuration(b.min), formatDuration(b.max)) : P.range(formatNumber(b.min), formatNumber(b.max))
  }
  return P[code]
}

/** A whole-number setting with its bounds. */
export function NumberField({
  id,
  label,
  help,
  value,
  bounds,
  keyName,
  problems,
  disabled,
  onChange,
}: {
  id: string
  label: string
  help?: ReactNode
  value: number
  bounds: Bounds | undefined
  keyName: string
  problems: Problems
  disabled?: boolean
  onChange: (v: number) => void
}) {
  const b = bound(bounds, keyName)
  return (
    <Field label={label} help={help} htmlFor={id} error={problemText(problems[keyName], keyName, bounds, false)}>
      <Input
        id={id}
        type="number"
        inputMode="numeric"
        min={b?.min}
        max={b?.max}
        step={1}
        value={Number.isFinite(value) ? value : ''}
        disabled={disabled}
        aria-invalid={problems[keyName] ? true : undefined}
        onChange={(e) => onChange(e.target.value === '' ? NaN : Number(e.target.value))}
      />
    </Field>
  )
}

/** A duration setting (90m, 24h, 7d) with its bounds. */
export function DurationField({
  id,
  label,
  help,
  value,
  bounds,
  keyName,
  problems,
  disabled,
  onChange,
}: {
  id: string
  label: string
  help?: ReactNode
  value: string
  bounds: Bounds | undefined
  keyName: string
  problems: Problems
  disabled?: boolean
  onChange: (v: string) => void
}) {
  const b = bound(bounds, keyName)
  const range = b ? `${formatDuration(b.min)} – ${formatDuration(b.max)}` : ''
  return (
    <Field label={label} help={[help, range].filter(Boolean).join(' · ')} htmlFor={id} error={problemText(problems[keyName], keyName, bounds, true)}>
      <Input
        id={id}
        value={value}
        disabled={disabled}
        autoComplete="off"
        spellCheck={false}
        aria-invalid={problems[keyName] ? true : undefined}
        onChange={(e) => onChange(e.target.value)}
        className="font-mono"
      />
    </Field>
  )
}

/**
 * A secret: write-only. It shows whether one is configured, and Change (a blank password field: blank keeps the secret) and
 * Clear. A secret set by the deployment's environment cannot be changed here, and without the state key none can be stored.
 */
export function SecretField({
  name,
  has,
  view,
  available,
  intent,
  onIntent,
  disabled,
  required,
  extra,
  provider,
}: {
  name: SecretName
  has: boolean
  view: SecretView | undefined
  available: boolean
  intent: SecretIntent
  onIntent: (next: SecretIntent) => void
  disabled?: boolean
  /** a new value is needed in this save (the issuer or client id changed) */
  required?: boolean
  extra?: ReactNode
  /** CAPTCHA: the provider chosen in the draft, to say whether a secret is stored for it */
  provider?: string
}) {
  const S = t.signin.secret
  const id = useId()
  const value = intent.set[name]
  const changing = value !== undefined
  const clearing = intent.clear.includes(name)
  const env = view?.source === 'env'
  const label = name === 'captcha_secret' ? t.signin.captcha.secret : t.signin.sso.secret

  let body: ReactNode
  if (env) {
    body = (
      <div className="space-y-1">
        <Badge variant="secondary">{S.env}</Badge>
        <p className="text-xs text-muted-foreground">{S.envReason[name]}</p>
      </div>
    )
  } else if (!available) {
    body = (
      <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
        <Info className="mt-px size-3.5 shrink-0" /> {S.noStateKey}
      </p>
    )
  } else if (changing) {
    body = (
      <div className="space-y-1.5">
        <div className="flex flex-wrap items-center gap-2">
          <Input
            id={id}
            type="password"
            autoComplete="off"
            spellCheck={false}
            value={value}
            disabled={disabled}
            placeholder={S.newValue}
            aria-label={`${label}: ${S.newValue}`}
            onChange={(e) => onIntent({ ...intent, set: { ...intent.set, [name]: e.target.value } })}
            className="min-w-0 flex-1 font-mono sm:max-w-sm"
          />
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => {
              const set = { ...intent.set }
              delete set[name]
              onIntent({ ...intent, set })
            }}
          >
            {S.cancel}
          </Button>
        </div>
        <p className="text-xs text-muted-foreground">{S.keepHint}</p>
      </div>
    )
  } else {
    body = (
      <div className="space-y-1.5">
        <div className="flex flex-wrap items-center gap-2">
          {has ? <Badge variant="secondary">{S.configured}</Badge> : <Badge variant="outline">{S.notSet}</Badge>}
          <Button type="button" variant="outline" size="sm" disabled={disabled} onClick={() => onIntent({ set: { ...intent.set, [name]: '' }, clear: intent.clear.filter((n) => n !== name) })}>
            {S.change}
          </Button>
          {has && !clearing && (
            <Button type="button" variant="outline" size="sm" disabled={disabled} onClick={() => onIntent({ ...intent, clear: [...intent.clear, name] })}>
              {S.clear}
            </Button>
          )}
          {clearing && (
            <Button type="button" variant="ghost" size="sm" onClick={() => onIntent({ ...intent, clear: intent.clear.filter((n) => n !== name) })}>
              {S.undoClear}
            </Button>
          )}
        </div>
        {clearing && <p className="text-xs text-amber-700 dark:text-amber-400">{S.willClear}</p>}
        {view && view.source === 'console' && !view.bound && name === 'oidc_client_secret' && <p className="text-xs text-amber-700 dark:text-amber-400">{S.boundOther}</p>}
      </div>
    )
  }
  return (
    <div className="min-w-0 space-y-1.5">
      <Label htmlFor={changing ? id : undefined}>{label}</Label>
      {body}
      {changing && value === '' && required && <p className="text-xs text-amber-700 dark:text-amber-400">{S.requiredForNewPair}</p>}
      {changing && value !== '' && <p className="text-xs text-muted-foreground">{S.willSet}</p>}
      {name === 'captcha_secret' && !env && available && view?.providers && (
        <div className="space-y-1 text-xs text-muted-foreground">
          <p>
            {S.storedFor}: {view.providers.length > 0 ? view.providers.map((p) => t.signin.captcha.providers[p as keyof typeof t.signin.captcha.providers] ?? p).join(', ') : S.noneStored}
          </p>
          {provider && provider !== 'image' && !view.providers.includes(provider) && !(changing && value !== '') && (
            <p className="text-amber-700 dark:text-amber-400">{S.noneForProvider}</p>
          )}
          {view.providers.length > 0 && <p>{S.clearAllHint}</p>}
        </div>
      )}
      {extra}
    </div>
  )
}

/** The alert for one banner code (a settings_problem, the CAPTCHA outage, the audit log), worded in the current language. */
export function BannerAlert({ code, children }: { code: string; children?: ReactNode }) {
  const b = t.signin.banners[code as keyof typeof t.signin.banners]
  if (!b) return null
  return (
    <Alert variant="destructive">
      <TriangleAlert />
      <AlertTitle>{b.title}</AlertTitle>
      <AlertDescription>
        {b.body}
        {children}
      </AlertDescription>
    </Alert>
  )
}
