import { Info, TriangleAlert } from 'lucide-react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Input } from '@/components/ui/input'
import { NativeSelect } from '@/components/ui/native-select'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { t } from '@/i18n'
import { bound, type DirectPush, type SecretIntent, type SignInSettings, type SignInView } from '@/lib/signinApi'
import { FOLDS, mustOpen, setAt, type Problems } from '@/lib/signinDraft'
import { DurationField, Field, NumberField, SecretField, Section, ToggleRow, problemText } from './fields'

type Props = {
  view: SignInView
  draft: SignInSettings
  problems: Problems
  secrets: SecretIntent
  locked: boolean
  onChange: (next: SignInSettings) => void
  onSecrets: (next: SecretIntent) => void
  /** the settings that differ from the saved ones, and those the last preview refused */
  changed: string[]
  refused: string[]
}

const MODES = ['dual', 'sso_first', 'sso_redirect', 'local_only'] as const
const PROVIDERS = ['image', 'turnstile', 'recaptcha', 'hcaptcha'] as const
const SCOPES = ['ip', 'ip_account', 'account'] as const

/** A direct-commit rule as rackbook.yml writes it. */
const ruleText = (r: DirectPush) =>
  `{${(['users', 'roles', 'collections'] as const)
    .filter((k) => r[k].length > 0)
    .map((k) => `${k}: [${r[k].join(', ')}]`)
    .join(', ')}}`

/** The Security tab: login mode, local accounts, CAPTCHA, throttle, lock, limits and the MCP switch (design-local-accounts.md, 9.1). */
export function SecurityTab({ view, draft, problems, secrets, locked, onChange, onSecrets, changed, refused }: Props) {
  const L = t.signin
  const set = (key: string, v: unknown) => onChange(setAt(draft, key, v))
  const bounds = view.bounds
  const cap = bound(bounds, 'nist_cap')
  const tokenProvider = draft.captcha.provider !== 'image'
  const localAdmin = view.local.adminExists
  const ssoOn = view.sso.active
  const open = (keys: readonly string[]) => mustOpen(keys, changed, problems, refused)
  const summary = (...labels: string[]) => labels.join(t.common.listSep)

  return (
    <div className="space-y-4">
      <Section title={L.login.title}>
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={L.login.mode} htmlFor="si-mode" help={L.login.modeHelp}>
            <NativeSelect id="si-mode" value={draft.login.mode} disabled={locked} onChange={(e) => set('login.mode', e.target.value)}>
              {MODES.map((m) => (
                <option key={m} value={m}>
                  {L.login.modes[m]}
                </option>
              ))}
            </NativeSelect>
          </Field>
        </div>
        {!ssoOn && (
          <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
            <Info className="mt-px size-3.5 shrink-0" /> {L.login.modeNoSSO}
          </p>
        )}
        <ToggleRow id="si-ssoonly" label={L.login.ssoOnly} help={L.login.ssoOnlyHelp} checked={draft.login.sso_only} disabled={locked} onChange={(v) => set('login.sso_only', v)} />
        {!localAdmin && (
          <Alert>
            <TriangleAlert />
            <AlertDescription>{L.login.noLocalAdmin}</AlertDescription>
          </Alert>
        )}
      </Section>

      <Section title={L.local.title} fold={{ summary: summary(L.local.minLength, L.local.inviteTtl, L.local.resetTtl, L.local.reauthWindow), force: !view.local.available || open(FOLDS.local) }}>
        <p className="text-sm text-muted-foreground">{view.local.available ? L.local.available : L.local.unavailable}</p>
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={L.local.passwordless} htmlFor="si-pwless" help={L.local.passwordlessNotBuilt}>
            <Input id="si-pwless" value={L.local.off} disabled readOnly />
          </Field>
          <NumberField id="si-minlen" label={L.local.minLength} help={L.local.minLengthHelp} value={draft.local.password_min_length} bounds={bounds} keyName="local.password_min_length" problems={problems} disabled={locked} onChange={(v) => set('local.password_min_length', v)} />
          <DurationField id="si-invite" label={L.local.inviteTtl} help={L.local.durationHelp} value={draft.local.invite_ttl} bounds={bounds} keyName="local.invite_ttl" problems={problems} disabled={locked} onChange={(v) => set('local.invite_ttl', v)} />
          <DurationField id="si-reset" label={L.local.resetTtl} help={L.local.durationHelp} value={draft.local.reset_ttl} bounds={bounds} keyName="local.reset_ttl" problems={problems} disabled={locked} onChange={(v) => set('local.reset_ttl', v)} />
          <DurationField id="si-reauth" label={L.local.reauthWindow} help={L.local.reauthHelp} value={draft.local.reauth_window} bounds={bounds} keyName="local.reauth_window" problems={problems} disabled={locked} onChange={(v) => set('local.reauth_window', v)} />
        </div>
      </Section>

      <Section title={L.captcha.title}>
        <ToggleRow id="si-cap-on" label={L.captcha.enabled} help={L.captcha.enabledHelp} checked={draft.captcha.enabled} disabled={locked} onChange={(v) => set('captcha.enabled', v)} />
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={L.captcha.provider} htmlFor="si-cap-provider">
            <NativeSelect id="si-cap-provider" value={draft.captcha.provider} disabled={locked} onChange={(e) => set('captcha.provider', e.target.value)}>
              {PROVIDERS.map((p) => (
                <option key={p} value={p}>
                  {L.captcha.providers[p]}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Field label={L.captcha.trigger} htmlFor="si-cap-trigger">
            <NativeSelect id="si-cap-trigger" value={draft.captcha.trigger} disabled={locked} onChange={(e) => set('captcha.trigger', e.target.value)}>
              {(['always', 'after_failures'] as const).map((k) => (
                <option key={k} value={k}>
                  {L.captcha.triggers[k]}
                </option>
              ))}
            </NativeSelect>
          </Field>
          {draft.captcha.trigger === 'after_failures' && (
            <NumberField id="si-cap-threshold" label={L.captcha.threshold} help={L.captcha.thresholdHelp} value={draft.captcha.threshold} bounds={bounds} keyName="captcha.threshold" problems={problems} disabled={locked} onChange={(v) => set('captcha.threshold', v)} />
          )}
        </div>
        {draft.captcha.provider === 'image' && (
          <Alert>
            <TriangleAlert />
            <AlertDescription>{L.captcha.imageWarning}</AlertDescription>
          </Alert>
        )}
        {tokenProvider && (
          <div className="grid gap-4 md:grid-cols-2">
            <Field label={L.captcha.siteKey} help={L.captcha.siteKeyHelp} htmlFor="si-cap-site" error={problemText(problems['captcha.site_key'], 'captcha.site_key', bounds, false)}>
              <Input id="si-cap-site" value={draft.captcha.site_key} disabled={locked} autoComplete="off" spellCheck={false} aria-invalid={problems['captcha.site_key'] ? true : undefined} onChange={(e) => set('captcha.site_key', e.target.value.trim())} className="font-mono" />
            </Field>
            <SecretField name="captcha_secret" provider={draft.captcha.provider} has={view.has_captcha_secret} view={view.secrets.captcha} available={view.secrets.available} intent={secrets} onIntent={onSecrets} disabled={locked} />
          </div>
        )}
        <fieldset className="space-y-2">
          <legend className="text-sm font-medium">{L.captcha.contexts}</legend>
          {(
            [
              ['si-cap-login', 'captcha.login', L.captcha.onLogin, draft.captcha.login],
              ['si-cap-links', 'captcha.links', L.captcha.onLinks, draft.captcha.links],
            ] as const
          ).map(([id, key, label, checked]) => (
            <div key={id} className="flex items-center gap-2">
              <Checkbox id={id} checked={checked} disabled={locked} onCheckedChange={(v) => set(key, v === true)} />
              <Label htmlFor={id}>{label}</Label>
            </div>
          ))}
        </fieldset>
      </Section>

      <Section title={L.throttle.title} fold={{ summary: summary(L.throttle.max, L.throttle.window), force: open(FOLDS.throttle) }}>
        <div className="grid gap-4 md:grid-cols-2">
          <NumberField id="si-thr-max" label={L.throttle.max} value={draft.throttle.max} bounds={bounds} keyName="throttle.max" problems={problems} disabled={locked} onChange={(v) => set('throttle.max', v)} />
          <DurationField id="si-thr-window" label={L.throttle.window} value={draft.throttle.window} bounds={bounds} keyName="throttle.window" problems={problems} disabled={locked} onChange={(v) => set('throttle.window', v)} />
        </div>
        <p className="text-xs text-muted-foreground">{L.throttle.help}</p>
      </Section>

      <Section title={L.lock.title} fold={{ summary: summary(L.local.off, L.lock.duration, L.lock.scope), force: draft.lock.enabled || open(FOLDS.lock) }}>
        <ToggleRow id="si-lock-on" label={L.lock.enabled} help={L.lock.enabledHelp} checked={draft.lock.enabled} disabled={locked} onChange={(v) => set('lock.enabled', v)} />
        <div className="grid gap-4 md:grid-cols-2">
          <DurationField id="si-lock-dur" label={L.lock.duration} value={draft.lock.duration} bounds={bounds} keyName="lock.duration" problems={problems} disabled={locked} onChange={(v) => set('lock.duration', v)} />
          <Field label={L.lock.scope} htmlFor="si-lock-scope">
            <NativeSelect id="si-lock-scope" value={draft.lock.scope} disabled={locked} onChange={(e) => set('lock.scope', e.target.value)}>
              {SCOPES.map((s) => (
                <option key={s} value={s}>
                  {L.lock.scopes[s]}
                </option>
              ))}
            </NativeSelect>
          </Field>
        </div>
        <p className="flex items-start gap-1.5 text-xs text-amber-700 dark:text-amber-400">
          <TriangleAlert className="mt-px size-3.5 shrink-0" />
          {L.lock.scopeWarnings[draft.lock.scope as (typeof SCOPES)[number]] ?? ''}
        </p>
      </Section>

      <Section title={L.limits.title} fold={{ summary: summary(L.limits.nistCap, L.limits.totpPerDay, L.limits.passkeyPerHour), force: open(FOLDS.limits) }}>
        <div className="grid gap-4 md:grid-cols-2">
          <NumberField id="si-nist" label={L.limits.nistCap} help={cap ? L.limits.nistCapHelp : undefined} value={draft.nist_cap} bounds={bounds} keyName="nist_cap" problems={problems} disabled={locked} onChange={(v) => set('nist_cap', v)} />
          <NumberField id="si-totp" label={L.limits.totpPerDay} value={draft.twofa_limits.totp_per_day} bounds={bounds} keyName="twofa_limits.totp_per_day" problems={problems} disabled={locked} onChange={(v) => set('twofa_limits.totp_per_day', v)} />
          <NumberField id="si-pk" label={L.limits.passkeyPerHour} value={draft.twofa_limits.passkey_path_per_hour} bounds={bounds} keyName="twofa_limits.passkey_path_per_hour" problems={problems} disabled={locked} onChange={(v) => set('twofa_limits.passkey_path_per_hour', v)} />
        </div>
      </Section>

      <Section title={L.mcp.title}>
        <ToggleRow id="si-mcp-direct" label={L.mcp.adminsDirect} help={L.mcp.adminsDirectHelp} checked={draft.mcp.admins_direct} disabled={locked || !view.mcp.enabled} onChange={(v) => set('mcp.admins_direct', v)} />
        {!view.mcp.enabled && (
          <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
            <Info className="mt-px size-3.5 shrink-0" /> {L.mcp.disabled}
          </p>
        )}
        {view.writeMode === 'pr' && (
          <Alert>
            <TriangleAlert />
            <AlertDescription>{L.mcp.prMode}</AlertDescription>
          </Alert>
        )}
        {view.mcp.otherDirectPush.length > 0 && (
          <Alert>
            <TriangleAlert />
            <AlertDescription>
              {L.mcp.otherRules}
              <ul className="mt-1 space-y-0.5">
                {view.mcp.otherDirectPush.map((r, i) => (
                  <li key={i} className="font-mono text-xs break-all">
                    {ruleText(r)}
                  </li>
                ))}
              </ul>
            </AlertDescription>
          </Alert>
        )}
      </Section>
    </div>
  )
}
