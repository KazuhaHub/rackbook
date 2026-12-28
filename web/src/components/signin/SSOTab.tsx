import { CircleAlert, CircleCheck, FlaskConical, Info, TriangleAlert } from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { NativeSelect } from '@/components/ui/native-select'
import { Textarea } from '@/components/ui/textarea'
import { ActionError } from '@/components/ActionError'
import { roleLabel } from '@/components/layout/UserMenu'
import { t } from '@/i18n'
import type { SecretIntent, SignInSettings, SignInView, Trial } from '@/lib/signinApi'
import { FOLDS, mustOpen, setAt, splitList, type Problems } from '@/lib/signinDraft'
import { Field, SecretField, Section, problemText } from './fields'

type Props = {
  view: SignInView
  draft: SignInSettings
  problems: Problems
  secrets: SecretIntent
  locked: boolean
  onChange: (next: SignInSettings) => void
  onSecrets: (next: SecretIntent) => void
  /** the test sign-in */
  onTest: () => void
  testing: boolean
  testError: unknown
  testText: (e: unknown) => string
  /** the settings that differ from the saved ones, and those the last preview refused */
  changed: string[]
  refused: string[]
  trial: Trial | null
  /** fingerprint of the draft as the last preview computed it ('' = none yet) */
  fingerprint: string
  /** the preview says a test with these settings and this secret has passed */
  tested: boolean
  onDismissTrial: () => void
}

/** The SSO tab: the OIDC provider (design-local-accounts.md, 9.4), its secret, its test sign-in and the trusted outside issuers. */
export function SSOTab({ view, draft, problems, secrets, locked, onChange, onSecrets, onTest, testing, testError, testText, changed, refused, trial, fingerprint, tested, onDismissTrial }: Props) {
  const L = t.signin.sso
  const set = (key: string, v: unknown) => onChange(setAt(draft, key, v))
  const pins = view.pins
  const o = draft.oidc
  const pairChanged = o.issuer !== view.settings.oidc.issuer || o.client_id !== view.settings.oidc.client_id
  const requiresSecret = !!(o.issuer && o.client_id) && pairChanged && view.secrets.oidc?.source !== 'env'
  const off = !o.issuer && !o.client_id
  const problem = view.sso.problem

  return (
    <div className="space-y-4">
      <Section title={L.title}>
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <span className="font-medium">{L.status}</span>
          {view.sso.active ? <Badge>{L.statusActive}</Badge> : <Badge variant="outline">{L.statusOff}</Badge>}
          {!view.sso.configured && <span className="text-muted-foreground">{L.notConfigured}</span>}
        </div>
        {problem && (
          <p className="flex items-start gap-1.5 text-xs text-destructive">
            <CircleAlert className="mt-px size-3.5 shrink-0" />
            {t.signin.ssoProblems[problem as keyof typeof t.signin.ssoProblems] ?? problem}
          </p>
        )}
        {pins.pinned && (
          <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
            <Info className="mt-px size-3.5 shrink-0" /> {L.pinnedHelp}
          </p>
        )}
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={L.issuer} htmlFor="si-issuer" help={pins.issuer ? undefined : L.issuerHelp} error={problemText(problems['oidc.issuer'], 'oidc.issuer', view.bounds, false)}>
            <Input id="si-issuer" value={pins.issuer ? (pins.issuerValue ?? o.issuer) : o.issuer} disabled={locked || !!pins.issuer} readOnly={!!pins.issuer} autoComplete="off" spellCheck={false} placeholder="https://login.example.com/" aria-invalid={problems['oidc.issuer'] ? true : undefined} onChange={(e) => set('oidc.issuer', e.target.value.trim())} className="font-mono" />
            {pins.issuer && <Badge variant="secondary">{L.pinnedBadge}</Badge>}
          </Field>
          <Field label={L.clientId} htmlFor="si-client" error={problemText(problems['oidc.client_id'], 'oidc.client_id', view.bounds, false)}>
            <Input id="si-client" value={pins.clientId ? (pins.clientIdValue ?? o.client_id) : o.client_id} disabled={locked || !!pins.clientId} readOnly={!!pins.clientId} autoComplete="off" spellCheck={false} aria-invalid={problems['oidc.client_id'] ? true : undefined} onChange={(e) => set('oidc.client_id', e.target.value.trim())} className="font-mono" />
            {pins.clientId && <Badge variant="secondary">{L.pinnedBadge}</Badge>}
          </Field>
        </div>
        <SecretField name="oidc_client_secret" has={view.has_oidc_client_secret} view={view.secrets.oidc} available={view.secrets.available} intent={secrets} onIntent={onSecrets} disabled={locked} required={requiresSecret} />
        <Alert>
          <TriangleAlert />
          <AlertDescription>{L.risk}</AlertDescription>
        </Alert>
      </Section>

      <Section
        title={L.more}
        fold={{
          summary: [L.scopes, L.tenants, L.identityClaim, L.identity, L.nameClaim, L.label].join(t.common.listSep),
          force: !!view.oidcWarning || mustOpen(FOLDS.sso, changed, problems, refused),
        }}
      >
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={L.scopes} htmlFor="si-scopes" help={L.scopesHelp}>
            <Textarea id="si-scopes" rows={3} value={o.scopes.join('\n')} disabled={locked || off} spellCheck={false} onChange={(e) => set('oidc.scopes', splitList(e.target.value))} className="font-mono" />
          </Field>
          <Field label={L.tenants} htmlFor="si-tenants" help={L.tenantsHelp}>
            <Textarea id="si-tenants" rows={3} value={o.allowed_tenants.join('\n')} disabled={locked || off} spellCheck={false} onChange={(e) => set('oidc.allowed_tenants', splitList(e.target.value))} className="font-mono" />
          </Field>
          <Field label={L.identityClaim} htmlFor="si-idclaim" help={L.identityClaimHelp}>
            <Input id="si-idclaim" value={o.identity_claim} disabled={locked || off} autoComplete="off" spellCheck={false} onChange={(e) => set('oidc.identity_claim', e.target.value.trim())} className="font-mono" />
          </Field>
          <Field label={L.identity} htmlFor="si-identity">
            <NativeSelect id="si-identity" value={o.identity} disabled={locked || off} onChange={(e) => set('oidc.identity', e.target.value)}>
              {(['claim', 'subject'] as const).map((k) => (
                <option key={k} value={k}>
                  {L.identities[k]}
                </option>
              ))}
            </NativeSelect>
          </Field>
          <Field label={L.nameClaim} htmlFor="si-nameclaim">
            <Input id="si-nameclaim" value={o.name_claim} disabled={locked || off} autoComplete="off" spellCheck={false} onChange={(e) => set('oidc.name_claim', e.target.value.trim())} className="font-mono" />
          </Field>
          <Field label={L.label} htmlFor="si-label" help={L.labelHelp}>
            <Input id="si-label" value={o.label} disabled={locked || off} maxLength={120} autoComplete="off" onChange={(e) => set('oidc.label', e.target.value)} />
          </Field>
        </div>
        {view.oidcWarning && (
          <p className="flex items-start gap-1.5 text-xs text-amber-700 dark:text-amber-400">
            <TriangleAlert className="mt-px size-3.5 shrink-0" />
            <span className="min-w-0 break-words">{L.identityClaimWarning(view.oidcWarning.params.claim)}</span>
          </p>
        )}
      </Section>

      <Section title={t.signin.test.title}>
        <p className="text-sm text-muted-foreground">{t.signin.test.help}</p>
        <div>
          <Button type="button" variant="outline" disabled={testing || off || locked} onClick={onTest}>
            <FlaskConical /> {testing ? t.signin.test.starting : t.signin.test.start}
          </Button>
        </div>
        <ActionError error={testError} again={t.signin.test.start} text={testText} />
        {trial && <TrialResult trial={trial} fingerprint={fingerprint} tested={tested} onDismiss={onDismissTrial} />}
      </Section>

      <Section title={L.trustedTitle}>
        <p className="flex items-start gap-1.5 text-xs text-amber-700 dark:text-amber-400">
          <TriangleAlert className="mt-px size-3.5 shrink-0" /> {L.trustedWarning}
        </p>
        {view.trustedIssuers.length === 0 ? (
          <p className="text-sm text-muted-foreground">{L.trustedNone}</p>
        ) : (
          <ul className="space-y-2">
            {view.trustedIssuers.map((i) => (
              <li key={i.issuer} className="min-w-0 space-y-0.5 rounded-lg border px-3 py-2 text-sm">
                <div className="font-mono text-[0.8125rem] break-all">{i.issuer}</div>
                <div className="flex flex-wrap gap-x-4 gap-y-0.5 text-xs text-muted-foreground">
                  <span>
                    {L.trustedAlias}
                    {t.common.colon}
                    <span className="font-mono">{i.alias}</span>
                  </span>
                  <span>
                    {L.trustedKind}
                    {t.common.colon}
                    {i.kind}
                  </span>
                  <span className="min-w-0 break-all">
                    {L.trustedAudience}
                    {t.common.colon}
                    <span className="font-mono">{i.audience}</span>
                  </span>
                  {i.introspection && <span>{L.trustedIntrospection}</span>}
                </div>
              </li>
            ))}
          </ul>
        )}
        <p className="text-xs text-muted-foreground">{L.trustedEdited}</p>
      </Section>
    </div>
  )
}

/** The outcome of a test sign-in. */
function TrialResult({ trial, fingerprint, tested, onDismiss }: { trial: Trial; fingerprint: string; tested: boolean; onDismiss: () => void }) {
  const T = t.signin.test
  if (trial.state === 'pending') return <p className="text-sm text-muted-foreground">{T.pending}</p>
  const failed = trial.state === 'failed'
  const vouches = fingerprint === '' ? null : fingerprint === trial.fingerprint && tested
  return (
    <Alert variant={failed || (trial.state === 'ok' && !trial.admin) ? 'destructive' : 'default'} data-testid="trial-result">
      {failed ? <CircleAlert /> : <CircleCheck />}
      <AlertTitle>{failed ? T.failed : T.ok}</AlertTitle>
      <AlertDescription>
        {failed ? (
          <p>{T.reasons[(trial.reason ?? 'idp_error') as keyof typeof T.reasons] ?? trial.reason}</p>
        ) : (
          <div className="space-y-1">
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-0.5 text-sm">
              <dt className="text-muted-foreground">{T.identity}</dt>
              <dd className="font-mono break-all">{trial.identity}</dd>
              {trial.name && (
                <>
                  <dt className="text-muted-foreground">{T.name}</dt>
                  <dd className="break-words">{trial.name}</dd>
                </>
              )}
              <dt className="text-muted-foreground">{T.role}</dt>
              <dd>{trial.role ? roleLabel(trial.role) : '—'}</dd>
            </dl>
            <p className="font-medium">{trial.admin ? T.admin : T.notAdmin}</p>
            <p className="text-xs">{vouches === null ? T.unknownYet : vouches ? T.vouches : T.stale}</p>
          </div>
        )}
        <div className="mt-2">
          <Button type="button" size="sm" variant="ghost" onClick={onDismiss}>
            {T.dismiss}
          </Button>
        </div>
      </AlertDescription>
    </Alert>
  )
}
