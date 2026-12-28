import { useEffect, useMemo, useState } from 'react'
import { useParams } from 'react-router'
import { Badge } from '@/components/ui/badge'
import { Checkbox } from '@/components/ui/checkbox'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { NativeSelect } from '@/components/ui/native-select'
import { Skeleton } from '@/components/ui/skeleton'
import { Textarea } from '@/components/ui/textarea'
import { EmptyState } from '@/components/common'
import { LoadError } from '@/components/infra/InfraFrame'
import { Section } from '@/components/infra/Section'
import { ReauthNotice, RestoredNote, ReviewDialog, SaveBar, SavedNotice } from '@/components/infra/EditReview'
import { UnsavedGuard, useStoredDraft, writeStoredDraft } from '@/components/UnsavedGuard'
import { t } from '@/i18n'
import { ApiError } from '@/lib/api'
import { HIDDEN, keepHost, parseHost, partlyLost, type HostDraft } from '@/lib/draftStore'
import { withoutSpec } from '@/lib/hostPage'
import { useInfraHost, type FeatureConf } from '@/lib/infra'
import { useEditFlow, writeNeed, useFeatureSpecs, useHostVars, useSecrets, useWriteState, type FeatureSpec, type SettingSpec } from '@/lib/infraEdit'
import { hostTabAllowed } from '@/lib/navPages'
import { useMeta } from '@/providers/meta'

const asText = (v: unknown) => (v === undefined || v === null ? '' : String(v))

/** What the form knows of the host's SOPS file: whether the secrets editor is on and which keys it holds. */
type Secrets = { enabled: boolean; stored: Set<string> }

function FieldInput({ spec, value, onChange, id, stored }: { spec: SettingSpec; value: string; onChange: (v: string) => void; id: string; stored?: boolean | null }) {
  if (spec.secret) {
    if (stored === null || stored === undefined) return <p className="text-xs text-muted-foreground">{t.infra.edit.features.secret}</p>
    return (
      <Textarea
        id={id}
        autoComplete="off"
        spellCheck={false}
        rows={2}
        value={value}
        placeholder={stored ? t.infra.edit.features.secretStored : t.infra.edit.features.secretUnset}
        onChange={(e) => onChange(e.target.value)}
        className="font-mono text-xs"
      />
    )
  }
  if (value === HIDDEN) return <Input id={id} value={value} readOnly className="font-mono" />
  if (spec.type === 'enum' || spec.type === 'bool') {
    const opts = spec.type === 'bool' ? ['true', 'false'] : (spec.enum ?? [])
    return (
      <NativeSelect id={id} value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">{t.infra.edit.features.empty}</option>
        {opts.map((o) => (
          <option key={o} value={o}>
            {o}
          </option>
        ))}
      </NativeSelect>
    )
  }
  return (
    <Input
      id={id}
      value={value}
      type={spec.type === 'int' ? 'number' : 'text'}
      min={spec.min}
      max={spec.max}
      placeholder={t.infra.edit.features.empty}
      onChange={(e) => onChange(e.target.value)}
      className="font-mono"
    />
  )
}

type Values = Record<string, string>
type FeatureForm = { enabled: boolean; vals: Values }

/** The form as the file has it: a feature's settings as text, secrets empty. */
const formOf = (spec: FeatureSpec, present: boolean, settings: Record<string, unknown>): FeatureForm => ({
  enabled: present,
  vals: Object.fromEntries(spec.settings.map((s) => [s.name, asText(settings[s.name])])),
})

/** How many things of the form differ from the file; a typed secret counts. The settings of a feature left off are not saved. */
const formChanges = (a: FeatureForm, file: FeatureForm) => (a.enabled === file.enabled ? 0 : 1) + (a.enabled ? Object.keys(a.vals).filter((k) => a.vals[k] !== (file.vals[k] ?? '')).length : 0)

function FeatureCard({ spec, form, disabled, secrets, onChange }: { spec: FeatureSpec; form: FeatureForm; disabled: boolean; secrets: Secrets; onChange: (f: FeatureForm) => void }) {
  return (
    <fieldset disabled={disabled} className="min-w-0 rounded-xl border bg-card p-4 shadow-xs disabled:opacity-60">
      <legend className="sr-only">{spec.name}</legend>
      <div className="flex flex-wrap items-center gap-3">
        <span className="font-mono text-sm font-medium">{spec.name}</span>
        {spec.description && <span className="text-xs text-muted-foreground">{spec.description}</span>}
      </div>
      <div className="mt-3 flex items-center gap-2">
        <Checkbox id={`on-${spec.name}`} checked={form.enabled} disabled={disabled} onCheckedChange={(v) => onChange({ ...form, enabled: !!v })} />
        <Label htmlFor={`on-${spec.name}`}>{t.infra.edit.features.on}</Label>
      </div>
      {form.enabled && (
        <div className="mt-4 grid gap-4 sm:grid-cols-2">
          {spec.settings.map((s) => (
            <div key={s.name} className="space-y-1">
              <Label htmlFor={`${spec.name}-${s.name}`} className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-xs">{s.name}</span>
                {s.required && <span className="text-xs text-destructive">{t.infra.edit.features.required}</span>}
              </Label>
              <FieldInput
                spec={s}
                id={`${spec.name}-${s.name}`}
                stored={secrets.enabled ? secrets.stored.has(`feature_${spec.name}_${s.name}`) : null}
                value={form.vals[s.name] ?? ''}
                onChange={(v) => onChange({ ...form, vals: { ...form.vals, [s.name]: v } })}
              />
              {s.description && <p className="text-xs text-muted-foreground">{s.description}</p>}
              {s.default !== undefined && s.default !== null && !s.secret && <p className="text-xs text-muted-foreground">{t.infra.edit.features.defaultIs(String(s.default))}</p>}
            </div>
          ))}
        </div>
      )}
    </fieldset>
  )
}

/** The settings a feature's save sends; an empty box is left out, which keeps a stored secret. */
function settingsOf(spec: FeatureSpec, vals: Values): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const s of spec.settings) {
    const v = vals[s.name]
    if (v === undefined || v === '') continue
    out[s.name] = v === HIDDEN && !s.secret ? v : s.type === 'int' ? Number(v) : s.type === 'bool' ? v === 'true' : v
  }
  return out
}

/** The file as the host page has it: read only, values that look like secrets replaced. */
function RedactedVars({ text, hidden }: { text: string; hidden: number }) {
  return (
    <>
      {hidden > 0 && <p className="mb-2 text-xs text-muted-foreground">{t.infra.host.hidden(hidden)}</p>}
      <pre className="overflow-x-auto rounded-xl border bg-muted/40 p-4 font-mono text-xs leading-relaxed">{text}</pre>
    </>
  )
}

/** The YAML, after the feature switches and folded away. forced: it holds an unsaved change and cannot be folded. */
function Advanced({ forced, children }: { forced?: boolean; children: React.ReactNode }) {
  const [open, setOpen] = useState(false)
  // once forced open it stays so until folded by hand: undoing the change must not hide the box being typed in
  if (forced && !open) setOpen(true)
  return (
    <details open={open || forced} className="mb-8">
      <summary
        className="mb-3 w-fit cursor-pointer text-base font-semibold"
        onClick={(e) => {
          e.preventDefault()
          if (!forced) setOpen((o) => !o)
        }}
      >
        {t.infra.host.advanced}
      </summary>
      {children}
    </details>
  )
}

function FeatureStates({ features }: { features: FeatureConf[] }) {
  return (
    <ul className="space-y-1 text-sm">
      {features.map((f) => (
        <li key={f.name} className="flex flex-wrap items-center gap-2">
          <span className="font-mono text-xs break-all">{f.name}</span>
          <Badge variant={f.enabled ? 'secondary' : 'outline'}>{f.enabled ? t.infra.host.enabled : t.infra.host.disabled}</Badge>
        </li>
      ))}
    </ul>
  )
}

/** For those who cannot write: only what the host page is made of, never the file or the secrets. */
function ConfigView({ name }: { name: string }) {
  const { meta } = useMeta()
  const q = useInfraHost(name, !!meta.user?.canInfra)
  if (!q.data) return q.isPending ? <Skeleton className="h-40 w-full" /> : <LoadError error={q.error} />
  const { host } = q.data
  return (
    <>
      <Section title={t.infra.host.features} hint={t.infra.host.featuresHint}>
        {host.features.length ? (
          <FeatureStates features={host.features} />
        ) : (
          <p className="text-sm text-muted-foreground">{t.infra.host.noFeatures}</p>
        )}
      </Section>
      <Advanced>
        <Section title={t.infra.host.vars} hint={host.hasVars ? t.infra.host.varsHint : undefined}>
          {host.vars ? <RedactedVars text={host.vars} hidden={host.hidden} /> : <p className="text-sm text-muted-foreground">{host.hidden > 0 ? t.infra.edit.vars.hidden : t.infra.host.noVars}</p>}
        </Section>
      </Advanced>
    </>
  )
}

export default function HostConfig() {
  const { name = '' } = useParams()
  const { meta } = useMeta()
  if (!hostTabAllowed(meta, 'config')) return <EmptyState title={t.infra.host.noAccess} />
  return meta.user?.canInfraWrite ? <ConfigEditor name={name} /> : <ConfigView name={name} />
}

function ConfigEditor({ name }: { name: string }) {
  const { meta } = useMeta()
  const canWrite = !!meta.user?.canInfraWrite
  const user = meta.user?.id ?? ''
  const write = useWriteState(canWrite)
  const vars = useHostVars(name, canWrite)
  const specs = useFeatureSpecs(canWrite)
  const host = useInfraHost(name, canWrite)
  const secretsQ = useSecrets(name, canWrite)
  const secrets: Secrets = { enabled: !!secretsQ.data?.enabled, stored: new Set(secretsQ.data?.file?.keys.map((k) => k.name)) }
  const flow = useEditFlow()
  const features = useMemo(() => specs.data?.features ?? [], [specs.data])
  // The forms take their values from the host and their base from the file: the host must have been read after the file, or a draft
  // could put old values on a new base and undo someone's change without a conflict.
  const current = !!host.data && host.dataUpdatedAt >= vars.dataUpdatedAt
  const refetchHost = host.refetch
  useEffect(() => {
    if (vars.dataUpdatedAt) void refetchHost()
  }, [vars.dataUpdatedAt, refetchHost])
  // a copy of the file kept from an earlier visit is read again first: a change started on it would end in a conflict
  const [cached] = useState(vars.dataUpdatedAt)
  const fresh = !!vars.data && vars.dataUpdatedAt !== cached
  const ready = !!vars.data && fresh && !!specs.data && current
  const stored = useStoredDraft(user, ready)
  // The file is offered as text when nothing is hidden, or when every hidden part has a placeholder line. Hidden values without
  // placeholders (hidden > 0, not masked) mean the server could not put them in lines of their own with certainty; it then sends no
  // text, and neither the file nor its features can be saved here.
  const rawEditable = !!vars.data && (vars.data.hidden === 0 || !!vars.data.masked)
  const extra = specs.data && current ? withoutSpec(host.data?.host.features ?? [], features) : []
  const restored = useMemo(() => (stored && ready ? parseHost(stored, features, rawEditable) : null), [stored, ready, features, rawEditable])
  // The one unsaved change of the page: host_vars and every feature write the same file, so only one editor holds changes at a time,
  // and it keeps the base of the file it started from.
  const [edited, setEdited] = useState<HostDraft | null>()
  const [noteClosed, setNoteClosed] = useState(false)
  const raw = edited === undefined ? restored : edited

  const fileForm = (spec: FeatureSpec) => {
    const cur = host.data?.host.features.find((x) => x.name === spec.name)
    return formOf(spec, !!cur && cur.enabled, cur?.settings ?? {})
  }
  const rawSpec = raw?.target === 'feature' ? features.find((f) => f.name === raw.name) : undefined
  const count = !raw
    ? 0
    : raw.target === 'vars'
      ? Number(raw.text !== (vars.data?.content ?? ''))
      : rawSpec
        ? formChanges({ enabled: raw.enabled, vals: { ...fileForm(rawSpec).vals, ...raw.vals } }, fileForm(rawSpec))
        : 1
  const draft = count > 0 ? raw : null
  const dirty = !!draft
  const lockedVars = !!draft && draft.target !== 'vars'
  const lockedFeature = (f: string) => !!draft && !(draft.target === 'feature' && draft.name === f)
  const kept = draft ? keepHost(draft, features, flow.scanAsked) : null
  const keep = kept ? (kept.lost ? 'lost' : 'kept') : undefined

  const discard = () => {
    setEdited(null)
    setNoteClosed(true)
    flow.forgetScan()
  }
  const reload = () => {
    discard()
    void vars.refetch()
    void host.refetch()
  }
  const path = `/infra/hosts/${encodeURIComponent(name)}`
  const save = () => {
    if (!draft) return
    const options = { hosts: [name], onSaved: discard }
    if (draft.target === 'vars') void flow.review('vars', `${path}/vars`, { base: draft.base, content: draft.text }, options)
    else if (rawSpec)
      void flow.review(
        `feature:${draft.name}`,
        `${path}/features/${encodeURIComponent(draft.name)}`,
        { base: draft.base, enabled: draft.enabled, settings: settingsOf(rawSpec, { ...fileForm(rawSpec).vals, ...draft.vals }) },
        options,
      )
  }
  const stale = write.data && !write.data.fresh
  const notFound = vars.error instanceof ApiError && vars.error.statusCode === 404

  const onRenew = () => writeStoredDraft(user, draft?.base ?? '', kept?.data ?? null)
  return (
    <>
      {vars.isPending || (!fresh && !vars.isError) ? (
        <Skeleton className="h-40 w-full" />
      ) : notFound && !fresh ? (
        <EmptyState title={t.infra.host.notFound} />
      ) : !vars.data || !fresh ? (
        <LoadError error={vars.error} />
      ) : (
        <>
          <p className="mb-4 text-xs text-muted-foreground">{t.infra.edit.commitNote}</p>
          {flow.saved && <SavedNotice saved={flow.saved} onDismiss={flow.dismiss} />}
          {restored && dirty && !noteClosed && <RestoredNote partly={!!stored && partlyLost(stored)} onDismiss={() => setNoteClosed(true)} />}
          {stale && <ReauthNotice need={writeNeed(write.data)} reason={write.data?.reason} keep={keep} />}

          {!rawEditable && <p className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">{t.infra.edit.vars.hidden}</p>}

          <Section title={t.infra.edit.features.title} hint={t.infra.edit.features.hint}>
            {specs.isPending || (!current && !host.isError) ? (
              <Skeleton className="h-24 w-full" />
            ) : !specs.data || !current ? (
              <LoadError error={specs.error ?? host.error} />
            ) : specs.data.features.length === 0 ? (
              <p className="text-sm text-muted-foreground">{t.infra.edit.features.none}</p>
            ) : (
              <div className="space-y-4">
                {specs.data.invalid.length > 0 && <p className="text-xs text-muted-foreground">{t.infra.edit.features.broken(specs.data.invalid.join(', '))}</p>}
                {draft && features.some((f) => lockedFeature(f.name)) && <p className="text-xs text-amber-700 dark:text-amber-400">{t.infra.edit.oneAtATime}</p>}
                {features.map((f) => {
                  const file = fileForm(f)
                  const mine = draft?.target === 'feature' && draft.name === f.name ? draft : null
                  return (
                    <FeatureCard
                      key={f.name}
                      spec={f}
                      form={mine ? { enabled: mine.enabled, vals: { ...file.vals, ...mine.vals } } : file}
                      disabled={!rawEditable || lockedFeature(f.name)}
                      secrets={secrets}
                      onChange={(next) => setEdited({ target: 'feature', name: f.name, base: mine?.base ?? vars.data.base, ...next })}
                    />
                  )
                })}
              </div>
            )}
          </Section>

          {extra.length > 0 && (
            <Section title={t.infra.edit.features.noSpec} hint={rawEditable ? t.infra.edit.features.noSpecHint : undefined}>
              <FeatureStates features={extra} />
            </Section>
          )}

          {(rawEditable || draft?.target === 'vars') && (
            <Advanced forced={draft?.target === 'vars'}>
              <Section title={t.infra.edit.vars.title} hint={t.infra.edit.vars.hint}>
                {vars.data.masked && <p className="mb-2 text-xs text-muted-foreground">{t.infra.edit.vars.masked(vars.data.hidden)}</p>}
                {!vars.data.exists && <p className="mb-2 text-xs text-muted-foreground">{t.infra.edit.vars.newFile}</p>}
                {lockedVars && <p className="mb-2 text-xs text-amber-700 dark:text-amber-400">{t.infra.edit.oneAtATime}</p>}
                <Textarea
                  aria-label={t.infra.edit.vars.label}
                  value={draft?.target === 'vars' ? draft.text : vars.data.content}
                  disabled={lockedVars}
                  onChange={(e) => setEdited({ target: 'vars', base: draft?.target === 'vars' ? draft.base : vars.data.base, text: e.target.value })}
                  spellCheck={false}
                  className="min-h-64 font-mono text-xs leading-relaxed"
                />
              </Section>
            </Advanced>
          )}
          {dirty && <SaveBar text={t.infra.edit.bar.unsaved(count)} onDiscard={discard} onSave={save} canSave={rawEditable} />}
          <ReviewDialog flow={flow} title={t.infra.edit.reviewTitle} keep={keep} onReload={reload} />
        </>
      )}
      <UnsavedGuard dirty={dirty} lost={kept?.lost} committing={flow.state.phase === 'committing'} onRenew={onRenew} />
    </>
  )
}
