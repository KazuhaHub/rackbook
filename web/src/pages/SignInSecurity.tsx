import { useEffect, useMemo, useRef, useState } from 'react'
import { useLocation, useNavigate, useSearchParams } from 'react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CircleAlert, ExternalLink, GitPullRequest, Info, LockKeyhole, RotateCcw, ShieldAlert, TriangleAlert } from 'lucide-react'
import { toast } from 'sonner'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsIndicator, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { DiffView } from '@/components/types/DiffView'
import { EmptyState, PageHeader } from '@/components/common'
import { BannerAlert } from '@/components/signin/fields'
import { SecurityTab } from '@/components/signin/SecurityTab'
import { SSOTab } from '@/components/signin/SSOTab'
import { t } from '@/i18n'
import { ApiError, errorMessage } from '@/lib/api'
import {
  bannersKey,
  getTrial,
  previewSignIn,
  saveSignIn,
  signinKey,
  startTrial,
  useSignIn,
  type SecretIntent,
  type SignInPreview,
  type SignInSettings,
  type SignInView,
  type Trial,
} from '@/lib/signinApi'
import { dropDraft, keepDraft, noSecrets, sameSettings, secretsEmpty, takeDraft, validate } from '@/lib/signinDraft'
import { useMeta } from '@/providers/meta'

/** The words for a failed request, by the code the server answered. */
function failureText(e: unknown): string {
  const R = t.signin.refusals
  if (e instanceof ApiError) {
    if (e.code === 'audit_unavailable' && e.body?.committed) return R.audit_after_write
    if (e.code === 'unsupported') return t.signin.unsupported(e.message)
    if (R[e.code]) return R[e.code]
    if (e.code === 'bad_request') return e.message
  }
  return errorMessage(e)
}

/** The sent form of the secrets: a blank value means "keep", so it is not sent. */
function sendable(s: SecretIntent): SecretIntent {
  const set = Object.fromEntries(Object.entries(s.set).filter(([, v]) => (v ?? '').trim() !== ''))
  return { set, clear: s.clear }
}

/** Sign-in & security: the Security and Single sign-on tabs (design-local-accounts.md, 9). Admins only. */
export default function SignInSecurity() {
  const L = t.signin
  const { meta } = useMeta()
  const admin = !!meta.user?.canAdmin
  const q = useSignIn(admin)
  const header = <PageHeader icon={<LockKeyhole />} title={L.title} description={L.description} />
  if (!admin) {
    return (
      <div>
        {header}
        <EmptyState icon={<ShieldAlert />} title={L.adminOnly} />
      </div>
    )
  }
  return (
    <div>
      {header}
      {q.isPending ? (
        <Skeleton className="h-64 w-full" />
      ) : q.isError ? (
        <EmptyState icon={<CircleAlert className="size-8" />} title={L.loadFailed} body={failureText(q.error)} />
      ) : (
        // the editor restarts whenever the settings it was built from change
        <Editor key={q.data.version} view={q.data} refetch={() => q.refetch()} />
      )}
    </div>
  )
}

function Editor({ view, refetch }: { view: SignInView; refetch: () => Promise<unknown> }) {
  const L = t.signin
  const S = L.save
  const qc = useQueryClient()
  const { pathname } = useLocation()
  const navigate = useNavigate()
  const [params, setParams] = useSearchParams()
  const tab = /\/sso\/?$/.test(pathname) ? 'sso' : 'security'
  const testId = params.get('sso_test')
  const testError = params.get('error')

  // coming back from a test sign-in, the unsaved settings are restored (once: takeDraft removes them)
  const [draft, setDraft] = useState<SignInSettings>(() => (testId ? takeDraft(view.version) : null) ?? view.settings)
  const [secrets, setSecrets] = useState<SecretIntent>(noSecrets())
  const [preview, setPreview] = useState<{ draft: SignInSettings; secrets: string; data: SignInPreview } | null>(null)
  const [message, setMessage] = useState('')
  const [conflict, setConflict] = useState(false)
  const [failure, setFailure] = useState('')
  const [opened, setOpened] = useState<{ url: string } | null>(null)
  const [testing, setTesting] = useState(false)
  const [testFail, setTestFail] = useState('')
  const [trialShown, setTrialShown] = useState(true)

  const locked = view.readOnly || !view.loads || !view.auditAvailable
  const out = useMemo(() => sendable(secrets), [secrets])
  const secretsKey = JSON.stringify(out)
  const problems = validate(draft, view.bounds)
  const hasProblems = Object.keys(problems).length > 0
  const settingsDirty = !sameSettings(draft, view.settings)
  const dirty = settingsDirty || !secretsEmpty(out)
  const fresh = preview !== null && sameSettings(preview.draft, draft) && preview.secrets === secretsKey
  const p = fresh ? preview.data : null
  const changeCount = (p?.changes.length ?? 0) + out.clear.length + Object.keys(out.set).length

  const onError = (e: unknown) => {
    if (e instanceof ApiError && e.code === 'conflict') {
      setConflict(true)
      setPreview(null)
      return
    }
    setFailure(failureText(e))
  }
  const edit = (next: SignInSettings) => {
    setDraft(next)
    setFailure('')
    setOpened(null)
  }
  const editSecrets = (next: SecretIntent) => {
    setSecrets(next)
    setFailure('')
    setOpened(null)
  }

  const previewM = useMutation({
    mutationFn: () => previewSignIn(view.version, draft, out),
    onSuccess: (data) => setPreview({ draft, secrets: secretsKey, data }),
    onError,
  })
  const saveM = useMutation({
    mutationFn: () => saveSignIn(view.version, draft, out, message),
    onSuccess: async (r) => {
      setPreview(null)
      setMessage('')
      setSecrets(noSecrets()) // the values typed are gone from the page the moment they are saved
      await qc.invalidateQueries({ queryKey: bannersKey })
      if (r.pullRequest) {
        // nothing changes until the pull request is merged: the draft goes back to what is in force
        setOpened({ url: r.pullRequestUrl ?? '' })
        setDraft(view.settings)
        toast.success(S.savedPR)
        return
      }
      toast.success(r.changed ? S.saved : S.savedSecretsOnly)
      await qc.invalidateQueries({ queryKey: signinKey })
    },
    onError,
  })
  const busy = previewM.isPending || saveM.isPending
  const canSave = !!p && !p.refusal && (p.changed || changeCount > 0) && !locked && !busy

  // a test sign-in comes back here: its result, and a preview so that the page can say whether it vouches for the draft
  const trialQ = useQuery({
    queryKey: ['rb', 'signin-trial', testId],
    queryFn: () => getTrial(testId ?? ''),
    enabled: !!testId && !testError,
    retry: false,
    refetchInterval: (query) => (query.state.data?.state === 'pending' ? 1500 : false),
  })
  const expired: Trial | null = testError ? { id: testId ?? '', state: 'failed', reason: 'expired', admin: false, fingerprint: '', expires: '' } : null
  const trial = trialShown ? (expired ?? trialQ.data ?? null) : null
  const auto = useRef(false)
  useEffect(() => {
    if (testId && !auto.current && tab === 'sso') {
      auto.current = true
      dropDraft()
      previewM.mutate()
    }
  }, [testId, tab, previewM])
  const fingerprint = fresh ? preview.data.fingerprint : ''
  const tested = fresh ? preview.data.tested : false

  const test = async () => {
    setTestFail('')
    setTesting(true)
    try {
      keepDraft(view.version, draft) // settings only; a secret typed is never kept
      const r = await startTrial(draft, (secrets.set.oidc_client_secret ?? '').trim())
      window.location.assign(r.url)
    } catch (e) {
      setTesting(false)
      if (e instanceof ApiError && e.code === 'oidc_secret_required') setTestFail(L.test.secretNeeded)
      else setTestFail(failureText(e))
    }
  }

  const reload = async () => {
    setConflict(false)
    setPreview(null)
    await qc.invalidateQueries({ queryKey: signinKey })
    await refetch()
  }

  const dismissTrial = () => {
    setTrialShown(false)
    if (testId) {
      const next = new URLSearchParams(params)
      next.delete('sso_test')
      next.delete('error')
      setParams(next, { replace: true })
    }
  }

  const bannerCodes = view.banners.map((b) => b.code)
  const tabProps = { view, draft, problems, secrets, locked, onChange: edit, onSecrets: editSecrets }
  return (
    <div className="space-y-5">
      <p className="max-w-3xl text-sm text-muted-foreground">{view.writeMode === 'pr' ? L.introPR : L.intro}</p>

      {bannerCodes.map((c) => (
        <BannerAlert key={c} code={c} />
      ))}
      {!view.loads && (
        <Alert variant="destructive">
          <CircleAlert />
          <AlertTitle>{L.degradedTitle}</AlertTitle>
          <AlertDescription>
            {L.degradedBody}
            {view.problem && <code className="mt-1 block font-mono text-xs break-all" data-server-detail>{view.problem}</code>}
          </AlertDescription>
        </Alert>
      )}
      {view.readOnly && (
        <Alert>
          <Info />
          <AlertDescription>{L.readOnly}</AlertDescription>
        </Alert>
      )}
      {conflict && (
        <Alert variant="destructive">
          <CircleAlert />
          <AlertTitle>{L.conflictTitle}</AlertTitle>
          <AlertDescription>
            {L.conflictBody}
            <div className="mt-2">
              <Button size="sm" variant="outline" onClick={() => void reload()}>
                <RotateCcw /> {L.reload}
              </Button>
            </div>
          </AlertDescription>
        </Alert>
      )}

      <Tabs value={tab} onValueChange={(v) => navigate(v === 'sso' ? '/admin/signin/sso' : '/admin/signin')}>
        <TabsList>
          <TabsIndicator />
          <TabsTrigger value="security">{L.tabs.security}</TabsTrigger>
          <TabsTrigger value="sso">{L.tabs.sso}</TabsTrigger>
        </TabsList>
        <TabsContent value="security">
          <SecurityTab {...tabProps} />
        </TabsContent>
        <TabsContent value="sso">
          <SSOTab {...tabProps} onTest={() => void test()} testing={testing} testError={testFail} trial={trial} fingerprint={fingerprint} tested={tested} onDismissTrial={dismissTrial} />
        </TabsContent>
      </Tabs>

      <div className="flex flex-wrap items-center gap-2 border-t pt-4">
        <Button onClick={() => previewM.mutate()} disabled={!dirty || locked || busy || hasProblems}>
          {previewM.isPending ? S.previewing : S.preview}
        </Button>
        <Button
          variant="outline"
          disabled={!dirty || busy}
          onClick={() => {
            setDraft(view.settings)
            setSecrets(noSecrets())
            setPreview(null)
            setFailure('')
          }}
        >
          <RotateCcw /> {S.discard}
        </Button>
        <span className="text-xs text-muted-foreground">{dirty ? S.unsaved(Math.max(1, changeCount)) : S.noChanges}</span>
        {hasProblems && (
          <span className="flex items-center gap-1 text-xs text-destructive">
            <TriangleAlert className="size-3.5" /> {L.refusals.invalid_settings}
          </span>
        )}
      </div>

      {failure && (
        <Alert variant="destructive" role="alert">
          <CircleAlert />
          <AlertDescription>{failure}</AlertDescription>
        </Alert>
      )}

      {opened && (
        <Alert>
          <GitPullRequest />
          <AlertTitle>{S.savedPR}</AlertTitle>
          <AlertDescription>
            {S.prNote}
            {opened.url && (
              <div className="mt-2">
                <Button size="sm" variant="outline" render={<a href={opened.url} target="_blank" rel="noreferrer noopener" />}>
                  <ExternalLink /> {S.openPR}
                </Button>
              </div>
            )}
          </AlertDescription>
        </Alert>
      )}

      {p && (
        <section className="min-w-0 space-y-4 rounded-xl border bg-card p-4 shadow-xs" aria-labelledby="si-preview">
          <h3 id="si-preview" className="text-sm font-semibold">
            {S.previewTitle}
          </h3>
          {p.refusal && (
            <Alert variant="destructive">
              <CircleAlert />
              <AlertTitle>{S.refusedTitle}</AlertTitle>
              <AlertDescription>
                {L.refusals[p.refusal.code] ?? p.refusal.message}
                {p.refusal.code === 'invalid_settings' && p.refusal.fields && (
                  <ul className="mt-1 space-y-0.5">
                    {p.refusal.fields.map((f) => (
                      <li key={f.field + f.message} className="text-xs break-words">
                        <code className="font-mono">{f.field}</code>
                        {t.common.colon}
                        {L.fieldErrors[f.code ?? '']?.(f.params ?? {}) ?? f.message}
                        {f.code === 'loader' && typeof f.params?.detail === 'string' && <code className="mt-0.5 block font-mono break-all" data-server-detail>{f.params.detail}</code>}
                      </li>
                    ))}
                  </ul>
                )}
              </AlertDescription>
            </Alert>
          )}
          {p.notes.length > 0 && (
            <div className="space-y-1">
              <h4 className="text-xs font-semibold text-muted-foreground">{S.notes}</h4>
              <ul className="space-y-1">
                {p.notes.map((n) => (
                  <li key={n.code} className="flex items-start gap-1.5 text-sm text-amber-700 dark:text-amber-400">
                    <TriangleAlert className="mt-0.5 size-3.5 shrink-0" />
                    <span className="min-w-0 break-words">{S.noteCodes[n.code] ?? n.message}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {p.changes.length > 0 && (
            <div className="space-y-1">
              <h4 className="text-xs font-semibold text-muted-foreground">{S.changes}</h4>
              <ul className="space-y-0.5">
                {p.changes.map((c) => (
                  <li key={c.path} className="font-mono text-xs break-all">
                    {S.changeLine(`auth.${c.path}`, c.from, c.to)}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {p.secrets.length > 0 && (
            <div className="space-y-1">
              <h4 className="text-xs font-semibold text-muted-foreground">{S.secrets}</h4>
              <ul className="space-y-0.5">
                {p.secrets.map((s) => (
                  <li key={s.name + s.action} className="font-mono text-xs break-all">
                    {s.action === 'set' ? S.secretSet(s.name) : S.secretClear(s.name)}
                  </li>
                ))}
              </ul>
              <p className="text-xs text-muted-foreground">{S.secretNote}</p>
            </div>
          )}
          {p.changed && (
            <div className="space-y-1.5">
              <h4 className="text-xs font-semibold text-muted-foreground">
                {S.diffTitle}
                {t.common.colon}
                <code className="font-mono">{p.file}</code>
              </h4>
              <DiffView diff={p.diff} className="max-h-[24rem]" />
            </div>
          )}
          {!p.changed && p.secrets.length === 0 && <p className="text-sm text-muted-foreground">{S.noChanges}</p>}
          {!p.refusal && (p.changed || p.secrets.length > 0) && (
            <div className="space-y-3">
              {p.changed && (
                <div className="space-y-1.5">
                  <Label htmlFor="si-msg">{S.message}</Label>
                  <Input id="si-msg" value={message} onChange={(e) => setMessage(e.target.value)} placeholder={p.subject} maxLength={200} autoComplete="off" />
                  <p className="text-xs text-muted-foreground">{p.pullRequest ? S.prMode : S.pushMode}</p>
                </div>
              )}
              <Button onClick={() => saveM.mutate()} disabled={!canSave}>
                {saveM.isPending ? S.saving : p.pullRequest && p.changed ? S.saveAsPR : S.save}
              </Button>
            </div>
          )}
        </section>
      )}
    </div>
  )
}
