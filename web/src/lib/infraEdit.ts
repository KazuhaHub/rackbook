import { useCallback, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { t } from '@/i18n'
import { ApiError, apiFetch } from './api'
import { freshNeed, type FreshNeed } from './freshSignInLogic.ts'
import { findsSecret } from './draftStore.ts'
import type { HostList } from './infra'

export type Issue = {
  code: string
  severity: 'error' | 'confirm' | 'warning'
  file?: string
  path?: string
  params?: Record<string, string>
  message: string
}
export type FileDiff = { path: string; status: 'added' | 'modified' | 'removed'; diff: string }
export type Outcome = { commit?: string; diffs: FileDiff[]; issues: Issue[]; blocked: boolean }

export type FileState = { path: string; exists: boolean; base: string; content: string; hidden: number; masked?: boolean }
export type SettingSpec = {
  name: string
  type: 'string' | 'int' | 'bool' | 'enum'
  description?: string
  enum?: string[]
  default?: unknown
  required?: boolean
  requiredWhen?: Record<string, unknown>
  secret?: boolean
  pattern?: string
  min?: number
  max?: number
}
export type FeatureSpec = { name: string; description?: string; type?: string; settings: SettingSpec[] }
export type Membership = { groups: string[]; hosts: string[]; direct: Record<string, string[]> }
export type InventoryFile = { base: string; membership: Membership }
export type SSHAdminKey = { name: string; key: string; options?: string[]; from?: string }
export type SSHAdminKeyInfo = SSHAdminKey & { type: string; fingerprint: string; comment?: string }
export type SSHAdminState = {
  base: string
  configured: boolean
  keys: SSHAdminKeyInfo[]
  hosts: string[]
  managed: string[]
  problems: Issue[]
}
export type SSHKeyInfo = { key: string; type: string; fingerprint: string; comment?: string }
/** A public key an AI client proposed with the caller's account; it waits in the server's memory. */
export type SSHProposal = { id: string; name: string; key: string; type: string; client: string; expiresInSeconds: number }
export type WriteState = { enabled: boolean; secrets?: boolean; fresh: boolean; signedInAt?: string; maxAgeSeconds: number; method?: string; signin?: string; reason?: string }

/** How to renew the sign-in, from the write state of the server. */
export const writeNeed = (w: Pick<WriteState, 'method' | 'signin' | 'maxAgeSeconds'> | undefined) => freshNeed(w)
export type SecretKey = { name: string; editable: boolean }
export type SecretsFile = {
  host: string
  path: string
  exists: boolean
  base: string
  keys: SecretKey[]
  recipients: string[]
  /** the recipients of the file's creation rule in .sops.yaml (null = no rule) */
  rule: string[] | null
  canDecrypt: boolean
  lastModified?: string
  problem?: string
}
export type SecretsPage = { file?: SecretsFile; enabled: boolean; canWrite: boolean; publicKey: string }

const quiet = { staleTime: 0, refetchOnWindowFocus: false, refetchInterval: false as const, retry: false }

export const useWriteState = (enabled: boolean) =>
  useQuery({ queryKey: ['rb', 'infra', 'write'], queryFn: () => apiFetch<WriteState>('/infra/write'), enabled, ...quiet })
export const useHostVars = (host: string, enabled: boolean) =>
  useQuery({ queryKey: ['rb', 'infra', 'vars', host], queryFn: () => apiFetch<FileState>(`/infra/hosts/${encodeURIComponent(host)}/vars`), enabled, ...quiet, refetchOnMount: 'always' })
export const useSecrets = (host: string, enabled: boolean) =>
  useQuery({ queryKey: ['rb', 'infra', 'secrets', host], queryFn: () => apiFetch<SecretsPage>(`/infra/hosts/${encodeURIComponent(host)}/secrets`), enabled, ...quiet })
export const useFeatureSpecs = (enabled: boolean) =>
  useQuery({ queryKey: ['rb', 'infra', 'features'], queryFn: () => apiFetch<{ features: FeatureSpec[]; invalid: string[] }>('/infra/features'), enabled, ...quiet })
export const useInfraGroups = (enabled: boolean) =>
  useQuery({ queryKey: ['rb', 'infra', 'groups'], queryFn: () => apiFetch<InventoryFile>('/infra/groups'), enabled, ...quiet })

/** The head of the followed branch, when it can be read. */
const readHead = () =>
  apiFetch<HostList>('/infra/hosts').then(
    (l) => l.repo.head,
    () => undefined,
  )

/** The list with the head it was read at; no head when the branch moved while reading, or it could not be read. */
async function readSSHKeys(): Promise<SSHAdminState & { head?: string }> {
  const before = await readHead()
  const list = await apiFetch<SSHAdminState>('/infra/ssh-keys')
  return { ...list, head: before && before === (await readHead()) ? before : undefined }
}

export const useInfraSSHKeys = (enabled: boolean) => useQuery({ queryKey: ['rb', 'infra', 'ssh-keys'], queryFn: readSSHKeys, enabled, ...quiet })

export const sshProposalsKey = ['rb', 'infra', 'ssh-proposals']
/** The caller's own waiting keys. One may arrive while the page is open, so they are asked for again. */
export const useSSHProposals = (enabled: boolean) =>
  useQuery({
    queryKey: sshProposalsKey,
    queryFn: async () => (await apiFetch<{ proposals: SSHProposal[] }>('/infra/ssh-keys/proposals')).proposals,
    enabled,
    ...quiet,
    refetchOnWindowFocus: true,
    refetchInterval: 60_000,
  })

/** The English-free text of an issue: the translation of its code, else the server's message. */
export function issueText(i: Issue): string {
  const f = t.infra.edit.issue.codes[i.code]
  let s = f ? f(i.params ?? {}) : i.message
  if (i.code === 'feature.bad_value' && i.params?.problem) {
    const d = t.infra.edit.issue.badValue[i.params.problem]
    if (d) s += t.common.colon + d
  }
  return s
}

/** What went wrong with a save, in the terms the editor shows it. */
export type EditProblem =
  | { kind: 'reauth'; maxAgeSeconds: number; need: FreshNeed | null }
  | { kind: 'conflict'; diffs: FileDiff[]; later: string[]; reason: string }
  | { kind: 'invalid'; issues: Issue[] }
  | { kind: 'message'; message: string }

export function problemOf(e: unknown): EditProblem {
  if (e instanceof ApiError) {
    const b = e.body ?? {}
    if (e.statusCode === 403 && e.code === 'fresh_signin_required') return { kind: 'reauth', maxAgeSeconds: b.maxAgeSeconds ?? 43200, need: freshNeed(b) }
    if (e.statusCode === 403 && e.code === 'fresh_signin_unavailable') return { kind: 'message', message: b.reason === 'no_second_factor' ? t.errors.freshNoSecondFactor : t.errors.freshUnavailable }
    if (e.code === 'conflict') return { kind: 'conflict', diffs: b.diffs ?? [], later: b.later ?? [], reason: b.reason ?? 'changed' }
    if (e.code === 'invalid') return { kind: 'invalid', issues: b.issues ?? [] }
    if (e.code === 'busy') return { kind: 'message', message: t.infra.edit.busy }
    if (e.code === 'no_change') return { kind: 'message', message: t.infra.edit.noChange }
    if (e.code === 'rate_limited') return { kind: 'message', message: t.infra.secrets.rateLimited }
    if (e.code === 'revert_refused') return { kind: 'message', message: t.infra.commits.reasons[b.reason] ?? e.message }
    if (e.statusCode === 403) return { kind: 'message', message: e.message }
    return { kind: 'message', message: e.message }
  }
  return { kind: 'message', message: e instanceof Error ? e.message : t.infra.edit.failed }
}

export type FlowState = {
  phase: 'idle' | 'checking' | 'review' | 'committing'
  /** the editor that asked; set while the review dialog is open */
  key?: string
  /** counts the reviews, so that nothing of an earlier one is carried over */
  seq?: number
  outcome?: Outcome
  problem?: EditProblem
}

/** A change that was saved, with what was known of the hosts just before. */
export type Saved = {
  commit: string
  issues: Issue[]
  /** the hosts it affects; null for a revert, which does not say */
  hosts: string[] | null
  savedAt: number
  headBefore?: string
  receivedBefore: Record<string, string | undefined>
}

/** Reads the head and the last reports just before a save, to tell later which reports came after it. */
export function useHostsBefore() {
  const qc = useQueryClient()
  return useCallback(async () => {
    try {
      const list = await qc.fetchQuery({ queryKey: ['rb', 'infra', 'hosts'], queryFn: () => apiFetch<HostList>('/infra/hosts'), staleTime: 0, retry: false })
      return { headBefore: list.repo.head, receivedBefore: Object.fromEntries(list.hosts.map((h) => [h.name, h.report?.receivedAt])) }
    } catch {
      return { headBefore: undefined, receivedBefore: {} }
    }
  }, [qc])
}

/** The record of a save the server has just answered. */
export const savedOf = (o: Outcome, hosts: string[] | null, before: Pick<Saved, 'headBefore' | 'receivedBefore'>): Saved => ({
  commit: o.commit ?? '',
  issues: o.issues,
  hosts,
  savedAt: Date.now(),
  ...before,
})

export type ReviewOptions = { hosts: string[] | null; onSaved?: () => void }

/**
 * The review-then-commit flow of every editor: POST with preview, show the diff and the checks in a dialog, POST the same body again to
 * commit. It lives on the page, not in an editor that remounts, so the result of a save stays.
 */
export function useEditFlow() {
  const qc = useQueryClient()
  const hostsBefore = useHostsBefore()
  const [state, setState] = useState<FlowState>({ phase: 'idle' })
  const [saved, setSaved] = useState<Saved | null>(null)
  /** a review found a value that is or may be a secret, and none since has passed without one */
  const [scanAsked, setScanAsked] = useState(false)
  const seq = useRef(0) // an answer counts only while its review is the latest and open
  const committing = useRef(false)
  const last = useRef<{ key: string; path: string; body: Record<string, unknown>; options: ReviewOptions } | null>(null)

  const review = useCallback(async (key: string, path: string, body: Record<string, unknown>, options: ReviewOptions) => {
    if (committing.current) return
    const n = ++seq.current
    last.current = { key, path, body, options }
    setState({ phase: 'checking', key, seq: n })
    try {
      const outcome = await apiFetch<Outcome>(path, { method: 'POST', body: JSON.stringify({ ...body, preview: true }) })
      if (n !== seq.current) return
      // a refusal for another reason does not clear an earlier finding
      setScanAsked((was) => findsSecret(outcome.issues) || (was && outcome.blocked))
      setState({ phase: 'review', key, seq: n, outcome })
    } catch (e) {
      if (n !== seq.current) return
      const problem = problemOf(e)
      if (problem.kind === 'invalid' && findsSecret(problem.issues)) setScanAsked(true)
      setState({ phase: 'idle', key, seq: n, problem })
    }
  }, [])

  /** Runs the last review again (after a passkey renewed the sign-in). */
  const again = useCallback(() => {
    const r = last.current
    if (r) void review(r.key, r.path, r.body, r.options)
  }, [review])

  const commit = useCallback(
    async (confirmSecretScan: boolean) => {
      const r = last.current
      if (!r || committing.current || state.phase !== 'review' || state.seq !== seq.current) return
      committing.current = true
      const n = state.seq
      setSaved(null)
      setState((s) => ({ ...s, phase: 'committing', problem: undefined }))
      try {
        const before = await hostsBefore()
        const outcome = await apiFetch<Outcome>(r.path, { method: 'POST', body: JSON.stringify({ ...r.body, preview: false, confirmSecretScan }) })
        const done = savedOf(outcome, r.options.hosts, before)
        // the editors get the new files before the form can be used again
        await qc.invalidateQueries({ queryKey: ['rb', 'infra'] })
        setState({ phase: 'idle' })
        setSaved(done)
        setScanAsked(false)
        r.options.onSaved?.()
      } catch (e) {
        // no outcome: what was reviewed cannot be committed again without a new review
        const problem = problemOf(e)
        if (problem.kind === 'invalid' && findsSecret(problem.issues)) setScanAsked(true)
        setState({ phase: 'idle', key: r.key, seq: n, problem })
      } finally {
        committing.current = false
      }
    },
    [state.phase, state.seq, qc, hostsBefore],
  )

  const close = useCallback(() => {
    if (committing.current) return
    seq.current++
    setState({ phase: 'idle' })
  }, [])
  const dismiss = useCallback(() => setSaved(null), [])
  const forgetScan = useCallback(() => setScanAsked(false), [])
  return { state, saved, scanAsked, review, again, commit, close, dismiss, forgetScan }
}
