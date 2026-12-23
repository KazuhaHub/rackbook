// What the page of one host decides from what it has read. Imports only relative .ts files so scripts/check-console-logic.mts can test it.
import type { Run } from './consoleRun.ts'
import { hostTabAllowed } from './navPages.ts'
import type { Meta } from './types.ts'

const is404 = (error: unknown) => (error as { statusCode?: number } | null | undefined)?.statusCode === 404

/** A host that is not there and never was is not asked about again: each try would blank "not found". */
export const keepAsking = (data: unknown, error: unknown): boolean => data !== undefined || !is404(error)

/** Why what is on screen is not current: a later read failed, or the host has left the inventory. */
export function refreshProblem(data: unknown, error: unknown): 'gone' | 'failed' | null {
  if (data === undefined || !error) return null
  return is404(error) ? 'gone' : 'failed'
}

/** A read-only server reveals no secret. */
export const revealOffered = (meta: Meta): boolean => hostTabAllowed(meta, 'secrets') && !meta.readOnly

/** The features of the file that no card stands for: they have no usable spec. */
export function withoutSpec<F extends { name: string }>(inFile: F[], specs: { name: string }[]): F[] {
  const known = new Set(specs.map((s) => s.name))
  return inFile.filter((f) => !known.has(f.name))
}

/** What to announce of a run that left "running"; null for one the person stopped. */
export function runNews(run: Run): 'finished' | 'failed' | 'lost' | null {
  if (run.phase === 'done') return run.done?.ok ? 'finished' : 'failed'
  if (run.phase === 'lost') return 'lost'
  return run.phase === 'ended' || run.phase === 'error' ? 'failed' : null
}

/** A refusal outlives the read that follows it at once; a later read of the console says how the machine is now. */
export const REFUSAL_HOLD_MS = 5_000
export const refusalHolds = (refusedAt: number, readAt: number): boolean => readAt - refusedAt < REFUSAL_HOLD_MS

/** The server refused for want of a fresh sign-in: true until a later read shows a fresh one that is not the refused one. */
export function refusedSignInStands(refused: { at: number; signedInAt?: string } | null, info: { fresh: boolean; signedInAt?: string }, readAt: number): boolean {
  if (!refused) return false
  return !(readAt > refused.at && info.fresh && info.signedInAt !== undefined && info.signedInAt !== refused.signedInAt)
}
