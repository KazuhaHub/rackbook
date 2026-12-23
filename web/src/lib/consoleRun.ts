// The console run of one host: the action, its output and what was typed. It lives above the tabs, so a move between them does not
// lose a run. Imports only relative .ts files so scripts/check-console-logic.mts can test it.
import { appendOutput, type ConsoleEvent, type DoneEvent, type ErrorLike, type RunBody } from './infraConsoleLogic.ts'

/** What is kept of the output in the page; the machine's own cap is larger. */
export const MAX_OUTPUT = 400_000

export type Run = {
  /** counts the runs of this page */
  seq: number
  action: string
  phase: 'running' | 'done' | 'lost' | 'ended' | 'stopped' | 'error'
  done?: DoneEvent
  reason?: string
  truncated?: boolean
  error?: ErrorLike
  /** when it was refused */
  refusedAt?: number
}
export type ConsoleFields = { unit: string; lines: string; logUnit: string; priority: string }
export type ConsoleSnapshot = {
  run: Run | null
  out: { text: string; cut: boolean }
  fields: ConsoleFields
  /** the server refused a run for want of a fresh sign-in, whatever the last state said: when, and the sign-in it refused */
  refusedSignIn: { at: number; signedInAt?: string } | null
}
export type RunAction = (body: RunBody, onEvent: (e: ConsoleEvent) => void, signal: AbortSignal) => Promise<boolean>

const isApiError = (e: unknown): e is ErrorLike => !!e && typeof e === 'object' && typeof (e as ErrorLike).code === 'string'

export function createConsoleRun(runAction: RunAction, onSettled: () => void = () => {}, flushMs = 100) {
  let snapshot: ConsoleSnapshot = { run: null, out: { text: '', cut: false }, fields: { unit: '', lines: '', logUnit: '', priority: '' }, refusedSignIn: null }
  const listeners = new Set<() => void>()
  const set = (patch: Partial<ConsoleSnapshot>) => {
    snapshot = { ...snapshot, ...patch }
    for (const l of listeners) l()
  }
  let abort: AbortController | null = null
  let buf = snapshot.out
  let seq = 0
  // the output arrives in many small pieces: it is published a few times a second
  let timer: ReturnType<typeof setTimeout> | undefined
  const flush = (patch: Partial<ConsoleSnapshot> = {}) => {
    clearTimeout(timer)
    timer = undefined
    set({ ...patch, out: buf })
  }

  /** Runs an action to its end; false, and nothing done, while another one runs. */
  const start = async (body: RunBody): Promise<boolean> => {
    if (abort) return false
    const ctl = new AbortController()
    abort = ctl
    const run = { seq: ++seq, action: body.action }
    const end = (r: Omit<Run, 'seq' | 'action'>) => flush({ run: { ...run, ...r } })
    buf = { text: '', cut: false }
    end({ phase: 'running' })
    const onEvent = (ev: ConsoleEvent) => {
      if (ev.type === 'output') {
        buf = appendOutput(buf, ev.data, MAX_OUTPUT)
        timer ??= setTimeout(flush, flushMs)
      } else if (ev.type === 'done') end({ phase: 'done', done: ev })
      else if (ev.type === 'lost') end({ phase: 'lost', truncated: ev.truncated })
      else if (ev.type === 'ended') end({ phase: 'ended', reason: ev.reason, truncated: ev.truncated })
    }
    try {
      const finished = await runAction(body, onEvent, ctl.signal)
      if (!finished && snapshot.run?.phase === 'running') end({ phase: 'lost' })
    } catch (e) {
      if (ctl.signal.aborted) end({ phase: 'stopped' })
      else if (isApiError(e)) {
        const at = Date.now()
        if (e.code === 'fresh_signin_required') set({ refusedSignIn: { at, signedInAt: e.body?.signedInAt } })
        end({ phase: 'error', error: e, refusedAt: at })
      } else end({ phase: 'lost' })
    } finally {
      abort = null
      onSettled()
    }
    return true
  }

  return {
    subscribe: (listener: () => void) => {
      listeners.add(listener)
      return () => void listeners.delete(listener)
    },
    get: () => snapshot,
    start,
    /** Lets go of the stream; an action that cannot be stopped carries on on the machine. */
    stop: () => abort?.abort(),
    setFields: (patch: Partial<ConsoleFields>) => set({ fields: { ...snapshot.fields, ...patch } }),
    /** The person signed in again here. */
    signedInAgain: () => set({ refusedSignIn: null }),
  }
}

export type ConsoleRun = ReturnType<typeof createConsoleRun>
