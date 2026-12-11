import { useQuery } from '@tanstack/react-query'
import { t } from '@/i18n'
import { ApiError, API_BASE, apiFetch } from './api'
import { loginUrl } from './loginurl'
import { isTerminal, SSEParser, type ConsoleEvent, type ConsoleInfo, type RunBody } from './infraConsoleLogic.ts'

export * from './infraConsoleLogic.ts'

const seg = (s: string) => encodeURIComponent(s)

/** The console state of a machine, asked every 15 seconds. */
export function useInfraConsole(name: string, enabled = true) {
  return useQuery({
    queryKey: ['rb', 'infra', 'console', name],
    queryFn: () => apiFetch<ConsoleInfo>(`/infra/hosts/${seg(name)}/console`),
    enabled,
    staleTime: 5_000,
    refetchInterval: 15_000,
    retry: false,
  })
}


/**
 * Runs an action: POST …/console/run. An answer of JSON (an error before the stream) throws an ApiError; otherwise `onEvent` gets every event
 * of the stream. Resolves with true when the stream ended with done, lost or ended, false when the body just stopped. Aborting `signal`
 * rejects with the browser's AbortError.
 */
export async function runAction(name: string, body: RunBody, onEvent: (e: ConsoleEvent) => void, signal?: AbortSignal): Promise<boolean> {
  let res: Response
  try {
    res = await fetch(`${API_BASE}/infra/hosts/${seg(name)}/console/run`, {
      method: 'POST',
      headers: { Accept: 'text/event-stream, application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal,
    })
  } catch (e) {
    if (signal?.aborted) throw e
    throw new ApiError(0, 'unreachable', t.errors.network)
  }
  const type = res.headers.get('Content-Type') ?? ''
  if (!res.ok || !type.startsWith('text/event-stream')) {
    const text = await res.text().catch(() => '')
    let b: any
    try {
      b = text ? JSON.parse(text) : null
    } catch {
      throw new ApiError(res.ok ? 0 : res.status, 'bad_response', t.errors.network)
    }
    if (res.status === 401 && b?.error === 'login_required' && !window.location.pathname.startsWith('/auth/')) {
      window.location.assign(loginUrl({ error: b.reason === 'expired' ? 'expired' : undefined }))
    }
    throw new ApiError(res.status, b?.error ?? 'error', b?.message ?? t.errors.generic, {
      requestId: b?.request_id ?? b?.requestId ?? res.headers.get('X-Request-Id') ?? undefined,
      body: b,
    })
  }
  if (!res.body) throw new ApiError(0, 'bad_response', t.errors.network)
  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  const parser = new SSEParser()
  let finished = false
  const deliver = (events: ConsoleEvent[]) => {
    for (const ev of events) {
      if (finished) return
      onEvent(ev)
      if (isTerminal(ev)) finished = true
    }
  }
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      deliver(parser.push(decoder.decode(value, { stream: true })))
      if (finished) break
    }
    if (!finished) deliver(parser.push(decoder.decode()).concat(parser.end()))
  } finally {
    reader.cancel().catch(() => {})
  }
  return finished
}

