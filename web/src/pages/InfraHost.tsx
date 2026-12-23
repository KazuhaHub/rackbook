import { Suspense, useEffect, useRef, useState } from 'react'
import { Link, Outlet, useLocation, useParams } from 'react-router'
import { useQueryClient } from '@tanstack/react-query'
import { ArrowLeft } from 'lucide-react'
import { EmptyState, PageFallback } from '@/components/common'
import { ErrorBoundary } from '@/components/ErrorBoundary'
import { HostTabs } from '@/components/infra/HostTabs'
import { InfraFrame } from '@/components/infra/InfraFrame'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import { ApiError } from '@/lib/api'
import { createConsoleRun, type ConsoleRun } from '@/lib/consoleRun'
import { refreshProblem, runNews } from '@/lib/hostPage'
import { useInfraHost } from '@/lib/infra'
import { runAction } from '@/lib/infraConsole'
import { hostTabOf } from '@/lib/navPages'
import { useMeta } from '@/providers/meta'

/** What the tabs get from the page around them. */
export type HostContext = { run: ConsoleRun }

/** The page of one host: its name and tabs. It stays mounted across the tabs, and so does the console run. */
export default function InfraHost() {
  const { name = '' } = useParams()
  const { meta } = useMeta()
  const tab = hostTabOf(useLocation().pathname)
  const qc = useQueryClient()
  const q = useInfraHost(name, !!meta.user?.canInfra)
  // a poll that fails later must not unmount a tab with unsaved changes: it is said above them
  const problem = refreshProblem(q.data, q.error)
  const notFound = !q.data && q.error instanceof ApiError && q.error.statusCode === 404
  const [run] = useState(() =>
    createConsoleRun(
      (body, onEvent, signal) => runAction(name, body, onEvent, signal),
      () => void qc.invalidateQueries({ queryKey: ['rb', 'infra', 'console', name] }),
    ),
  )
  // leaving the host lets go of the stream
  useEffect(() => () => run.stop(), [run])

  // the action that ended while another tab was open, to be announced
  const [ended, setEnded] = useState<{ action: string; news: 'finished' | 'failed' | 'lost' } | null>(null)
  const tabNow = useRef(tab)
  useEffect(() => {
    tabNow.current = tab
  }, [tab])
  useEffect(() => {
    let was = run.get().run?.phase
    return run.subscribe(() => {
      const r = run.get().run
      const news = r && was === 'running' && tabNow.current !== 'console' ? runNews(r) : null
      if (r?.phase === 'running') setEnded(null)
      else if (r && news) setEnded({ action: r.action, news })
      was = r?.phase
    })
  }, [run])
  if (ended && tab === 'console') setEnded(null)

  return (
    <InfraFrame>
      <Link to="/infra" className="mb-4 inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeft className="size-4" /> {t.infra.host.back}
      </Link>
      <h1 className="mb-3 text-xl font-semibold break-all">{name}</h1>
      <p role="status" className="sr-only">
        {ended && t.infra.host.tabs[ended.news](t.infra.console.actions[ended.action] ?? ended.action)}
      </p>
      {notFound ? (
        <EmptyState title={t.infra.host.notFound} />
      ) : (
        <>
          <HostTabs name={name} run={run} />
          {problem && (
            <p role="status" className="mb-4 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm">
              {t.infra.host[problem === 'gone' ? 'gone' : 'stale'](formatDateTime(q.dataUpdatedAt))}
            </p>
          )}
          {/* a tab that fails or is still loading leaves the heading and the tabs in place */}
          <ErrorBoundary key={tab}>
            <Suspense fallback={<PageFallback />}>
              <Outlet context={{ run } satisfies HostContext} />
            </Suspense>
          </ErrorBoundary>
        </>
      )}
    </InfraFrame>
  )
}
