import { useSyncExternalStore } from 'react'
import { NavLink } from 'react-router'
import { t } from '@/i18n'
import type { ConsoleRun } from '@/lib/consoleRun'
import { HOST_TABS, hostTabAllowed, hostTabPath } from '@/lib/navPages'
import { useMeta } from '@/providers/meta'

/** The tabs of one host. Each is a page of its own, so these are links and not in-page tabs. */
export function HostTabs({ name, run }: { name: string; run: ConsoleRun }) {
  const { meta } = useMeta()
  const running = useSyncExternalStore(run.subscribe, () => run.get().run?.phase === 'running')
  return (
    <nav className="mb-6 flex flex-wrap gap-1" aria-label={t.infra.host.tabs.label}>
      {HOST_TABS.filter((tab) => hostTabAllowed(meta, tab)).map((tab) => (
        <NavLink
          key={tab}
          to={hostTabPath(name, tab)}
          end
          className={({ isActive }) => `inline-flex items-center gap-2 rounded-full px-3 py-1.5 text-sm ${isActive ? 'bg-muted font-medium text-foreground' : 'text-muted-foreground hover:bg-muted/60 hover:text-foreground'}`}
        >
          {t.infra.host.tabs[tab]}
          {tab === 'console' && running && <span className="text-xs font-normal text-muted-foreground">{t.infra.host.tabs.running}</span>}
        </NavLink>
      ))}
    </nav>
  )
}
