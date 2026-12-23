import { useEffect, useState } from 'react'
import { Link } from 'react-router'
import { ArrowRight, CheckCircle2, CircleAlert, LoaderCircle, TriangleAlert } from 'lucide-react'
import { t } from '@/i18n'
import { attention, sourceOf, type AttentionItem, type SourceKey } from '@/lib/attention'
import { useExpiring } from '@/lib/hooks'
import { agoText, useInfraCerts, useInfraHosts } from '@/lib/infra'
import { issueText, problemHref } from '@/lib/issues'
import { collectionTitleOf } from '@/lib/labels'
import { canEdit, hasExpiry } from '@/lib/ledger'
import { useModules } from '@/lib/modulesApi'
import { displayId } from '@/lib/recordId'
import type { CheckError, Watch } from '@/lib/types'
import { cn } from '@/lib/utils'
import { useCheck, useMeta } from '@/providers/meta'

const NAMES_SHOWN = 3
const PROBLEMS_SHOWN = 4
const ON_FOCUS: Watch = { refetchOnWindowFocus: 'always' }
const EVERY_MINUTE: Watch = { ...ON_FOCUS, refetchInterval: 60_000 }

/** The time, renewed now and then and on coming back, so that data growing old is noticed even when nothing else renders. */
function useNow(ms: number): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const tick = () => setNow(Date.now())
    const id = window.setInterval(tick, ms)
    document.addEventListener('visibilitychange', tick)
    return () => {
      window.clearInterval(id)
      document.removeEventListener('visibilitychange', tick)
    }
  }, [ms])
  return now
}

function detail(i: AttentionItem): string {
  if (i.hub) {
    const age = agoText(i.hub.ageSeconds)
    return i.hub.state === 'stale' ? t.infra.hub.stale(age) : i.hub.state === 'missing' ? t.infra.hub.missing : t.infra.hub.invalid
  }
  if (i.error) return i.error
  const shown = i.names.slice(0, NAMES_SHOWN).join(t.common.listSep)
  return i.names.length > NAMES_SHOWN ? t.attention.andMore(shown, { rest: i.names.length - NAMES_SHOWN, total: i.names.length }) : shown
}

const title = (i: AttentionItem) => {
  const a = t.attention
  return i.kind === 'hub' ? a.hub : i.kind === 'repo' ? a.repo : a[i.kind](i.count)
}

/** The first validation problems, under their row. */
function Problems({ errors }: { errors: CheckError[] }) {
  const { meta, byName } = useMeta()
  return (
    <ul className="pb-2 pl-11">
      {errors.slice(0, PROBLEMS_SHOWN).map((e, n) => {
        const col = byName.get(e.collection ?? '')
        // a record that cannot be opened is left to the problems page
        const href = problemHref(e, canEdit(meta), byName) ?? (col && !e.id ? `/c/${encodeURIComponent(col.name)}` : '/check')
        return (
          <li key={n}>
            <Link to={href} className="block rounded-lg px-2 py-1.5 outline-none hover:bg-destructive/5 focus-visible:ring-2 focus-visible:ring-ring/60">
              <span className="block text-sm leading-snug break-words">{issueText(e, meta.collections)}</span>
              <span className="block truncate text-xs text-muted-foreground">
                {[collectionTitleOf(col, e.collection ?? ''), e.id && displayId(e.id)].filter(Boolean).join(' · ') || '—'}
              </span>
            </Link>
          </li>
        )
      })}
    </ul>
  )
}

/** What needs attention, first thing on the home page: only the sources this person may see are asked or named. */
export function Attention() {
  const { meta } = useMeta()
  const canInfra = !!meta.user?.canInfra
  const expires = hasExpiry(meta)
  const hasModules = !!meta.user?.canAdmin && (meta.modules?.length ?? 0) > 0
  const hosts = useInfraHosts(canInfra, ON_FOCUS)
  const certs = useInfraCerts(canInfra, ON_FOCUS)
  const check = useCheck(EVERY_MINUTE)
  const expiry = useExpiring(30, false, expires, EVERY_MINUTE)
  const modules = useModules(hasModules, 60_000, ON_FOCUS)
  const now = useNow(15_000)
  const moduleList = sourceOf(modules, now)
  const { items, pending, failed, checked, allClear } = attention({
    hosts: canInfra ? sourceOf(hosts, now) : undefined,
    certs: canInfra ? sourceOf(certs, now) : undefined,
    check: sourceOf(check, now),
    expiry: expires ? sourceOf(expiry, now) : undefined,
    modules: !hasModules ? undefined : moduleList.state === 'ok' ? { state: 'ok', data: moduleList.data.modules } : moduleList,
  })
  const named = (keys: SourceKey[]) => keys.map((k) => t.attention.sources[k]).join(t.common.listSep)

  return (
    <section aria-label={t.attention.title} className="mb-8 overflow-hidden rounded-xl border bg-card shadow-xs">
      {items.length > 0 && <h2 className="border-b px-4 py-2.5 text-sm font-semibold">{t.attention.title}</h2>}
      <ul className="divide-y">
        {items.map((i) => (
          <li key={i.kind}>
            <Link to={i.href} className="flex items-center gap-3 px-4 py-2.5 text-sm outline-none hover:bg-muted/40 focus-visible:ring-2 focus-visible:ring-ring/60 focus-visible:ring-inset">
              {i.level === 'bad' ? <CircleAlert className="size-4 shrink-0 text-destructive" /> : <TriangleAlert className="size-4 shrink-0 text-amber-600 dark:text-amber-400" />}
              <span className="flex min-w-0 flex-1 flex-col sm:flex-row sm:flex-wrap sm:items-baseline sm:gap-x-3">
                <span className={cn('shrink-0 font-medium', i.level === 'bad' && 'text-destructive')}>{title(i)}</span>
                <span className={cn('min-w-0 text-xs break-words text-muted-foreground', i.error && 'line-clamp-3')} title={i.error}>
                  {detail(i)}
                </span>
                {i.kind === 'behind' && <span className="text-xs text-muted-foreground">{t.attention.behindNote}</span>}
              </span>
              <ArrowRight aria-hidden className="size-3.5 shrink-0 text-muted-foreground" />
            </Link>
            {i.kind === 'check' && check.data && <Problems errors={check.data.errors} />}
          </li>
        ))}
      </ul>
      <div role="status" className={cn('text-sm text-muted-foreground', items.length > 0 && (pending.length > 0 || failed.length > 0) && 'border-t')}>
        {failed.map((k) => (
          <p key={k} className="flex items-center gap-3 px-4 py-2.5">
            <TriangleAlert className="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
            {t.attention.couldNotCheck(t.attention.sources[k])}
          </p>
        ))}
        {pending.length > 0 && (
          <p className="flex items-center gap-3 px-4 py-2.5">
            <LoaderCircle className="size-4 shrink-0 animate-spin" />
            {t.attention.checking(named(pending))}
          </p>
        )}
        {allClear && (
          <p className="flex items-center gap-3 px-4 py-2.5">
            <CheckCircle2 className="size-4 shrink-0 text-success" />
            <span>
              <span className="font-medium text-foreground">{t.attention.nothing}</span>
              <span className="ml-2 text-xs">{t.attention.checked(named(checked))}</span>
            </span>
          </p>
        )}
      </div>
    </section>
  )
}
