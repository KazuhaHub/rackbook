import { useDeferredValue, useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent } from 'react'
import { Search } from 'lucide-react'
import { useNavigate } from 'react-router'
import { CollectionIcon } from '@/components/CollectionIcon'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import {
  Command,
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from '@/components/ui/command'
import { t } from '@/i18n'
import { isBadResult } from '@/lib/applyState'
import { currentHosts } from '@/lib/attention'
import { useAllRecords } from '@/lib/hooks'
import { useInfraHosts } from '@/lib/infra'
import { fieldText, fieldTitle, recordHref, recordLabel, str } from '@/lib/ledger'
import { collectionGroup, collectionTitle } from '@/lib/labels'
import { allowedPages, sectionTitle } from '@/lib/navPages'
import { HOSTS_SHOWN, searchHosts, searchPages } from '@/lib/search'
import { useMeta } from '@/providers/meta'
import { NAV_ICONS } from './navIcons'

const PER_GROUP = 8

export function GlobalSearch() {
  const { meta } = useMeta()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const [q, setQ] = useState('')
  const dq = useDeferredValue(q.trim().toLowerCase())
  // All collections are small; load them the first time search is opened.
  const results = useAllRecords(
    meta.collections.map((c) => c.name),
    open,
  )
  const stamp = results.map((r) => r.dataUpdatedAt).join(',')
  const canInfra = !!meta.user?.canInfra
  const hostsQ = useInfraHosts(open && canInfra)

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() === 'k' && (e.metaKey || e.ctrlKey)) {
        e.preventDefault()
        setOpen((o) => !o)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const groups = useMemo(() => {
    if (!dq) return []
    return meta.collections
      .map((c, i) => {
        const hits = (results[i]?.data ?? [])
          .map((r) => {
            // a value matches by what is stored (the code) or by how it reads in the current language
            const matchedField = Object.entries(r.data).find(([k, v]) => str(v).toLowerCase().includes(dq) || fieldText(c, k, v).toLowerCase().includes(dq))
            return matchedField ? { r, field: matchedField[0], value: fieldText(c, matchedField[0], matchedField[1]) } : null
          })
          .filter((x) => x !== null)
        return { c, hits }
      })
      .filter((g) => g.hits.length)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dq, stamp, meta])

  const pages = searchPages(
    [
      ...allowedPages(meta).map((p) => {
        const Icon = NAV_ICONS[p.id]
        return { path: p.path, title: p.title(), section: sectionTitle(p.section), icon: <Icon /> }
      }),
      ...meta.collections.map((c) => ({
        path: `/c/${encodeURIComponent(c.name)}`,
        title: collectionTitle(c),
        section: collectionGroup(c) || t.nav.collections,
        icon: <CollectionIcon col={c} />,
      })),
    ],
    dq,
  )
  const hosts = canInfra ? searchHosts(hostsQ.data?.hosts ?? [], dq) : []
  const current = !!currentHosts(hostsQ)

  // cmdk keeps its own highlight when rows appear above it: until the person moves it, it stays on the first row
  const record = groups[0] && `${groups[0].c.name}/${groups[0].hits[0].r.id}`
  const first = (pages[0] ? `page:${pages[0].path}` : hosts[0] ? `host:${hosts[0].name}` : record) ?? ''
  const list = useRef<HTMLDivElement>(null)
  const moved = useRef(false)
  useEffect(() => {
    if (open) moved.current = false
  }, [open])
  // its own Home key, not its `value` prop: only that also moves aria-activedescendant
  const toFirst = () => list.current?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true, cancelable: true }))
  useEffect(() => {
    if (!moved.current) toFirst()
  }, [first])
  const onKeys = (e: ReactKeyboardEvent) => {
    if (!e.nativeEvent.isTrusted) return
    if (['ArrowUp', 'ArrowDown', 'Home', 'End'].includes(e.key) || (e.ctrlKey && ['n', 'p', 'j', 'k'].includes(e.key))) moved.current = true
  }
  const onPointer = (e: PointerEvent) => {
    if ((e.target as Element).closest('[cmdk-item]')) moved.current = true
  }
  const type = (value: string) => {
    moved.current = false
    toFirst()
    setQ(value)
  }

  const loading = results.some((r) => r.isPending) || (canInfra && hostsQ.isPending)
  const unloaded = [
    ...(canInfra && hostsQ.isError ? [t.attention.sources.hosts] : []),
    ...meta.collections.filter((_, i) => results[i]?.isError).map((c) => collectionTitle(c)),
  ]

  const go = (href: string) => {
    setOpen(false)
    type('')
    navigate(href)
  }

  return (
    <>
      <Button
        variant="outline"
        className="h-8 w-full max-w-sm justify-start gap-2 text-muted-foreground"
        onClick={() => setOpen(true)}
      >
        <Search className="size-4" />
        <span className="truncate">{t.nav.search(canInfra)}</span>
        <kbd className="ml-auto hidden rounded border bg-muted px-1.5 font-mono text-[10px] sm:inline">⌘K</kbd>
      </Button>
      <CommandDialog open={open} onOpenChange={setOpen} title={t.nav.search(canInfra)} description={t.nav.searchHint(canInfra)} className="sm:max-w-xl">
        <Command ref={list} shouldFilter={false} onKeyDown={onKeys} onPointerMoveCapture={onPointer}>
          <CommandInput value={q} onValueChange={type} placeholder={t.nav.search(canInfra)} />
          <CommandList className="max-h-[60vh]">
            {pages.length > 0 && (
              <CommandGroup heading={t.nav.pages}>
                {pages.map((p) => (
                  <CommandItem key={p.path} value={`page:${p.path}`} onSelect={() => go(p.path)}>
                    {p.icon}
                    <span className="min-w-0 flex-1 truncate">{p.title}</span>
                    <span className="shrink-0 text-xs text-muted-foreground">{p.section}</span>
                  </CommandItem>
                ))}
              </CommandGroup>
            )}
            {hosts.length > 0 && (
              <CommandGroup heading={`${t.infra.tabs.hosts} · ${hosts.length}`}>
                {hosts.slice(0, HOSTS_SHOWN).map((h) => (
                  <CommandItem key={h.name} value={`host:${h.name}`} onSelect={() => go(`/infra/hosts/${encodeURIComponent(h.name)}`)}>
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-medium">{h.name}</span>
                      <span className="block truncate text-xs text-muted-foreground">{h.groups.join(t.common.listSep)}</span>
                    </span>
                    {current && h.report && (isBadResult(h.report.result) ? (
                      <Badge variant="destructive">{t.infra.result[h.report.result] ?? h.report.result}</Badge>
                    ) : h.behind && !h.commitUnknown ? (
                      <Badge variant="outline">{t.infra.hosts.behind}</Badge>
                    ) : null)}
                  </CommandItem>
                ))}
                {hosts.length > HOSTS_SHOWN && (
                  <CommandItem value="hosts:all" onSelect={() => go(`/infra?q=${encodeURIComponent(q.trim())}`)}>
                    {t.nav.allHosts(hosts.length)}
                  </CommandItem>
                )}
              </CommandGroup>
            )}
            {groups.map(({ c, hits }) => (
              <CommandGroup key={c.name} heading={`${collectionTitle(c)} · ${hits.length}`}>
                {hits.slice(0, PER_GROUP).map(({ r, field, value }) => (
                  <CommandItem
                    key={r.id}
                    value={`${c.name}/${r.id}`}
                    onSelect={() => go(recordHref(c.name, r.id))}
                  >
                    <div className="flex min-w-0 flex-col">
                      <span className="truncate font-medium">{recordLabel(c, r)}</span>
                      <span className="truncate text-xs text-muted-foreground">
                        {fieldTitle(c, field)}{t.common.colon}<span className="font-mono">{value}</span>
                      </span>
                    </div>
                  </CommandItem>
                ))}
              </CommandGroup>
            ))}
            {dq && loading && <div className="px-3 py-2 text-xs text-muted-foreground">{t.nav.searching}</div>}
            {dq && unloaded.length > 0 && <div className="px-3 py-2 text-xs text-destructive">{t.nav.searchFailed(unloaded.join(t.common.listSep))}</div>}
            {dq && !loading && <CommandEmpty>{t.nav.searchEmpty}</CommandEmpty>}
          </CommandList>
        </Command>
      </CommandDialog>
    </>
  )
}
