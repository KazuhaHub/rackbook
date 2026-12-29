import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { Checkbox } from '@/components/ui/checkbox'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/common'
import { HostToolbar, NoHostMatch } from '@/components/infra/HostFilter'
import { HostPeek } from '@/components/infra/HostPeek'
import { InfraFrame, LoadError } from '@/components/infra/InfraFrame'
import { ReauthNotice, RestoredNote, ReviewDialog, SaveBar, SavedNotice } from '@/components/infra/EditReview'
import { UnsavedGuard, useStoredDraft, writeStoredDraft } from '@/components/UnsavedGuard'
import { useHostFilter, useScrollTop } from '@/hooks/use-host-filter'
import { t } from '@/i18n'
import { parseGroups, type GroupChange } from '@/lib/draftStore'
import { useEditFlow, writeNeed, useInfraGroups, useWriteState, type InventoryFile } from '@/lib/infraEdit'
import { useMeta } from '@/providers/meta'

const k = (host: string, group: string) => `${host}\u0000${group}`

function GroupsTable({ data, now, changes, onToggle }: { data: InventoryFile; now: Set<string>; changes: GroupChange[]; onToggle: (host: string, group: string, member: boolean) => void }) {
  const m = data.membership
  const changed = new Set(changes.map((c) => c.host))
  const filter = useHostFilter(
    m.hosts.map((h) => ({ name: h, groups: m.groups.filter((g) => now.has(k(h, g))) })),
    [{ key: 'unsaved', label: t.infra.hostFilter.status.unsaved, optional: true, is: (h) => changed.has(h) }],
  )
  const box = useScrollTop(filter.choiceKey)
  if (m.groups.length === 0) return <EmptyState title={t.infra.edit.groups.none} />
  return (
    <>
      <HostToolbar filter={filter} />
      {filter.shown.length === 0 && filter.active ? (
        <NoHostMatch filter={filter} />
      ) : (
        <div
          ref={box}
          role="group"
          aria-label={t.infra.edit.groups.title}
          tabIndex={filter.toolbar ? 0 : undefined}
          // the padding keeps a focused box clear of the heading row and the host column, which stay put
          className={`scroll-pt-10 scroll-pl-44 sm:scroll-pl-80 overflow-auto rounded-xl border bg-card shadow-xs outline-none focus-visible:ring-3 focus-visible:ring-ring/50 ${filter.toolbar ? 'max-h-[min(32rem,65dvh)]' : ''}`}
        >
          {/* separate borders: collapsed ones do not stay with a sticky cell */}
          <table className="w-full border-separate border-spacing-0 text-sm whitespace-nowrap">
            <thead>
              <tr className="text-left text-xs text-muted-foreground">
                <th className="sticky top-0 left-0 z-20 h-10 border-r border-b bg-muted px-2 font-semibold sm:px-4">{t.infra.edit.groups.host}</th>
                {m.groups.map((g) => (
                  <th key={g} className="sticky top-0 z-10 h-10 border-b bg-muted px-3 text-center font-mono font-semibold whitespace-nowrap">
                    {g}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filter.shown.map(({ name: h }) => (
                // every cell is h-9 and keeps its border, clear in the last row, so that all rows measure the same
                <tr key={h} className="[&:last-child>td]:border-b-transparent">
                  <td className="sticky left-0 z-[1] h-9 border-r border-b bg-card px-2 py-0 font-mono text-xs sm:px-4">
                    <div className="flex items-center gap-1">
                      {/* cut in the middle: names that differ only at the end stay apart */}
                      <Link to={`/infra/hosts/${encodeURIComponent(h)}`} title={h} aria-label={h} className="flex max-w-32 min-w-0 hover:underline sm:max-w-72">
                        <span className="truncate">{h.length > 16 ? h.slice(0, -6) : h}</span>
                        {h.length > 16 && <span className="shrink-0">{h.slice(-6)}</span>}
                      </Link>
                      <HostPeek name={h} className="ml-auto sm:hidden" />
                    </div>
                  </td>
                  {m.groups.map((g) => (
                    <td key={g} className="h-9 border-b px-3 py-0 text-center">
                      {/* the box is not inline: text-align does not move it under its heading */}
                      <div className="flex justify-center">
                        <Checkbox
                          aria-label={`${h} / ${g}`}
                          checked={now.has(k(h, g))}
                          onCheckedChange={(v) => {
                            filter.keep([h])
                            onToggle(h, g, !!v)
                          }}
                        />
                      </div>
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}

type Draft = { base: string; changes: GroupChange[] }

export default function InfraGroups() {
  const { meta } = useMeta()
  const canWrite = !!meta.user?.canInfraWrite
  const user = meta.user?.id ?? ''
  const q = useInfraGroups(canWrite)
  const write = useWriteState(canWrite)
  const flow = useEditFlow()
  const data = q.data
  const stored = useStoredDraft(user, !!data)
  const restored = useMemo<Draft | null>(() => {
    const changes = stored && data ? parseGroups(stored, data.membership.groups, data.membership.hosts) : null
    return stored && changes ? { base: stored.base, changes } : null
  }, [stored, data])
  const [edited, setEdited] = useState<Draft | null>()
  const [noteClosed, setNoteClosed] = useState(false)
  const draft = edited === undefined ? restored : edited
  const initial = useMemo(() => new Set(Object.entries(data?.membership.direct ?? {}).flatMap(([h, gs]) => gs.map((g) => k(h, g)))), [data])
  const changes = draft?.changes ?? []
  const now = new Set(initial)
  for (const c of changes) {
    if (c.member) now.add(k(c.host, c.group))
    else now.delete(k(c.host, c.group))
  }
  const dirty = changes.length > 0

  const toggle = (host: string, group: string, member: boolean) =>
    setEdited((prev) => {
      const d = prev === undefined ? restored : prev
      const rest = (d?.changes ?? []).filter((c) => c.host !== host || c.group !== group)
      const next = member === initial.has(k(host, group)) ? rest : [...rest, { host, group, member }]
      // the base is that of the first change
      return next.length ? { base: d?.changes.length ? d.base : data!.base, changes: next } : null
    })
  const discard = () => {
    setEdited(null)
    setNoteClosed(true)
  }
  const save = () => {
    if (!draft) return
    void flow.review('groups', '/infra/groups', { base: draft.base, changes }, { hosts: [...new Set(changes.map((c) => c.host))], onSaved: discard })
  }
  const reload = () => {
    discard()
    void q.refetch()
  }
  const keep = dirty ? 'kept' : undefined
  const onRenew = () => writeStoredDraft(user, draft?.base ?? '', dirty ? { changes } : null)
  return (
    <InfraFrame page="groups">
      {!canWrite ? (
        <EmptyState title={t.infra.edit.writeOff} />
      ) : q.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : !data ? (
        <LoadError error={q.error} />
      ) : (
        <>
          {flow.saved && <SavedNotice saved={flow.saved} onDismiss={flow.dismiss} />}
          {restored && dirty && !noteClosed && <RestoredNote onDismiss={() => setNoteClosed(true)} />}
          {write.data && !write.data.fresh && <ReauthNotice need={writeNeed(write.data)} reason={write.data?.reason} keep={keep} />}
          <GroupsTable data={data} now={now} changes={changes} onToggle={toggle} />
          {dirty && <SaveBar text={t.infra.edit.bar.unsaved(changes.length)} onDiscard={discard} onSave={save} canSave />}
          <ReviewDialog flow={flow} title={t.infra.edit.reviewTitle} keep={keep} onReload={reload} />
        </>
      )}
      <UnsavedGuard dirty={dirty} committing={flow.state.phase === 'committing'} onRenew={onRenew} />
    </InfraFrame>
  )
}
