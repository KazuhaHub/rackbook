import { useMemo, useState } from 'react'
import { Checkbox } from '@/components/ui/checkbox'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/common'
import { InfraFrame, LoadError } from '@/components/infra/InfraFrame'
import { ReauthNotice, RestoredNote, ReviewDialog, SaveBar, SavedNotice } from '@/components/infra/EditReview'
import { UnsavedGuard, useStoredDraft, writeStoredDraft } from '@/components/UnsavedGuard'
import { t } from '@/i18n'
import { parseGroups, type GroupChange } from '@/lib/draftStore'
import { useEditFlow, writeNeed, useInfraGroups, useWriteState, type InventoryFile } from '@/lib/infraEdit'
import { useMeta } from '@/providers/meta'

const k = (host: string, group: string) => `${host}\u0000${group}`

function GroupsTable({ data, now, onToggle }: { data: InventoryFile; now: Set<string>; onToggle: (host: string, group: string, member: boolean) => void }) {
  const m = data.membership
  return (
    <>
      {m.groups.length === 0 ? (
        <EmptyState title={t.infra.edit.groups.none} />
      ) : (
        <div className="overflow-x-auto rounded-xl border bg-card shadow-xs">
          <table className="w-full border-collapse text-sm">
            <thead className="bg-muted/60">
              <tr className="border-b text-left text-xs text-muted-foreground">
                <th className="h-10 px-4 font-semibold">{t.infra.edit.groups.host}</th>
                {m.groups.map((g) => (
                  <th key={g} className="h-10 px-3 text-center font-mono font-semibold whitespace-nowrap">
                    {g}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {m.hosts.map((h) => (
                <tr key={h} className="border-b last:border-0">
                  <td className="px-4 py-2 font-mono text-xs break-all">{h}</td>
                  {m.groups.map((g) => (
                    <td key={g} className="px-3 py-2 text-center">
                      {/* the box is not inline: text-align does not move it under its heading */}
                      <div className="flex justify-center">
                        <Checkbox
                          aria-label={`${h} / ${g}`}
                          checked={now.has(k(h, g))}
                          onCheckedChange={(v) => onToggle(h, g, !!v)}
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
          <GroupsTable data={data} now={now} onToggle={toggle} />
          {dirty && <SaveBar text={t.infra.edit.bar.unsaved(changes.length)} onDiscard={discard} onSave={save} canSave />}
          <ReviewDialog flow={flow} title={t.infra.edit.reviewTitle} keep={keep} onReload={reload} />
        </>
      )}
      <UnsavedGuard dirty={dirty} committing={flow.state.phase === 'committing'} onRenew={onRenew} />
    </InfraFrame>
  )
}
