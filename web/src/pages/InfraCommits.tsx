import { Fragment } from 'react'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/common'
import { DataTable, DetailsTd, DetailsTh, Facts, PanelRow, ROW, Td, Th, Thead, rowToggle, useOpenRows } from '@/components/DataTable'
import { InfraFrame, LoadError, RepoLine } from '@/components/infra/InfraFrame'
import { ReviewDialog, SavedNotice } from '@/components/infra/EditReview'
import { UnsavedGuard } from '@/components/UnsavedGuard'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import { shortHash, useInfraCommits, type Commit } from '@/lib/infra'
import { useEditFlow } from '@/lib/infraEdit'
import { relativeTime } from '@/lib/ledger'
import { useMeta } from '@/providers/meta'
import { cn } from '@/lib/utils'

/** Everything of a commit, and the way to take it back. */
function CommitPanel({ commit: c, canRevert, onRevert }: { commit: Commit; canRevert: boolean; onRevert: () => void }) {
  const C = t.infra.commits.columns
  return (
    <>
      <p className="text-sm font-medium break-words">{c.subject}</p>
      <Facts
        items={[
          [t.infra.commits.hash, <span className="font-mono break-all">{c.hash}</span>],
          [C.author, c.author],
          [C.time, formatDateTime(c.time)],
          [
            C.files,
            c.files?.length ? (
              <ul tabIndex={0} aria-label={C.files} className="max-h-48 overflow-auto font-mono">
                {c.files.map((file) => (
                  <li key={file} className="break-all">
                    {file}
                  </li>
                ))}
              </ul>
            ) : null,
          ],
        ]}
      />
      {canRevert &&
        (c.revertible ? (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <Button size="xs" variant="outline" onClick={onRevert}>
              {t.infra.commits.revert}
            </Button>
            <span className="text-muted-foreground">{t.infra.commits.revertHint}</span>
          </div>
        ) : (
          <p className="text-muted-foreground">
            {t.infra.commits.notRevertible}
            {c.reason && (
              <>
                {t.common.colon}
                {t.infra.commits.reasons[c.reason] ?? c.reason}
              </>
            )}
          </p>
        ))}
    </>
  )
}

export default function InfraCommits() {
  const { meta } = useMeta()
  const q = useInfraCommits(!!meta.user?.canInfra)
  const flow = useEditFlow()
  const target = flow.state.key?.slice('revert:'.length)
  const canRevert = !!q.data?.canRevert && !!meta.user?.canInfraWrite
  const C = t.infra.commits.columns
  const rows = useOpenRows()
  return (
    <InfraFrame page="commits">
      <RepoLine repo={q.data?.repo} />
      {flow.saved && <SavedNotice saved={flow.saved} onDismiss={flow.dismiss} />}
      {q.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : !q.data ? (
        <LoadError error={q.error} />
      ) : q.data.commits.length === 0 ? (
        <EmptyState title={t.infra.commits.empty} />
      ) : (
        <DataTable label={t.infra.tabs.commits}>
          <Thead>
            <Th from="lg" className="w-24">{C.commit}</Th>
            <Th>{C.subject}</Th>
            <Th from="2xl" className="w-32">{C.author}</Th>
            <Th from="2xl" className="w-32">{C.time}</Th>
            <DetailsTh />
          </Thead>
          <tbody>
            {q.data.commits.map((c) => {
              const open = rows.isOpen(c.hash)
              const panel = `commit-${c.hash}`
              const toggle = () => rows.toggle(c.hash)
              return (
                <Fragment key={c.hash}>
                  <tr {...rowToggle(toggle)} className={cn(ROW, 'cursor-pointer hover:bg-muted/50')}>
                    <Td from="lg" className="font-mono text-xs" title={c.hash}>
                      {shortHash(c.hash)}
                    </Td>
                    <Td title={c.subject}>{c.subject}</Td>
                    <Td from="2xl" title={c.author}>
                      {c.author}
                    </Td>
                    <Td from="2xl" className="text-xs" title={formatDateTime(c.time)}>
                      {relativeTime(c.time)}
                    </Td>
                    <DetailsTd open={open} panel={panel} name={shortHash(c.hash)} onToggle={toggle} />
                  </tr>
                  <PanelRow id={panel} open={open} colSpan={5}>
                    <CommitPanel commit={c} canRevert={canRevert} onRevert={() => void flow.review(`revert:${c.hash}`, `/infra/commits/${c.hash}/revert`, {}, { hosts: null })} />
                  </PanelRow>
                </Fragment>
              )
            })}
          </tbody>
        </DataTable>
      )}
      <ReviewDialog
        flow={flow}
        title={t.infra.edit.revert.title(shortHash(target))}
        description={t.infra.edit.revert.body}
        commitLabel={t.infra.commits.revert}
        closeLabel={t.infra.edit.close}
      />
      <UnsavedGuard dirty={false} committing={flow.state.phase === 'committing'} />
    </InfraFrame>
  )
}
