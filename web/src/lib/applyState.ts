// Where a saved infra change stands on one host, from what the hub last heard. Import-free so
// scripts/check-console-logic.mts can test it.

export type ApplyState = 'waiting' | 'applied' | 'failed' | 'no_report' | 'unavailable'

/** What was known when the change was saved. */
export type SaveMark = {
  /** the commit the save made */
  commit: string
  /** when the server answered the save (ms) */
  savedAt: number
  /** the head of the followed branch just before the save, when it could be read */
  headBefore?: string
  /** receivedAt of the report the host had just before the save */
  receivedBefore?: string
}
export type HostSnapshot = { behind: boolean; commitUnknown?: boolean; report?: { appliedCommit?: string; result: string; receivedAt?: string } }
export type StatusView = { hub: string; head?: string; repoError?: string }

/** The cycle results that mean something went wrong (internal/fleet/httpsapi/report.go). */
const BAD = ['failed', 'rejected', 'unreachable']
export const isBadResult = (result: string) => BAD.includes(result)

const sameCommit = (a: string | undefined, b: string) => !!a && a.length >= 7 && !!b && (a.startsWith(b) || b.startsWith(a))

export function applyState(save: SaveMark, status: StatusView | 'loading' | 'error', host: HostSnapshot | undefined): ApplyState {
  if (status === 'loading') return 'waiting'
  if (status === 'error' || status.hub !== 'ok') return 'unavailable'
  const report = host?.report
  if (!host || !report) return 'no_report'
  const received = report.receivedAt ? Date.parse(report.receivedAt) : NaN
  // the report seen before the save never counts, whatever this browser's clock says
  const after = received > save.savedAt && !(save.receivedBefore && received <= Date.parse(save.receivedBefore))
  const applied = sameCommit(report.appliedCommit, save.commit)
  // an old failure says nothing about this change
  if (BAD.includes(report.result) && (applied || after)) return 'failed'
  if (applied) return 'applied'
  // "not behind" only counts once the head is known to be past the save: it can still be the older commit just after it
  const pastSave = !!status.head && (sameCommit(status.head, save.commit) || (!!save.headBefore && status.head !== save.headBefore))
  if (!host.behind && !status.repoError && !!report.appliedCommit && after && pastSave) return 'applied'
  return 'waiting'
}

/**
 * Where a host stands on the followed branch as it is now, for a list that was loaded at `list.head`. Right after a save that is still
 * the head, the answer is the one of the saved notice. Without it, a failed last run of a host that is behind is "last_failed": the
 * report does not say which commit went wrong. A hub that was not reached or a bundle that was rejected leaves the applied files in
 * place. null when the data does not tell: the hub or the repository is not current, the list is of another commit, the host is not
 * managed (the role skips it), there is no report, or the applied commit is unknown.
 */
export function hostState(status: StatusView, host: HostSnapshot | undefined, list: { head?: string; managed: boolean }, save?: SaveMark): 'applied' | 'waiting' | 'failed' | 'last_failed' | null {
  const report = host?.report
  if (status.hub !== 'ok' || status.repoError || !status.head || list.head !== status.head || !list.managed || !report) return null
  if (save && sameCommit(status.head, save.commit)) {
    const s = applyState(save, status, host)
    return s === 'applied' || s === 'waiting' || s === 'failed' ? s : null
  }
  if (host.behind && host.commitUnknown) return null
  if (!host.behind && report.appliedCommit) return report.result === 'failed' ? 'failed' : 'applied'
  if (report.result === 'failed') return 'last_failed'
  // a host that only verifies is not going to apply it
  return report.result === 'verified' ? null : 'waiting'
}
