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
export type HostSnapshot = { behind: boolean; report?: { appliedCommit?: string; result: string; receivedAt?: string } }
export type StatusView = { hub: string; head?: string; repoError?: string }

/** The cycle results that mean something went wrong (internal/fleet/httpsapi/report.go). */
const BAD = ['failed', 'rejected', 'unreachable']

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
