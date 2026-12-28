// Narrowing the host lists of /infra. Import-free so scripts/check-console-logic.mts can test it.

export type HostRow = { name: string; groups: string[] }

/** A list with more hosts than this gets the toolbar; a shorter one is read at a glance. */
export const MANY_HOSTS = 8
export const manyHosts = (n: number) => n > MANY_HOSTS

/** Every word of the search is in the host name or a group name, and the host is in any of the chosen groups. */
export function matchesHost(h: HostRow, text: string, groups: string[]): boolean {
  if (groups.length > 0 && !h.groups.some((g) => groups.includes(g))) return false
  const hay = [h.name, ...h.groups].map((s) => s.toLowerCase())
  return text
    .toLowerCase()
    .split(/\s+/)
    .filter(Boolean)
    .every((word) => hay.some((s) => s.includes(word)))
}

/**
 * The hosts shown, in the order given. A host in `kept` (changed under the current filter) stays whether it still matches or not,
 * so that a row does not vanish under the pointer.
 */
export function filterHosts<H extends HostRow>(hosts: H[], text: string, groups: string[], is?: (name: string) => boolean, kept?: ReadonlySet<string>): H[] {
  return hosts.filter((h) => kept?.has(h.name) || (matchesHost(h, text, groups) && (!is || is(h.name))))
}

export type Choice = { text: string; groups: string[]; status: string }

/** What is chosen, and the hosts changed since it was chosen. */
export type Filtering = { choice: Choice; kept: ReadonlySet<string> }

export const unfiltered: Filtering = { choice: { text: '', groups: [], status: '' }, kept: new Set() }

const ASKABLE = ['failed', 'behind', 'noReport']

/** The choice an address asks for (?q= and ?status=); an unknown status is none. */
export function askedChoice(search: string): Choice {
  const p = new URLSearchParams(search)
  const status = p.get('status') ?? ''
  return { text: p.get('q') ?? '', groups: [], status: ASKABLE.includes(status) ? status : '' }
}

/** The filter an address asks for; it is taken up again whenever `at` changes. */
export type Asked = { at: string; choice: Choice }

/** A list's filter, and the address it was last taken from. */
export type Taken = { at?: string; filtering: Filtering }

export const takeFirst = (asked?: Asked): Taken => ({ at: asked?.at, filtering: choose(unfiltered, asked?.choice ?? {}) })

/** The same object unless the address asks anew. */
export const takeAsked = (taken: Taken, asked?: Asked): Taken => (asked && asked.at !== taken.at ? takeFirst(asked) : taken)

/** A new choice lets go of the kept hosts. */
export const choose = (f: Filtering, next: Partial<Choice>): Filtering => ({ choice: { ...f.choice, ...next }, kept: new Set() })

export const keepHosts = (f: Filtering, names: string[]): Filtering => ({ ...f, kept: new Set([...f.kept, ...names]) })

/** What a list shows. `is` is the test of the chosen status, none for all hosts. A short list is not filtered. */
export function shownHosts<H extends HostRow>(hosts: H[], { choice, kept }: Filtering, is?: (name: string) => boolean): { toolbar: boolean; active: boolean; shown: H[] } {
  const toolbar = manyHosts(hosts.length)
  const active = toolbar && (!!choice.text.trim() || choice.groups.length > 0 || !!is)
  return { toolbar, active, shown: active ? filterHosts(hosts, choice.text, choice.groups, is, kept) : hosts }
}

/** The groups to choose from, by name, with how many hosts each has; a chosen one stays when it has none left. */
export function groupCounts(hosts: HostRow[], chosen: string[]): [string, number][] {
  const n = new Map<string, number>(chosen.map((g) => [g, 0]))
  for (const h of hosts) for (const g of new Set(h.groups)) n.set(g, (n.get(g) ?? 0) + 1)
  return [...n].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
}

/** The hosts among those shown whose tick would change. */
export function bulkTargets(shown: string[], ticked: string[], on: boolean): string[] {
  const has = new Set(ticked)
  return shown.filter((h) => has.has(h) !== on)
}

/** The ticked list with these hosts ticked or unticked. */
export function setTicked(ticked: string[], names: string[], on: boolean): string[] {
  if (on) return [...ticked, ...bulkTargets(names, ticked, true)]
  const drop = new Set(names)
  return ticked.filter((h) => !drop.has(h))
}

/** How many hosts are in each state, in the order given, leaving out the states without any. */
export function tally<S extends string>(states: S[], order: readonly S[]): [S, number][] {
  return order.map((s): [S, number] => [s, states.filter((x) => x === s).length]).filter(([, n]) => n > 0)
}
