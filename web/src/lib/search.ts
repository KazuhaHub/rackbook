// Ranking of the pages and hosts in the header search. Imports only relative .ts files so scripts/check-console-logic.mts can test it.
import { matchesHost, type HostRow } from './hostFilter.ts'

export const HOSTS_SHOWN = 8

const words = (q: string) => q.toLowerCase().split(/\s+/).filter(Boolean)

export type SearchPage = { title: string; section: string; path: string }

/** Pages whose title, section title or path holds every word; all of them for an empty search. */
export function searchPages<P extends SearchPage>(pages: P[], q: string): P[] {
  return pages.filter((p) => {
    const hay = [p.title, p.section, p.path].map((s) => s.toLowerCase())
    return words(q).every((w) => hay.some((s) => s.includes(w)))
  })
}

/** Hosts matched by name or group, those whose name alone holds every word first; none for an empty search. */
export function searchHosts<H extends HostRow>(hosts: H[], q: string): H[] {
  const w = words(q)
  if (!w.length) return []
  const named = (h: H) => w.every((x) => h.name.toLowerCase().includes(x))
  const hits = hosts.filter((h) => matchesHost(h, q, []))
  return [...hits.filter(named), ...hits.filter((h) => !named(h))]
}
