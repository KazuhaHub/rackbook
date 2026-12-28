import { useLayoutEffect, useRef, useState } from 'react'
import { choose, keepHosts, shownHosts, takeAsked, takeFirst, unfiltered, type Asked, type Choice, type Filtering, type HostRow } from '@/lib/hostFilter'

export type HostStatus = {
  key: string
  label: string
  is: (name: string) => boolean
  /** left out while no host has it */
  optional?: boolean
  /** marked while some host has it */
  bad?: boolean
}

/** What the toolbar of a host list holds, and the hosts it leaves. */
export function useHostFilter<H extends HostRow>(hosts: H[], statuses: HostStatus[], asked?: Asked) {
  const [taken, setTaken] = useState(() => takeFirst(asked))
  const now = takeAsked(taken, asked)
  if (now !== taken) setTaken(now)
  const state = now.filtering
  const setState = (next: (f: Filtering) => Filtering) => setTaken((v) => ({ ...v, filtering: next(v.filtering) }))
  const { choice } = state
  const is = statuses.find((s) => s.key === choice.status)?.is
  const change = (next: Partial<Choice>) => setState((f) => choose(f, next))
  return {
    ...choice,
    ...shownHosts(hosts, state, is),
    hosts,
    statuses,
    /** changes with every new choice */
    choiceKey: JSON.stringify(choice),
    setText: (text: string) => change({ text }),
    setGroups: (groups: string[]) => change({ groups }),
    /** '' is all hosts */
    setStatus: (status: string) => change({ status }),
    clear: () => change(unfiltered.choice),
    keep: (names: string[]) => setState((f) => keepHosts(f, names)),
  }
}

export type HostFilterState = ReturnType<typeof useHostFilter>

/** The ref of a list's scroll box, which goes back to the top with a new choice; sideways it stays. */
export function useScrollTop(choiceKey: string) {
  const box = useRef<HTMLDivElement>(null)
  useLayoutEffect(() => {
    if (box.current) box.current.scrollTop = 0
  }, [choiceKey])
  return box
}
