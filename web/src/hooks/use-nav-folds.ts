import { useState } from 'react'
import { parseFolded } from '@/lib/navPages'

const KEY = 'rackbook.navFolded'

/** The folded sidebar groups, remembered in localStorage (which may be unavailable). */
export function useNavFolds(): [ReadonlySet<string>, (key: string) => void] {
  const [folded, setFolded] = useState(() => {
    try {
      return new Set(parseFolded(localStorage.getItem(KEY)))
    } catch {
      return new Set<string>()
    }
  })
  return [
    folded,
    (key) =>
      setFolded((now) => {
        const next = new Set(now)
        if (!next.delete(key)) next.add(key)
        try {
          localStorage.setItem(KEY, JSON.stringify([...next]))
        } catch {
          // private mode or storage disabled: the choice lasts for this visit only
        }
        return next
      }),
  ]
}
