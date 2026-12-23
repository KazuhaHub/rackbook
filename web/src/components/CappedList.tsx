import { useState, type ReactNode } from 'react'
import { t } from '@/i18n'
import { SHOWN_ISSUES } from '@/lib/issues'

/** A list of problem messages that shows the first few and a button for the rest. */
export function CappedList({ items, className }: { items: ReactNode[]; className?: string }) {
  const [all, setAll] = useState(false)
  return (
    <>
      <ul className={className}>
        {(all ? items : items.slice(0, SHOWN_ISSUES)).map((item, i) => (
          <li key={i}>{item}</li>
        ))}
      </ul>
      {items.length > SHOWN_ISSUES && (
        <button type="button" className="mt-1 text-xs font-medium underline underline-offset-2" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? t.problems.showFewer : t.problems.showAll(items.length)}
        </button>
      )}
    </>
  )
}
