import type { Ref } from 'react'
import { Link } from 'react-router'
import { AlertTriangle } from 'lucide-react'
import { CappedList } from '@/components/CappedList'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { t } from '@/i18n'
import { issuePlace, issueText, problemHref, type Issue } from '@/lib/issues'
import type { Collection } from '@/lib/types'
import { useMeta } from '@/providers/meta'

/** The validation problems of one record, one line each. With linked, a line leads to its field in the edit form. */
export function RecordIssues({ col, issues, linked, alertRef }: { col: Collection; issues: Issue[]; linked?: boolean; alertRef?: Ref<HTMLDivElement> }) {
  const { meta, byName } = useMeta()
  if (!issues.length) return null
  return (
    <Alert ref={alertRef} tabIndex={-1} variant="destructive" className="mb-4 scroll-mt-20">
      <AlertTriangle />
      <AlertTitle>{t.problems.recordTitle(issues.length)}</AlertTitle>
      <AlertDescription>
        <CappedList
          className="list-disc space-y-0.5 pl-5"
          items={issues.map((e) => {
            const place = issuePlace(e, col.schema)
            const line = `${place ? place + t.common.colon : ''}${issueText(e, meta.collections)}`
            const href = linked ? problemHref(e, true, byName) : null
            return href ? <Link to={href}>{line}</Link> : line
          })}
        />
      </AlertDescription>
    </Alert>
  )
}
