import { useOutletContext, useParams } from 'react-router'
import { EmptyState } from '@/components/common'
import { ConsolePanel } from '@/components/infra/ConsolePanel'
import { t } from '@/i18n'
import { hostTabAllowed } from '@/lib/navPages'
import { useMeta } from '@/providers/meta'
import type { HostContext } from '../InfraHost'

export default function HostConsole() {
  const { name = '' } = useParams()
  const { meta } = useMeta()
  const { run } = useOutletContext<HostContext>()
  if (!hostTabAllowed(meta, 'console')) return <EmptyState title={t.infra.host.noAccess} />
  return (
    <>
      <h2 className="sr-only">{t.infra.console.title}</h2>
      <ConsolePanel name={name} canWrite={!!meta.user?.canInfraWrite} store={run} />
    </>
  )
}
