import { useCallback, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { toast } from 'sonner'
import { t } from '@/i18n'
import { errorMessage } from '@/lib/api'
import type { CertRecord } from '@/lib/certMonitors'
import type { ModuleSettings, ModuleView } from '@/lib/modules'
import { requestRun, saveRecord, saveSettings } from '@/lib/modulesApi'

/**
 * The writes of a certificate module's page. A change that took effect asks for a check; a pull request has changed nothing yet, so it
 * only says so.
 */
export function useCertActions(m: ModuleView) {
  const qc = useQueryClient()
  const [busy, setBusy] = useState(false)

  /** Asks for a check (unless the module is paused) and loads what changed. */
  const after = useCallback(
    async (check: boolean) => {
      if (check && !m.paused) await requestRun(m.name).catch((e) => toast.error(errorMessage(e)))
      await qc.invalidateQueries({ queryKey: ['rb'] })
    },
    [qc, m.name, m.paused],
  )

  const settings = useCallback(
    async (version: string, next: ModuleSettings) => {
      const r = await saveSettings(m.name, version, next)
      if (r.pullRequest) toast.info(t.modules.certs.savedPr)
      else toast.success(r.changed ? t.modules.settings.saved : t.modules.settings.nothingChanged)
      await after(r.changed && !r.pullRequest)
    },
    [m.name, after],
  )

  /** One record, one commit; the caller asks for the check with after() when it is done. */
  const record = useCallback((rec: CertRecord, data: Record<string, unknown>) => saveRecord(m.collection!, rec, data), [m.collection])

  /** Runs a write that has no dialog to show its error in. */
  const run = useCallback(
    async (write: () => Promise<unknown>) => {
      setBusy(true)
      try {
        await write()
      } catch (e) {
        toast.error(errorMessage(e))
        await qc.invalidateQueries({ queryKey: ['rb'] })
      } finally {
        setBusy(false)
      }
    },
    [qc],
  )

  return { busy, after, settings, record, run }
}

export type CertActions = ReturnType<typeof useCertActions>
