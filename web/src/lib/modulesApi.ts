import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiFetch } from './api'
import type { CertRecord, CertsDetail } from './certMonitors'
import type { Impact, ModuleList, ModuleSettings } from './modules'
import type { Watch } from './types'

const seg = (s: string) => encodeURIComponent(s)

export const modulesKey = ['rb', 'modules'] as const

export function useModules(enabled = true, refetchMs?: number, watch?: Watch) {
  return useQuery({
    queryKey: modulesKey,
    queryFn: () => apiFetch<ModuleList>('/modules'),
    enabled,
    staleTime: 10_000,
    refetchInterval: refetchMs,
    ...watch,
  })
}

export type SaveResult = { name: string; changed: boolean; commit?: string; pullRequest?: boolean; settings?: ModuleSettings; version?: string }

export const saveSettings = (name: string, version: string, settings: ModuleSettings, confirmImpact = false) =>
  apiFetch<SaveResult>(`/modules/${seg(name)}/settings`, {
    method: 'PUT',
    body: JSON.stringify({ version, settings, confirm_impact: confirmImpact }),
  })

/** What the change would do to the module's records; nothing is written. */
export const previewSettings = (name: string, settings: ModuleSettings) =>
  apiFetch<Impact>(`/modules/${seg(name)}/preview`, { method: 'POST', body: JSON.stringify({ settings }) })

export const requestRun = (name: string) => apiFetch<{ runRequest: { id: string } }>(`/modules/${seg(name)}/run-request`, { method: 'POST', body: '{}' })

export function useRequestRun(name: string) {
  const qc = useQueryClient()
  return useMutation({ mutationFn: () => requestRun(name), onSuccess: () => qc.invalidateQueries({ queryKey: modulesKey }) })
}

/** What a certs module last found (null before its first check). The key is under modulesKey, so refreshing the modules refreshes it. */
export function useCertChecks(name: string, enabled = true, refetchMs?: number) {
  return useQuery({
    queryKey: [...modulesKey, name, 'checks'],
    queryFn: () => apiFetch<CertsDetail | null>(`/modules/${seg(name)}/checks`),
    enabled,
    refetchInterval: refetchMs,
  })
}

/** The records of the module's collection. */
export function useCertRecords(collection: string | undefined) {
  return useQuery({
    queryKey: ['rb', 'certRecords', collection],
    queryFn: async () => (await apiFetch<{ records: CertRecord[] }>(`/c/${seg(collection!)}`)).records,
    enabled: !!collection,
  })
}

/** An ordinary save of one record (handover, accepting a certificate, returning it to manual): one commit, or a pull request. */
export const saveRecord = (collection: string, record: CertRecord, data: Record<string, unknown>) =>
  apiFetch<{ id: string; hash: string; commit?: string; pullRequest?: boolean }>(`/c/${seg(collection)}/${seg(record.id)}`, {
    method: 'PUT',
    body: JSON.stringify({ data, hash: record.hash }),
  })
