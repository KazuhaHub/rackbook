import { Link, useParams } from 'react-router'
import { Badge } from '@/components/ui/badge'
import { Skeleton } from '@/components/ui/skeleton'
import { HubBanner, LoadError, RepoLine } from '@/components/infra/InfraFrame'
import { Section } from '@/components/infra/Section'
import { ResultBadge } from '../InfraHosts'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import { shortHash, useInfraHost } from '@/lib/infra'
import { useMeta } from '@/providers/meta'

export default function HostOverview() {
  const { name = '' } = useParams()
  const { meta } = useMeta()
  const q = useInfraHost(name, !!meta.user?.canInfra)
  if (!q.data) return q.isPending ? <Skeleton className="h-40 w-full" /> : <LoadError error={q.error} />
  const { hub, repo, host, report, behind } = q.data
  return (
    <>
      <HubBanner hub={hub} />
      <RepoLine repo={repo} />
      <Section title={t.infra.host.report}>
        {report ? (
          <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            <div>
              <dt className="text-xs text-muted-foreground">{t.infra.hosts.columns.result}</dt>
              <dd className="mt-0.5">
                <ResultBadge result={report.result} />
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">{t.infra.host.applied}</dt>
              <dd className="mt-0.5 text-sm">
                <span className="font-mono">{shortHash(report.appliedCommit) || '—'}</span>{' '}
                <Badge variant={behind ? 'destructive' : 'secondary'}>{behind ? t.infra.hosts.behind : t.infra.hosts.onMain}</Badge>
              </dd>
            </div>
            <div>
              <dt className="text-xs text-muted-foreground">{t.infra.host.reported}</dt>
              <dd className="mt-0.5 text-sm">{formatDateTime(report.time)}</dd>
            </div>
            {report.receivedAt && (
              <div>
                <dt className="text-xs text-muted-foreground">{t.infra.host.received}</dt>
                <dd className="mt-0.5 text-sm">{formatDateTime(report.receivedAt)}</dd>
              </div>
            )}
            {report.message && (
              <div className="sm:col-span-2">
                <dt className="text-xs text-muted-foreground">{t.infra.host.message}</dt>
                <dd className="mt-0.5 text-sm break-words">{report.message}</dd>
              </div>
            )}
            {report.features && report.features.length > 0 && (
              <div className="sm:col-span-2 lg:col-span-3">
                <dt className="text-xs text-muted-foreground">{t.infra.host.featureResults}</dt>
                <dd className="mt-1 flex flex-wrap gap-2 text-sm">
                  {report.features.map((f) => (
                    <span key={f.name} className="inline-flex items-center gap-1" title={f.message}>
                      <span className="font-mono text-xs">{f.name}</span>
                      <Badge variant={f.result === 'failed' ? 'destructive' : 'secondary'}>{t.infra.featureResult[f.result] ?? f.result}</Badge>
                    </span>
                  ))}
                </dd>
              </div>
            )}
          </dl>
        ) : (
          <p className="text-sm text-muted-foreground">{t.infra.host.noReport}</p>
        )}
      </Section>
      <Section title={t.infra.host.features} hint={t.infra.host.featuresHint}>
        {!host.hasVars && <p className="mb-2 text-sm text-muted-foreground">{t.infra.host.noVars}</p>}
        {host.features.some((f) => f.enabled) ? (
          <div className="flex flex-wrap gap-1">
            {host.features
              .filter((f) => f.enabled)
              .map((f) => (
                <Badge key={f.name} variant="outline">
                  {f.name}
                </Badge>
              ))}
          </div>
        ) : (
          <p className="text-sm text-muted-foreground">{t.infra.host.noFeatures}</p>
        )}
      </Section>
      <Section title={t.infra.host.groups}>
        {host.groups.length ? (
          <div className="flex flex-wrap gap-1">
            {host.groups.map((g) => (
              <Badge key={g} variant="outline">
                {g}
              </Badge>
            ))}
          </div>
        ) : (
          <p className="text-sm text-muted-foreground">{t.infra.host.noGroups}</p>
        )}
        {meta.user?.canInfraWrite && (
          <Link to="/infra/groups" className="mt-2 inline-block text-sm text-primary underline-offset-4 hover:underline">
            {t.infra.host.editGroups}
          </Link>
        )}
      </Section>
    </>
  )
}
