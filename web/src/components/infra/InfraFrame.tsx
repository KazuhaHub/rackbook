import { NavLink } from 'react-router'
import { Server, ShieldAlert } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { EmptyState, PageHeader } from '@/components/common'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import { agoText, shortHash, type Hub, type RepoState } from '@/lib/infra'
import { errorMessage } from '@/lib/api'
import { useMeta } from '@/providers/meta'

const tabs = [
  { to: '/infra', end: true, label: () => t.infra.tabs.hosts },
  { to: '/infra/groups', end: false, label: () => t.infra.tabs.groups, write: true },
  { to: '/infra/ssh-keys', end: false, label: () => t.infra.tabs.sshKeys },
  { to: '/infra/certs', end: false, label: () => t.infra.tabs.certs },
  { to: '/infra/iplists', end: false, label: () => t.infra.tabs.iplists },
  { to: '/infra/commits', end: false, label: () => t.infra.tabs.commits },
]

/** The status of the hub's file: its age, or why nothing below is current. */
export function HubBanner({ hub }: { hub?: Hub }) {
  if (!hub) return null
  if (hub.state === 'ok') {
    return <p className="mb-4 text-xs text-muted-foreground">{t.infra.hub.updated(agoText(hub.ageSeconds))}</p>
  }
  const why = hub.state === 'stale' ? t.infra.hub.stale(agoText(hub.ageSeconds)) : hub.state === 'missing' ? t.infra.hub.missing : t.infra.hub.invalid
  return (
    <p role="status" className="mb-4 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
      <strong className="font-semibold">{t.infra.hub.unavailable}</strong> {why} {t.infra.hub.detail}
    </p>
  )
}

/** The commit the clone follows, and whether syncing it works. */
export function RepoLine({ repo }: { repo?: RepoState }) {
  if (!repo) return null
  return (
    <div className="mb-4 text-xs text-muted-foreground">
      <span>
        {t.infra.repo.head}: <span className="font-mono">{shortHash(repo.head) || '—'}</span>
      </span>
      <span className="mx-2">·</span>
      <span>
        {t.infra.repo.syncedAt}: {repo.syncedAt && !repo.syncedAt.startsWith('0001') ? formatDateTime(repo.syncedAt) : t.infra.repo.never}
      </span>
      {repo.error && (
        <p role="status" className="mt-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm break-words text-destructive">
          {t.infra.repo.failed}: {repo.error}
        </p>
      )}
    </div>
  )
}

export function LoadError({ error }: { error: unknown }) {
  return <EmptyState title={t.infra.loadFailed} body={errorMessage(error)} />
}

export type InfraPage = 'hosts' | 'groups' | 'sshKeys' | 'certs' | 'iplists' | 'commits'

/** What the page is for, at more length than its one sentence. */
function About({ page }: { page: InfraPage }) {
  const { meta } = useMeta()
  // the certificates and IP lists are only what the hub reports: nothing is committed from them
  const commits = page !== 'certs' && page !== 'iplists'
  const access = meta.user?.canInfraWrite ? (commits ? t.infra.edit.commitNote : null) : meta.user?.infraAuditor ? t.infra.about.auditor : t.infra.about.readOnly
  return (
    <details className="mt-1">
      <summary className="w-fit cursor-pointer text-xs text-muted-foreground hover:text-foreground">{t.infra.about.title}</summary>
      <div className="mt-2 max-w-3xl space-y-2 text-sm text-muted-foreground">
        {[...t.infra.pages[page].about, ...(access ? [access] : [])].map((p) => (
          <p key={p}>{p}</p>
        ))}
      </div>
    </details>
  )
}

/**
 * Tabs of every /infra page, and the header of a list page (a page about one host has its own heading). The page itself only renders for
 * infra administrators and auditors.
 */
export function InfraFrame({ children, page }: { children: React.ReactNode; page?: InfraPage }) {
  const { meta } = useMeta()
  if (!meta.user?.canInfra && meta.user?.infraNoSecondFactor) return <EmptyState icon={<ShieldAlert />} title={t.infra.adminOnly} body={t.infra.noSecondFactorBody} />
  if (!meta.user?.canInfra) return <EmptyState icon={<ShieldAlert />} title={t.infra.adminOnly} body={t.infra.adminOnlyBody} />
  return (
    <div>
      {page && (
        <PageHeader
          icon={<Server />}
          title={t.infra.tabs[page]}
          description={t.infra.pages[page].intro}
          about={<About page={page} />}
          actions={meta.user?.infraAuditor && <Badge variant="outline">{t.infra.auditorBadge}</Badge>}
        />
      )}
      <nav className="mb-6 flex flex-wrap gap-1 border-b" aria-label={t.infra.title}>
        {tabs.filter((tab) => !tab.write || meta.user?.canInfraWrite).map((tab) => (
          <NavLink
            key={tab.to}
            to={tab.to}
            end={tab.end}
            className={({ isActive }) => `-mb-px border-b-2 px-3 py-2 text-sm ${isActive ? 'border-brand font-medium text-foreground' : 'border-transparent text-muted-foreground hover:text-foreground'}`}
          >
            {tab.label()}
          </NavLink>
        ))}
      </nav>
      {children}
    </div>
  )
}
