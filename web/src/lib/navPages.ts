// The console's fixed pages: the one list the sidebar, the search and the /infra tabs read, so they cannot drift.
// Imports only relative .ts files so scripts/check-console-logic.mts can test it.
import { t } from '../i18n/index.ts'
import type { Meta } from './types.ts'

export type Section = 'daily' | 'infra' | 'settings'
export type NavPage = {
  id: string
  path: string
  title: () => string
  section: Section
  allowed: (meta: Meta) => boolean
  active: (pathname: string) => boolean
}

/** True when some collection marks an expiry field. */
export const hasExpiry = (meta: Meta): boolean => meta.collections.some((c) => !!c.expiryField)

const exact = (path: string) => (p: string) => p === path
const under = (path: string) => (p: string) => p === path || p.startsWith(path + '/')

const always = () => true
const admin = (m: Meta) => !!m.user?.canAdmin
const infra = (m: Meta) => !!m.user?.canInfra

const page = (section: Section, id: string, path: string, title: () => string, allowed: NavPage['allowed'] = always, active = exact(path)): NavPage => ({ section, id, path, title, allowed, active })

/** The sidebar's one row for all of /infra; the search lists the pages under it instead. */
export const INFRA_ENTRY = page('daily', 'infra', '/infra', () => t.infra.nav, infra, under('/infra'))

export const NAV_PAGES: NavPage[] = [
  page('daily', 'dashboard', '/', () => t.nav.dashboard),
  page('daily', 'activity', '/activity', () => t.nav.activity),
  page('daily', 'expiring', '/expiring', () => t.nav.expiring, hasExpiry),
  page('infra', 'hosts', '/infra', () => t.infra.tabs.hosts, infra, (p) => p === '/infra' || p.startsWith('/infra/hosts/')),
  page('infra', 'groups', '/infra/groups', () => t.infra.tabs.groups, (m) => infra(m) && !!m.user?.canInfraWrite),
  page('infra', 'sshKeys', '/infra/ssh-keys', () => t.infra.tabs.sshKeys, infra),
  page('infra', 'certs', '/infra/certs', () => t.infra.tabs.certs, infra),
  page('infra', 'iplists', '/infra/iplists', () => t.infra.tabs.iplists, infra),
  page('infra', 'commits', '/infra/commits', () => t.infra.tabs.commits, infra),
  page('settings', 'users', '/admin/users', () => t.nav.users, admin, under('/admin/users')),
  page('settings', 'signin', '/admin/signin', () => t.signin.nav, admin, under('/admin/signin')),
  page('settings', 'tokens', '/admin/tokens', () => t.nav.tokens, admin),
  page('settings', 'grants', '/admin/grants', () => t.nav.grants, (m) => admin(m) && !!m.oauthServer),
  page('settings', 'types', '/types', () => t.types.nav, admin, under('/types')),
  page('settings', 'modules', '/modules', () => t.nav.modules, admin, under('/modules')),
]

export const allowedPages = (meta: Meta, section?: Section) => NAV_PAGES.filter((p) => (!section || p.section === section) && p.allowed(meta))

export const sectionTitle = (s: Section) => (s === 'daily' ? t.nav.overview : s === 'infra' ? t.infra.nav : t.nav.settings)

/** Fold keys of the sidebar's groups: a collection group by its standard key, which no other key can equal. */
export const groupFoldKey = (group: string) => `collections:${group}`
export const SETTINGS_FOLD = 'settings'

/** The folded groups as stored; anything unreadable folds nothing. */
export function parseFolded(raw: string | null): string[] {
  try {
    const v: unknown = JSON.parse(raw ?? '[]')
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
  } catch {
    return []
  }
}

// ---- the page of one host -----------------------------------------------------------------------

export const HOST_TABS = ['overview', 'config', 'secrets', 'console'] as const
export type HostTab = (typeof HOST_TABS)[number]

// config and secrets keep their first addresses: stored drafts are keyed by the path, and sign-in comes back to it
const HOST_TAB_PATHS: Record<HostTab, string> = { overview: '', config: '/edit', secrets: '/secrets', console: '/console' }

export const hostTabPath = (name: string, tab: HostTab) => `/infra/hosts/${encodeURIComponent(name)}${HOST_TAB_PATHS[tab]}`

export function hostTabOf(pathname: string): HostTab {
  const rest = /^\/infra\/hosts\/[^/]+(\/[^/]+)?/.exec(pathname)?.[1] ?? ''
  return HOST_TABS.find((t) => HOST_TAB_PATHS[t] === rest) ?? 'overview'
}

export function hostTabAllowed(meta: Meta, tab: HostTab): boolean {
  if (tab === 'console') return !!meta.user?.canInfraConsole
  if (tab === 'secrets') return infra(meta) && !meta.user?.infraAuditor
  return infra(meta)
}

/** What keeps the page mounted: the tabs of one host share it, another host does not. */
export function pageKey(pathname: string): string {
  if (pathname.startsWith('/admin/signin')) return '/admin/signin'
  return /^\/infra\/hosts\/[^/]+/.exec(pathname)?.[0] ?? pathname
}
