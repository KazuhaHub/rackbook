import { Suspense, useEffect, useId } from 'react'
import { Outlet, NavLink, useLocation } from 'react-router'
import { ChevronDown } from 'lucide-react'
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarTrigger,
  useSidebar,
} from '@/components/ui/sidebar'
import { t } from '@/i18n'
import { BrandMark } from '@/components/BrandMark'
import { CollectionIcon } from '@/components/CollectionIcon'
import { useNavFolds } from '@/hooks/use-nav-folds'
import { isBadResult } from '@/lib/applyState'
import { currentHosts } from '@/lib/attention'
import { useInfraHosts } from '@/lib/infra'
import { collectionGroup, collectionTitle, ledgerTitle } from '@/lib/labels'
import { failedCount } from '@/lib/modules'
import { useModules } from '@/lib/modulesApi'
import { allowedPages, groupFoldKey, INFRA_ENTRY, SETTINGS_FOLD, type NavPage } from '@/lib/navPages'
import { cn } from '@/lib/utils'
import { useMeta } from '@/providers/meta'
import { PageFallback } from '@/components/common'
import { ErrorBoundary } from '@/components/ErrorBoundary'
import { CheckBadge } from './CheckBadge'
import { AuditAlert } from './AuditAlert'
import { SignInAlert } from './SignInAlert'
import { FreshSignInAlert } from './FreshSignInAlert'
import { HistoryAlert } from './HistoryAlert'
import { GlobalSearch } from './GlobalSearch'
import { NAV_ICONS } from './navIcons'
import { ThemeToggle } from './ThemeToggle'
import { UserMenu } from './UserMenu'

function CloseMobileOnNavigate() {
  const { setOpenMobile } = useSidebar()
  const { pathname } = useLocation()
  useEffect(() => setOpenMobile(false), [pathname, setOpenMobile])
  return null
}

/** The header's sidebar button: on phones always (it opens the sheet); on desktop only while the sidebar is collapsed,
 * since an open sidebar has its own button in its header. */
function OpenSidebarButton() {
  const { isMobile, state } = useSidebar()
  if (!isMobile && state === 'expanded') return null
  return <SidebarTrigger aria-label={t.nav.toggleSidebar} />
}

type Badge = { count: number; title: string }

function RedBadge({ badge }: { badge?: Badge }) {
  if (!badge?.count) return null
  return (
    <SidebarMenuBadge className="bg-destructive text-white!">
      <span aria-hidden>{badge.count}</span>
      <span className="sr-only">{badge.title}</span>
    </SidebarMenuBadge>
  )
}

function PageRow({ page, badge }: { page: NavPage; badge?: Badge }) {
  const { pathname } = useLocation()
  const Icon = NAV_ICONS[page.id]
  return (
    <SidebarMenuItem>
      {/* the badge lets the pointer through, so its title is the link's */}
      <SidebarMenuButton isActive={page.active(pathname)} render={<NavLink to={page.path} title={badge?.count ? badge.title : undefined} />}>
        <Icon />
        <span>{page.title()}</span>
      </SidebarMenuButton>
      <RedBadge badge={badge} />
    </SidebarMenuItem>
  )
}

/** A labelled group that folds; folded, it keeps the row of the page you are on. */
function NavGroup<T>({
  label,
  folded,
  onToggle,
  badge,
  items,
  current,
  row,
}: {
  label: string
  folded: boolean
  onToggle: () => void
  /** shown on the label while folded */
  badge?: Badge
  items: T[]
  current: (item: T) => boolean
  row: (item: T) => React.ReactNode
}) {
  const id = useId()
  return (
    <SidebarGroup>
      <SidebarGroupLabel
        render={<button type="button" aria-expanded={!folded} aria-controls={id} onClick={onToggle} />}
        className="w-full cursor-pointer gap-2 tracking-wide hover:bg-sidebar-accent hover:text-sidebar-accent-foreground"
      >
        <span className="min-w-0 flex-1 truncate text-left">{label}</span>
        {folded && !!badge?.count && (
          <span className="flex h-5 min-w-5 items-center justify-center rounded-md bg-destructive px-1 text-white tabular-nums" title={badge.title}>
            <span aria-hidden>{badge.count}</span>
            <span className="sr-only">{badge.title}</span>
          </span>
        )}
        <ChevronDown aria-hidden className={cn('transition-transform duration-200', folded && '-rotate-90')} />
      </SidebarGroupLabel>
      <SidebarGroupContent id={id}>
        <SidebarMenu>{items.filter((i) => !folded || current(i)).map(row)}</SidebarMenu>
      </SidebarGroupContent>
    </SidebarGroup>
  )
}

function AppSidebar() {
  const { meta } = useMeta()
  const { pathname } = useLocation()
  const productName = meta.branding?.name || t.appName
  // a red count beside 模块 when a module's last run failed (administrators only)
  const modulesQ = useModules(!!meta.user?.canAdmin && (meta.modules?.length ?? 0) > 0, 60_000)
  const failedModules = failedCount(modulesQ.data?.modules ?? [])
  const moduleBadge = { count: failedModules, title: t.modules.failedBanner(failedModules) }
  // and one beside 基础设施 for the hosts whose last run failed, while the hub's data is current
  // polled slower here than on /infra: every console page asks, and each answer reads every host
  const hostsQ = useInfraHosts(!!meta.user?.canInfra, { refetchInterval: 60_000 })
  const failedHosts = currentHosts(hostsQ)?.hosts.filter((h) => isBadResult(h.report?.result ?? '')).length ?? 0
  const [folded, toggle] = useNavFolds()
  const settings = allowedPages(meta, 'settings')

  // group collections, keeping config order (ungrouped first-seen position)
  // grouped by the standard group name, so a collection without a translation stays with its siblings;
  // the group shows the translated name when any member has one
  const groups: { key: string; name: string; items: typeof meta.collections }[] = []
  for (const c of meta.collections) {
    const key = c.group || ''
    let g = groups.find((x) => x.key === key)
    if (!g) groups.push((g = { key, name: '', items: [] }))
    g.items.push(c)
  }
  for (const g of groups) {
    // the ungrouped bucket keeps its own name: a translation without a standard group names no group
    g.name = g.key ? g.items.map((c) => collectionGroup(c) ?? '').find((n) => n && n !== g.key) || g.key : t.nav.collections
  }

  const onCollection = (name: string) => {
    const base = `/c/${encodeURIComponent(name)}`
    return pathname === base || pathname.startsWith(base + '/')
  }

  return (
    <Sidebar>
      <SidebarHeader className="gap-3 p-4 pb-2">
        <div className="flex items-center gap-2">
          <NavLink to="/" className="flex min-w-0 flex-1 items-center gap-2.5">
            <BrandMark logo={meta.branding?.logo} name={productName} className="size-8 shrink-0 rounded-lg" />
            <span className="min-w-0">
              <span className="block truncate text-sm leading-tight font-semibold">
                {ledgerTitle(meta) || t.ledgerFallbackTitle}
              </span>
              <span className="block truncate text-xs text-muted-foreground">{productName}</span>
            </span>
          </NavLink>
          {/* desktop: the collapse button lives in the sidebar it collapses (on phones the sidebar is a sheet) */}
          <SidebarTrigger aria-label={t.nav.toggleSidebar} className="hidden text-muted-foreground md:inline-flex" />
        </div>
        <CheckBadge className="self-start" />
      </SidebarHeader>
      <SidebarContent>
        <SidebarGroup>
          <SidebarGroupContent>
            <SidebarMenu>
              {allowedPages(meta, 'daily').map((p) => (
                <PageRow key={p.id} page={p} />
              ))}
              {INFRA_ENTRY.allowed(meta) && <PageRow page={INFRA_ENTRY} badge={{ count: failedHosts, title: t.nav.failedHosts(failedHosts) }} />}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
        {groups.map((g) => (
          <NavGroup
            key={g.key}
            label={g.name}
            folded={folded.has(groupFoldKey(g.key))}
            onToggle={() => toggle(groupFoldKey(g.key))}
            items={g.items}
            current={(c) => onCollection(c.name)}
            row={(c) => (
              <SidebarMenuItem key={c.name}>
                <SidebarMenuButton isActive={onCollection(c.name)} render={<NavLink to={`/c/${encodeURIComponent(c.name)}`} />}>
                  <CollectionIcon col={c} />
                  <span className="truncate">{collectionTitle(c)}</span>
                </SidebarMenuButton>
                <SidebarMenuBadge>{c.count}</SidebarMenuBadge>
              </SidebarMenuItem>
            )}
          />
        ))}
        {settings.length > 0 && (
          <NavGroup
            label={t.nav.settings}
            folded={folded.has(SETTINGS_FOLD)}
            onToggle={() => toggle(SETTINGS_FOLD)}
            badge={moduleBadge}
            items={settings}
            current={(p) => p.active(pathname)}
            row={(p) => <PageRow key={p.id} page={p} badge={p.id === 'modules' ? moduleBadge : undefined} />}
          />
        )}
      </SidebarContent>
      <SidebarFooter className="border-t p-3">
        <UserMenu />
      </SidebarFooter>
    </Sidebar>
  )
}

export function AppShell() {
  const { pathname } = useLocation()
  return (
    <SidebarProvider>
      <CloseMobileOnNavigate />
      <AppSidebar />
      <SidebarInset className="min-w-0">
        <HistoryAlert />
        <AuditAlert />
        <SignInAlert />
        <FreshSignInAlert />
        <header className="sticky top-0 z-30 flex h-14 items-center gap-2 border-b bg-background/80 px-4 backdrop-blur">
          <OpenSidebarButton />
          <div className="flex min-w-0 flex-1 items-center">
            <GlobalSearch />
          </div>
          <ThemeToggle />
        </header>
        <div className="mx-auto w-full max-w-[1400px] flex-1 p-4 sm:p-8">
          <div key={pathname.startsWith('/admin/signin') ? '/admin/signin' : pathname} className="rb-page">
            <ErrorBoundary>
              <Suspense fallback={<PageFallback />}>
                <Outlet />
              </Suspense>
            </ErrorBoundary>
          </div>
        </div>
      </SidebarInset>
    </SidebarProvider>
  )
}
