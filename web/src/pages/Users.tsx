import { Fragment, useState, type ReactNode } from 'react'
import { useLocation, useNavigate } from 'react-router'
import { useQueryClient } from '@tanstack/react-query'
import { CircleAlert, KeyRound, Search, Trash2, Users as UsersIcon } from 'lucide-react'
import { toast } from 'sonner'
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Tabs, TabsContent, TabsIndicator, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { EmptyState, PageHeader } from '@/components/common'
import { DataTable, DetailsTd, DetailsTh, Facts, PanelRow, ROW, rowToggle, Td, Th, Thead, useOpenRows } from '@/components/DataTable'
import { ChangeRoleDialog } from '@/components/users/ChangeRoleDialog'
import { LocalUsers } from '@/components/users/LocalUsers'
import { RolesEditor } from '@/components/users/RolesEditor'
import { roleLabel } from '@/components/layout/UserMenu'
import { t } from '@/i18n'
import { apiFetch, errorMessage } from '@/lib/api'
import { useUsers, type ManagedUser, type Passkey } from '@/lib/auth'
import { manyHosts } from '@/lib/hostFilter'
import { formatDateTime } from '@/i18n/format'
import { relativeTime } from '@/lib/ledger'
import { canName, filterPeople, ROLE_LISTS } from '@/lib/rolesDraft'
import { cn } from '@/lib/utils'
import { useMeta } from '@/providers/meta'

/** Users: who has signed in (everyone with a role), and Roles, where an administrator edits the role lists. */
export default function Users() {
  const U = t.auth.users
  const { meta } = useMeta()
  const { pathname } = useLocation()
  const navigate = useNavigate()
  const admin = !!meta.user?.canAdmin
  const tab = admin && /\/roles\/?$/.test(pathname) ? 'roles' : admin && /\/local\/?$/.test(pathname) ? 'local' : 'people'
  const header = (
    <PageHeader icon={<UsersIcon />} title={U.title} description={tab === 'roles' ? t.auth.rolesEditor.description : undefined} />
  )
  if (!admin) {
    return (
      <div>
        {header}
        <People />
      </div>
    )
  }
  return (
    <div>
      {header}
      <Tabs value={tab} onValueChange={(v) => navigate(v === 'roles' ? '/admin/users/roles' : v === 'local' ? '/admin/users/local' : '/admin/users')}>
        <TabsList>
          <TabsIndicator />
          <TabsTrigger value="people">{t.auth.rolesEditor.tabPeople}</TabsTrigger>
          <TabsTrigger value="local">{t.accounts.users.tab}</TabsTrigger>
          <TabsTrigger value="roles">{t.auth.rolesEditor.tabRoles}</TabsTrigger>
        </TabsList>
        <TabsContent value="people">
          <People />
        </TabsContent>
        <TabsContent value="local">
          <LocalUsers />
        </TabsContent>
        <TabsContent value="roles">
          <RolesEditor />
        </TabsContent>
      </Tabs>
    </div>
  )
}

function People() {
  const U = t.auth.users
  const q = useUsers()
  const qc = useQueryClient()
  const { meta } = useMeta()
  const [changing, setChanging] = useState<string | null>(null)
  const [text, setText] = useState('')
  const [role, setRole] = useState('')
  const [removing, setRemoving] = useState<{ user: ManagedUser; key: Passkey } | null>(null)
  const rows = useOpenRows()

  const remove = async () => {
    if (!removing) return
    try {
      await apiFetch(`/admin/passkeys/${encodeURIComponent(removing.key.id)}`, { method: 'DELETE' })
      toast.success(U.deleted)
      setRemoving(null)
      await qc.invalidateQueries({ queryKey: ['rb', 'users'] })
    } catch (e) {
      setRemoving(null)
      toast.error(errorMessage(e))
    }
  }

  const users = q.data?.users ?? []
  const changeRole = (id: string) => {
    void qc.invalidateQueries({ queryKey: ['rb', 'users'] })
    setChanging(id)
  }
  const toolbar = manyHosts(users.length)
  const shown = toolbar ? filterPeople(users, text, role) : users
  const roleFilters = [
    { key: '', label: t.infra.hostFilter.status.all, n: users.length },
    ...[...ROLE_LISTS, 'none' as const].map((r) => ({ key: r, label: roleLabel(r), n: users.filter((u) => u.role === r).length })).filter((r) => r.n > 0 || r.key === role),
  ]
  // under single sign-on nobody has a passkey: the column and its dialog have nothing to show
  const showPasskeys = q.data?.passkeysEnabled === true
  return (
    <div>
      <p className="mb-5 max-w-3xl text-sm text-muted-foreground">{showPasskeys ? U.description : U.descriptionNoPasskeys}</p>
      {q.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : q.isError ? (
        <EmptyState icon={<CircleAlert className="size-8" />} title={t.errors.generic} body={errorMessage(q.error)} />
      ) : users.length === 0 ? (
        <EmptyState icon={<UsersIcon className="size-8" />} title={U.empty} body={U.emptyBody} />
      ) : (
        <>
          {q.data?.passkeyError && (
            <p className="mb-4 rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive">{U.fileError}</p>
          )}
          {toolbar && (
            <div className="mb-3 flex flex-wrap items-center gap-2">
              <div className="relative w-full sm:w-72">
                <Search aria-hidden className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input value={text} onChange={(e) => setText(e.target.value)} aria-label={U.search} placeholder={U.search} autoComplete="off" spellCheck={false} className="h-8 pl-8" />
              </div>
              <div role="group" aria-label={U.role} className="flex flex-wrap gap-1">
                {roleFilters.map((r) => (
                  <Button
                    key={r.key}
                    size="sm"
                    variant={role === r.key ? 'secondary' : 'ghost'}
                    aria-pressed={role === r.key}
                    className={role === r.key ? 'border-primary/50' : ''}
                    onClick={() => setRole(r.key)}
                  >
                    {r.label}
                    <span className="tabular-nums opacity-70">{r.n}</span>
                  </Button>
                ))}
              </div>
            </div>
          )}
          {shown.length === 0 ? (
            <EmptyState title={U.noMatch} />
          ) : (
            <DataTable label={U.title}>
              <Thead>
                <Th>{U.id}</Th>
                <Th from="2xl" className="w-32">
                  {U.name}
                </Th>
                <Th className="w-28 @2xl:w-44">{U.role}</Th>
                <Th from="5xl" className="w-44">
                  {U.method}
                </Th>
                <Th from="2xl" className="w-36">
                  {U.lastSeen}
                </Th>
                <DetailsTh />
              </Thead>
              <tbody>
                {shown.map((u, i) => {
                  const open = rows.isOpen(u.id)
                  const panel = `person-${i}`
                  const method = u.method ? (t.auth.method[u.method] ?? u.method) : '—'
                  const seen = u.seen && u.lastSeen ? u.lastSeen : undefined
                  const last = seen ? relativeTime(seen) : U.notSeen
                  const badge = <Badge variant={u.role === 'admin' ? 'default' : u.role === 'none' ? 'destructive' : 'secondary'}>{roleLabel(u.role)}</Badge>
                  return (
                    <Fragment key={u.id}>
                      <tr
                        style={{ ['--i' as string]: i }}
                        className={cn(ROW, 'rb-row-in cursor-pointer transition-colors duration-150 hover:bg-muted/50')}
                        {...rowToggle(() => rows.toggle(u.id))}
                      >
                        <Td title={u.id} className="font-mono text-[0.8125rem]">
                          {u.id}
                        </Td>
                        <Td from="2xl" className="text-muted-foreground">
                          {u.name || '—'}
                        </Td>
                        <Td plain>
                          {badge}
                          {u.auditor && (
                            <Badge variant="outline" className="min-w-0 shrink @max-2xl:hidden" title={t.auth.auditor.users}>
                              <span className="truncate">{t.auth.auditor.label}</span>
                            </Badge>
                          )}
                        </Td>
                        <Td from="5xl">{method}</Td>
                        <Td from="2xl" className="text-muted-foreground" title={seen ? formatDateTime(seen) : U.notSeen}>
                          {last}
                        </Td>
                        <DetailsTd open={open} panel={panel} name={u.id} onToggle={() => rows.toggle(u.id)} />
                      </tr>
                      <PanelRow id={panel} open={open} colSpan={6}>
                        <Facts
                          items={[
                            [U.id, <span className="font-mono break-all">{u.id}</span>],
                            [U.name, u.name],
                            [
                              U.role,
                              <div className="space-y-1">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  {badge}
                                  {u.auditor && <Badge variant="outline">{t.auth.auditor.label}</Badge>}
                                  {meta.user?.canAdmin && canName(u) && (
                                    <Button variant="outline" size="sm" aria-label={`${t.auth.changeRole.open}${t.common.colon}${u.id}`} onClick={() => changeRole(u.id)}>
                                      {t.auth.changeRole.open}
                                    </Button>
                                  )}
                                </div>
                                {u.auditor && <p className="text-muted-foreground">{t.auth.auditor.users}</p>}
                              </div>,
                            ],
                            [U.method, method],
                            [U.lastSeen, seen ? <span title={formatDateTime(seen)}>{`${last} · ${formatDateTime(seen)}`}</span> : U.notSeen],
                            ...(showPasskeys
                              ? [
                                  [
                                    U.passkeys,
                                    u.passkeys.length === 0 ? (
                                      <span className="text-muted-foreground">{U.none}</span>
                                    ) : (
                                      <ul className="space-y-1">
                                        {u.passkeys.map((k) => (
                                          <li key={k.id} className="flex items-center gap-2">
                                            <KeyRound className="size-3.5 shrink-0 text-muted-foreground" />
                                            <span className="min-w-0 break-words">{k.name}</span>
                                            <Button
                                              variant="ghost"
                                              size="icon-xs"
                                              aria-label={`${U.deleteKey}${t.common.colon}${k.name}`}
                                              title={U.deleteKey}
                                              onClick={() => setRemoving({ user: u, key: k })}
                                            >
                                              <Trash2 />
                                            </Button>
                                          </li>
                                        ))}
                                      </ul>
                                    ),
                                  ] as [string, ReactNode],
                                ]
                              : []),
                          ]}
                        />
                      </PanelRow>
                    </Fragment>
                  )
                })}
              </tbody>
            </DataTable>
          )}
          <p className="mt-3 text-xs text-muted-foreground" role="status">
            {shown.length < users.length ? U.shownOf(shown.length, users.length) : U.count(users.length)}
          </p>
        </>
      )}
      <ChangeRoleDialog user={users.find((u) => u.id === changing) ?? null} onClose={() => setChanging(null)} />
      <AlertDialog open={removing !== null} onOpenChange={(o) => !o && setRemoving(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{U.deleteTitle}</AlertDialogTitle>
            <AlertDialogDescription>{U.deleteBody(removing?.key.name ?? '', removing?.user.id ?? '')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{U.cancel}</AlertDialogCancel>
            <Button variant="destructive" onClick={() => void remove()}>
              {U.deleteConfirm}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
