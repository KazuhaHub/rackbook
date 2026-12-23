import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router'
import { CircleAlert, ExternalLink, GitPullRequest, Info, RotateCcw, TriangleAlert } from 'lucide-react'
import { toast } from 'sonner'
import { ActionError } from '@/components/ActionError'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Label } from '@/components/ui/label'
import { NativeSelect } from '@/components/ui/native-select'
import { Skeleton } from '@/components/ui/skeleton'
import { failureText, RolesPreviewBody } from '@/components/users/RolesPreview'
import { roleLabel } from '@/components/layout/UserMenu'
import { t } from '@/i18n'
import { ApiError } from '@/lib/api'
import { useUsers, type ManagedUser } from '@/lib/auth'
import { previewRoles, rolesKey, saveRoles, useRoles, viewDraft } from '@/lib/rolesApi'
import { ownEntry, ROLE_LISTS, roleOutcome, roleRank, withPersonRole, type Draft, type RoleName } from '@/lib/rolesDraft'

const isConflict = (e: unknown) => e instanceof ApiError && e.code === 'conflict'

/** One person's own entry in auth.roles, changed from the list of people: the choice, what it gives them, the diff, save. */
export function ChangeRoleDialog({ user, onClose }: { user: ManagedUser | null; onClose: () => void }) {
  return user ? <ChangeRole key={user.id} user={user} onClose={onClose} /> : null
}

function ChangeRole({ user, onClose }: { user: ManagedUser; onClose: () => void }) {
  const C = t.auth.changeRole
  const R = t.auth.rolesEditor
  const qc = useQueryClient()
  const roles = useRoles(true)
  const view = roles.data
  const people = useUsers()
  // the person's role and the lists are compared: not while either is on its way or an old one
  const settled = !people.isFetching && !people.isError && !roles.isFetching && !roles.isError
  const [picked, setPicked] = useState<RoleName | null>()

  const locked = !view || view.readOnly || !view.loads || !view.explicit
  const base = view && viewDraft(view)
  const own = base && ownEntry(base, user.id).role
  // only a choice other than their entry: a duplicate entry must not look like an edit on open
  const changed = picked !== undefined && picked !== own
  const next: Draft | undefined = base && changed ? withPersonRole(base, user.id, picked) : base
  const preview = useQuery({
    queryKey: ['rb', 'role-change', view?.version, user.id, picked],
    queryFn: () => previewRoles(view!.version, next!),
    enabled: changed && !locked,
    retry: false,
  })
  const p = changed && !locked ? preview.data : undefined
  const save = useMutation({
    mutationFn: () => saveRoles(view!.version, next!, ''),
    onSuccess: async (r) => {
      if (r.pullRequest) return // nothing changes until it is merged
      toast.success(r.changed ? R.saved : R.noChanges)
      // closed first: between the two refetches the dialog would compare new lists with the old role
      onClose()
      await Promise.all([qc.invalidateQueries({ queryKey: rolesKey }), qc.invalidateQueries({ queryKey: ['rb', 'users'] })])
    },
  })
  const opened = save.data?.pullRequest ? save.data : undefined
  const conflict = isConflict(preview.error) || isConflict(save.error)
  const error = save.error ?? (changed ? preview.error : null)
  const canSave = !!p?.changed && !p.refusal && settled && !save.isPending && !conflict

  const reload = () => {
    save.reset()
    void qc.invalidateQueries({ queryKey: rolesKey })
    void qc.invalidateQueries({ queryKey: ['rb', 'users'] })
  }

  const choice = changed ? picked : (own ?? null)
  const o = base && view && settled ? roleOutcome(base, view.editors, user, choice) : undefined
  const auditorFloor = !!o && !!user.auditor && o.role === 'viewer' && choice !== 'viewer' && !o.wider && !o.outside
  // --editors is not in the view: a role going below editor may not get there
  const flagMayGive = !!o && changed && roleRank(o.role) < roleRank('editor') && roleRank(user.role) >= roleRank('editor')
  const adminChange = own === 'admin' || choice === 'admin'
  const action = p?.pullRequest || view?.writeMode === 'pr' ? R.saveAsPR : R.save

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent showCloseButton={false} className="flex max-h-[calc(100dvh-2rem)] flex-col sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="break-all">{C.title(user.id)}</DialogTitle>
          <DialogDescription render={<div />} className="flex flex-wrap items-center gap-1.5">
            {user.name && <span>{user.name}</span>}
            <Badge variant={user.role === 'admin' ? 'default' : user.role === 'none' ? 'destructive' : 'secondary'}>{roleLabel(user.role)}</Badge>
          </DialogDescription>
        </DialogHeader>
        <div className="min-h-0 flex-1 space-y-3 overflow-y-auto">
          {opened ? (
            <Alert>
              <GitPullRequest />
              <AlertTitle>{R.savedPR}</AlertTitle>
              <AlertDescription>
                {R.prNote}
                {opened.pullRequestUrl && (
                  <div className="mt-2">
                    <Button size="sm" variant="outline" render={<a href={opened.pullRequestUrl} target="_blank" rel="noreferrer noopener" />}>
                      <ExternalLink /> {R.openPR}
                    </Button>
                  </div>
                )}
              </AlertDescription>
            </Alert>
          ) : roles.isPending ? (
            <Skeleton className="h-24 w-full" />
          ) : roles.isError ? (
            <LoadFailed error={roles.error} busy={roles.isFetching} onReload={reload} />
          ) : !view!.loads ? (
            <Alert variant="destructive">
              <CircleAlert />
              <AlertTitle>{R.degradedTitle}</AlertTitle>
              <AlertDescription>
                {R.degradedBody}
                {view!.problem && <code className="mt-1 block font-mono text-xs break-all">{view!.problem}</code>}
              </AlertDescription>
            </Alert>
          ) : !view!.explicit ? (
            <Alert>
              <Info />
              <AlertTitle>{R.noBlockTitle}</AlertTitle>
              <AlertDescription>{R.noBlockBody}</AlertDescription>
            </Alert>
          ) : view!.readOnly ? (
            <Alert>
              <Info />
              <AlertDescription>{R.readOnly}</AlertDescription>
            </Alert>
          ) : (
            <>
              <div className="space-y-1.5">
                <Label htmlFor="cr-role">{t.auth.users.role}</Label>
                <NativeSelect id="cr-role" value={choice ?? ''} disabled={save.isPending} onChange={(e) => (save.reset(), setPicked((e.target.value || null) as RoleName | null))}>
                  {ROLE_LISTS.map((r) => (
                    <option key={r} value={r}>
                      {roleLabel(r)}
                    </option>
                  ))}
                  <option value="">{C.noEntry}</option>
                </NativeSelect>
              </div>
              {o && (
                <div className="space-y-1 text-sm" role="status">
                  {changed && (
                    <p className="font-medium">
                      {o.role === 'none'
                        ? o.maybeClaims
                          ? C.mayHaveNone
                          : C.willHaveNone
                        : (o.maybeClaims ? C.willBeAtLeast : C.willBe)(roleLabel(o.role))}
                    </p>
                  )}
                  <div className="space-y-1 text-amber-700 dark:text-amber-400">
                    {o.wider && o.wider.role === o.role && (
                      <Note>
                        {o.wider.legacy ? (
                          C.legacy(o.wider.value, roleLabel(o.wider.role))
                        ) : (
                          <>
                            {C.wider(roleLabel(o.wider.role), o.wider.value, R.lists[o.wider.role])}{' '}
                            <Link to="/admin/users/roles" className="underline underline-offset-2">
                              {R.tabRoles}
                            </Link>
                          </>
                        )}
                      </Note>
                    )}
                    {auditorFloor && <Note>{C.auditorFloor(roleLabel(o.role))}</Note>}
                    {o.outside && o.role !== (choice ?? 'none') && <Note>{C.outside(roleLabel(user.role))}</Note>}
                    {o.maybeClaims && <Note>{C.maybeClaims}</Note>}
                    {flagMayGive && !o.outside && <Note>{C.flagMayGive(roleLabel('editor'))}</Note>}
                  </div>
                </div>
              )}
              {view!.infraOneList && adminChange && (
                <p className="flex items-start gap-1.5 text-xs text-muted-foreground">
                  <Info className="mt-px size-3.5 shrink-0" /> {R.infraNoteOneList}
                </p>
              )}
              {!changed ? (
                <p className="text-sm text-muted-foreground">{R.noChanges}</p>
              ) : preview.isFetching && !p ? (
                <p role="status" className="text-sm text-muted-foreground">
                  {R.previewing}
                </p>
              ) : (
                p && (
                  <div className="space-y-4">
                    <RolesPreviewBody p={p} />
                  </div>
                )
              )}
            </>
          )}
        </div>
        {/* outside the scrolling body: next to Save, never below the diff */}
        {!opened && !locked && (
          <>
            {conflict ? (
              <Alert variant="destructive">
                <CircleAlert />
                <AlertDescription>
                  {C.conflict}
                  <div className="mt-2">
                    <Button size="sm" variant="outline" onClick={reload}>
                      <RotateCcw /> {R.reload}
                    </Button>
                  </div>
                </AlertDescription>
              </Alert>
            ) : (
              <>
                {people.isError && !roles.isError && <LoadFailed error={people.error} busy={people.isFetching} onReload={reload} />}
                <ActionError error={error} again={action} text={failureText} />
                {changed && !save.error && preview.error && (
                  <Button size="sm" variant="outline" className="self-start" disabled={preview.isFetching} onClick={() => void preview.refetch()}>
                    <RotateCcw /> {C.retry}
                  </Button>
                )}
              </>
            )}
          </>
        )}
        <DialogFooter className="shrink-0">
          <Button variant="outline" disabled={save.isPending} onClick={onClose}>
            {opened || locked ? t.errors.freshBanner.close : t.auth.users.cancel}
          </Button>
          {!opened && !locked && (
            <Button disabled={!canSave} onClick={() => save.mutate()}>
              {save.isPending ? R.saving : action}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** The people or the role lists did not load: nothing can be compared or saved until they do. */
function LoadFailed({ error, busy, onReload }: { error: unknown; busy: boolean; onReload: () => void }) {
  return (
    <Alert variant="destructive">
      <CircleAlert />
      <AlertDescription>
        {failureText(error)}
        <div className="mt-2">
          <Button size="sm" variant="outline" disabled={busy} onClick={onReload}>
            <RotateCcw /> {t.auth.rolesEditor.reload}
          </Button>
        </div>
      </AlertDescription>
    </Alert>
  )
}

function Note({ children }: { children: React.ReactNode }) {
  return (
    <p className="flex items-start gap-1.5">
      <TriangleAlert className="mt-0.5 size-3.5 shrink-0" />
      <span className="min-w-0 break-words">{children}</span>
    </p>
  )
}
