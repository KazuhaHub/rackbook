import { Fragment, useState, type ReactNode } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { PlugZap, ShieldAlert, Trash2 } from 'lucide-react'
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
import { Skeleton } from '@/components/ui/skeleton'
import { EmptyState } from '@/components/common'
import { DataTable, DetailsTd, DetailsTh, Facts, PanelRow, ROW, rowToggle, Td, Th, Thead, useOpenRows } from '@/components/DataTable'
import { t } from '@/i18n'
import { formatDateTime } from '@/i18n/format'
import { errorMessage } from '@/lib/api'
import { grantsKey, revokeGrant, useGrants, type Grant, type GrantScope } from '@/lib/grants'
import { relativeTime } from '@/lib/ledger'
import { cn } from '@/lib/utils'

/** The MCP clients a person authorized (account page) or everyone did (admin page), with a revoke button. */
export function GrantsList({ scope }: { scope: GrantScope }) {
  const G = t.oauth.grants
  const q = useGrants(scope)
  const qc = useQueryClient()
  const [revoking, setRevoking] = useState<Grant | null>(null)
  const revoke = useMutation({
    mutationFn: (id: string) => revokeGrant(scope, id),
    onSuccess: () => {
      toast.success(G.revoked)
      setRevoking(null)
      void qc.invalidateQueries({ queryKey: grantsKey(scope) })
    },
    onError: (e) => {
      setRevoking(null)
      toast.error(errorMessage(e))
    },
  })
  const rows = useOpenRows()
  const admin = scope === 'admin'
  const grants = q.data ?? []

  return (
    <>
      {q.isPending ? (
        <Skeleton className="h-16 w-full" />
      ) : q.isError ? (
        <EmptyState icon={<ShieldAlert className="size-8" />} title={t.errors.generic} body={errorMessage(q.error)} />
      ) : grants.length === 0 ? (
        <p className="rounded-lg border border-dashed px-4 py-6 text-center text-sm text-muted-foreground">{G.empty}</p>
      ) : (
        <DataTable label={admin ? G.adminTitle : G.title} boxClassName="rounded-lg shadow-none">
          <Thead>
            <Th>{G.client}</Th>
            {admin && (
              <Th from="2xl" className="w-48">
                {G.user}
              </Th>
            )}
            <Th from="lg" className="w-36">
              {G.scopes}
            </Th>
            <Th from="2xl" className="w-36">
              {G.lastUsed}
            </Th>
            <DetailsTh />
          </Thead>
          <tbody>
            {grants.map((g, i) => {
              const open = rows.isOpen(g.id)
              const panel = `grant-${scope}-${i}`
              const access = g.canWrite ? G.readWrite : G.readOnly
              return (
                <Fragment key={g.id}>
                  <tr className={cn(ROW, 'cursor-pointer hover:bg-muted/50')} {...rowToggle(() => rows.toggle(g.id))}>
                    <Td plain>
                      <PlugZap aria-hidden className="size-4 shrink-0 text-muted-foreground" />
                      <span className="min-w-0 truncate font-medium" title={g.clientName}>
                        {g.clientName}
                      </span>
                    </Td>
                    {admin && (
                      <Td from="2xl" title={g.user}>
                        {g.user}
                      </Td>
                    )}
                    <Td from="lg" title={access}>
                      <Badge variant="secondary">{access}</Badge>
                    </Td>
                    <Td from="2xl" title={formatDateTime(g.lastUsed)}>
                      {relativeTime(g.lastUsed)}
                    </Td>
                    <DetailsTd open={open} panel={panel} name={g.clientName} onToggle={() => rows.toggle(g.id)} />
                  </tr>
                  <PanelRow id={panel} open={open} colSpan={admin ? 5 : 4}>
                    <Facts
                      items={[
                        [G.client, <span className="break-all">{g.clientName}</span>],
                        ...(admin ? [[G.user, <span className="break-all">{g.user}</span>] as [string, ReactNode]] : []),
                        [G.scopes, access],
                        [G.created, `${relativeTime(g.created)} · ${formatDateTime(g.created)}`],
                        [G.lastUsed, `${relativeTime(g.lastUsed)} · ${formatDateTime(g.lastUsed)}`],
                      ]}
                    />
                    <Button variant="outline" size="sm" aria-label={`${G.revoke}${t.common.colon}${g.clientName}`} onClick={() => setRevoking(g)}>
                      <Trash2 /> {G.revoke}
                    </Button>
                  </PanelRow>
                </Fragment>
              )
            })}
          </tbody>
        </DataTable>
      )}
      <AlertDialog open={revoking !== null} onOpenChange={(o) => !o && setRevoking(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{G.revokeTitle(revoking?.clientName ?? '')}</AlertDialogTitle>
            <AlertDialogDescription>{G.revokeBody}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{G.cancel}</AlertDialogCancel>
            <Button variant="destructive" disabled={revoke.isPending} onClick={() => revoking && revoke.mutate(revoking.id)}>
              {revoke.isPending ? G.revoking : G.revoke}
            </Button>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  )
}
