import { Link } from 'react-router'
import { Plus, ShieldAlert } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { CollectionIcon } from '@/components/CollectionIcon'
import { EmptyState, PageHeader } from '@/components/common'
import { DataTable, Td, Th, Thead } from '@/components/DataTable'
import { rowClass, useRowNav } from '@/hooks/use-row-nav'
import { t } from '@/i18n'
import { errorMessage } from '@/lib/api'
import { useTypeList } from '@/lib/typesApi'
import { useMeta } from '@/providers/meta'
import { collectionGroup, collectionTitle } from '@/lib/labels'
import { cn } from '@/lib/utils'

export default function Types() {
  const { meta } = useMeta()
  const admin = !!meta.user?.canAdmin
  const q = useTypeList(admin)
  const rowNav = useRowNav()
  if (!admin) {
    return <EmptyState icon={<ShieldAlert />} title={t.types.adminOnly} />
  }
  return (
    <div>
      <PageHeader
        title={t.types.title}
        description={t.types.subtitle}
        actions={
          !meta.readOnly && (
            <Button render={<Link to="/types/-/new" />}>
              <Plus /> {t.types.create}
            </Button>
          )
        }
      />
      {q.isPending ? (
        <Skeleton className="h-64 w-full" />
      ) : q.isError ? (
        <EmptyState title={t.errors.generic} body={errorMessage(q.error)} />
      ) : q.data.types.length === 0 ? (
        <EmptyState title={t.types.noTypes} />
      ) : (
        <DataTable label={t.types.title}>
          <Thead>
            <Th>{t.types.basic.title}</Th>
            <Th from="2xl" className="w-36">
              {t.types.columns.group}
            </Th>
            <Th className="w-20">{t.types.columns.records}</Th>
            <Th from="2xl" className="w-20">
              {t.types.tabs.fields}
            </Th>
            <Th from="5xl" className="w-56">
              {t.types.columns.file}
            </Th>
            <Th from="5xl" className="w-56">
              {t.types.columns.schema}
            </Th>
          </Thead>
          <tbody>
            {q.data.types.map((ty, i) => {
              const href = `/types/${encodeURIComponent(ty.name)}`
              const title = collectionTitle(ty)
              return (
                <tr key={ty.name} style={{ '--i': i } as React.CSSProperties} className={cn(rowClass, 'rb-row-in')} {...rowNav(href, i === 0)}>
                  <Td plain>
                    <Link to={href} title={`${title} ${ty.name}`} className="flex min-w-0 items-center gap-2.5 font-medium hover:underline">
                      <CollectionIcon col={ty} className="size-4 shrink-0 text-muted-foreground" />
                      <span className="min-w-0 truncate">
                        {title}
                        <span className="ml-2 font-mono text-xs font-normal text-muted-foreground">{ty.name}</span>
                      </span>
                      {ty.problems > 0 && (
                        <Badge variant="destructive" className="shrink-0">
                          {t.check.problems(ty.problems)}
                        </Badge>
                      )}
                    </Link>
                  </Td>
                  <Td from="2xl" className="text-muted-foreground">
                    {collectionGroup(ty) || t.types.ungrouped}
                  </Td>
                  <Td className="tabular-nums">{ty.count}</Td>
                  <Td from="2xl" className="tabular-nums">
                    {ty.fields}
                  </Td>
                  <Td from="5xl" title={ty.path ? `${ty.file} :${ty.path}` : ty.file} className="font-mono text-xs text-muted-foreground">
                    {ty.file}
                    {ty.path && <span className="text-foreground"> :{ty.path}</span>}
                  </Td>
                  <Td from="5xl" className="font-mono text-xs text-muted-foreground">
                    {ty.schemaFile}
                  </Td>
                </tr>
              )
            })}
          </tbody>
        </DataTable>
      )}
    </div>
  )
}
