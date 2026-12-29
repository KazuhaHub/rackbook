import { Link } from 'react-router'
import { ExternalLink, Pencil, Plus } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Values } from '@/components/DataTable'
import { t } from '@/i18n'
import type { TypeDef } from '@/lib/typedef'
import type { TypeDetail } from '@/lib/typesApi'
import { useMeta } from '@/providers/meta'
import { backrefTitle, collectionTitle, refBackrefTitle } from '@/lib/labels'

export function RelationsTab({
  draft,
  incoming,
  onEdit,
  onAddRef,
}: {
  draft: TypeDef
  incoming: TypeDetail['incoming']
  onEdit: (name: string) => void
  onAddRef: () => void
}) {
  const { byName } = useMeta()
  const refs = draft.fields.filter((f) => f.ref)
  return (
    <div className="space-y-5">
      <Card>
        <CardHeader>
          <CardTitle>{t.types.relations.outgoing}</CardTitle>
          <CardDescription>{t.types.relations.outgoingHint}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {refs.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t.types.relations.noOutgoing}</p>
          ) : (
            <ul className="divide-y rounded-lg border">
              {refs.map((f) => {
                const route = `${draft.name}.${f.name} → ${f.ref!.to}.${f.ref!.toField}`
                const back = refBackrefTitle(f.ref!)
                const full = back ? `${route} · ${t.types.relations.backTitle}${t.common.colon}${back}` : route
                return (
                  <li key={f.name} className="flex h-11 items-center gap-3 px-3 text-sm whitespace-nowrap" title={full}>
                    <span className="min-w-0 flex-1 truncate font-mono text-[0.8125rem]" title={full}>
                      {route}
                    </span>
                    <Badge variant="secondary" className="shrink-0">
                      {f.ref!.many ? t.types.relations.many : t.types.relations.single}
                    </Badge>
                    {!!f.ref!.allow?.length && (
                      <span className="hidden shrink-0 sm:flex">
                        <Values
                          label={t.types.relations.allow}
                          budget={12}
                          items={f.ref!.allow.map((a) => ({
                            text: a,
                            node: (
                              <Badge variant="outline" className="max-w-full font-mono" title={t.types.relations.allow}>
                                {a}
                              </Badge>
                            ),
                          }))}
                        />
                      </span>
                    )}
                    <Button className="shrink-0" variant="ghost" size="icon-sm" aria-label={`${t.types.fields.edit}${t.common.colon}${f.name}`} onClick={() => onEdit(f.name)}>
                      <Pencil />
                    </Button>
                  </li>
                )
              })}
            </ul>
          )}
          <Button variant="outline" onClick={onAddRef}>
            <Plus /> {t.types.relations.addRef}
          </Button>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t.types.relations.incoming}</CardTitle>
          <CardDescription>{t.types.relations.incomingHint}</CardDescription>
        </CardHeader>
        <CardContent>
          {incoming.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t.types.relations.noIncoming}</p>
          ) : (
            <ul className="divide-y rounded-lg border">
              {incoming.map((b) => {
                const route = `${b.collection}.${b.field} → ${draft.name}`
                const back = backrefTitle(b)
                const full = back ? `${route} · ${back}` : route
                const col = byName.get(b.collection)
                const open = col ? `${t.types.relations.open} ${collectionTitle(col)}` : ''
                return (
                  <li key={`${b.collection}.${b.field}`} className="flex h-11 items-center gap-3 px-3 text-sm whitespace-nowrap">
                    <span className="min-w-0 flex-1 truncate" title={full}>
                      <span className="font-mono text-[0.8125rem]">{route}</span>
                      {/* a phone has no room for it: the linked type's field shows it */}
                      {back && <span className="ml-3 hidden text-xs text-muted-foreground sm:inline">{back}</span>}
                    </span>
                    {col && (
                      <Link to={`/types/${encodeURIComponent(b.collection)}`} aria-label={open} title={open} className="shrink-0 p-1 text-xs text-brand hover:underline">
                        <ExternalLink aria-hidden className="size-4 sm:hidden" />
                        <span className="hidden max-w-48 truncate sm:block">{open}</span>
                      </Link>
                    )}
                  </li>
                )
              })}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
