import { Info } from 'lucide-react'
import { Link } from 'react-router'
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover'
import { t } from '@/i18n'
import { cn } from '@/lib/utils'

/** The whole name of a host that a row may cut off, by click, touch or keyboard, without leaving the page. */
export function HostPeek({ name, groups = [], className }: { name: string; groups?: string[]; className?: string }) {
  return (
    <Popover>
      <PopoverTrigger
        aria-label={`${t.table.details}${t.common.colon}${name}`}
        className={cn('grid size-6 shrink-0 cursor-pointer place-items-center rounded-md text-muted-foreground hover:bg-muted focus-visible:outline-2 focus-visible:outline-ring', className)}
      >
        <Info aria-hidden className="size-3.5" />
      </PopoverTrigger>
      <PopoverContent className="whitespace-normal">
        <Link to={`/infra/hosts/${encodeURIComponent(name)}`} className="font-mono text-xs break-all underline underline-offset-4">
          {name}
        </Link>
        {groups.length > 0 && <p className="text-xs break-words text-muted-foreground">{groups.join(t.common.listSep)}</p>}
      </PopoverContent>
    </Popover>
  )
}
