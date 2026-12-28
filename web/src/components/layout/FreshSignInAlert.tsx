import { useEffect, useState } from 'react'
import { useLocation } from 'react-router'
import { KeyRound } from 'lucide-react'
import { t } from '@/i18n'
import { currentPage, freshUrl, onFreshNeeded, type FreshNeed } from '@/lib/freshSignIn'

/**
 * Shown when a change was refused for want of a fresh sign-in (single sign-on or a local account). Going to the sign-in page in this
 * tab would throw away what was typed in an editor, so it opens in a new one; the person then comes back here and repeats the change.
 */
export function FreshSignInAlert() {
  const [need, setNeed] = useState<FreshNeed | null>(null)
  useEffect(() => onFreshNeeded(setNeed), [])
  useLocation() // the link names the page to come back to, so it follows navigation
  if (!need) return null
  return (
    <div role="alert" className="flex flex-wrap items-center gap-x-3 gap-y-1 bg-amber-500/15 px-4 py-2 text-sm">
      <KeyRound className="size-4 shrink-0" />
      <span className="min-w-0 font-medium break-words">{t.errors.freshBanner.title}</span>
      <span className="min-w-0 text-muted-foreground break-words">{t.errors.freshBanner.body(t.infra.edit.reauth.how[need.method])}</span>
      <a className="ml-auto text-xs underline underline-offset-2" href={freshUrl(need, currentPage())} target="_blank" rel="noopener noreferrer">
        {t.errors.freshBanner.open}
      </a>
      <button type="button" className="text-xs underline underline-offset-2" onClick={() => setNeed(null)}>
        {t.errors.freshBanner.close}
      </button>
    </div>
  )
}
