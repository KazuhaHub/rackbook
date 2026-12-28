import { KeyRound } from 'lucide-react'
import { Link } from 'react-router'
import { t } from '@/i18n'
import { ApiError, errorMessage } from '@/lib/api'
import { currentPage, freshUrl, renewNeed, renewsInPlace } from '@/lib/freshSignIn'

const box = 'space-y-1 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm break-words'
const link = 'inline-block underline underline-offset-2'

/** Why an action failed, next to its button; a sign-in that is too old gets the way to renew it. again: the label of that button. */
export function ActionError({ error, again, text = errorMessage }: { error: unknown; again: string; text?: (e: unknown) => string }) {
  if (!error) return null
  const e = error instanceof ApiError && error.statusCode === 403 ? error : null
  // before text(), which words any other 403 as a missing permission
  if (e?.code === 'fresh_signin_unavailable') {
    return (
      <div role="alert" className={box}>
        <p>{errorMessage(e)}</p>
        {e.body?.reason === 'no_second_factor' && (
          <Link to="/account" target="_blank" rel="noopener noreferrer" className={link}>
            {t.errors.freshAddFactor}
          </Link>
        )}
      </div>
    )
  }
  const need = e && (e.code === 'fresh_signin_required' || e.code === 'reauth_required') ? renewNeed(e.body) : null
  if (!need) {
    const refused = e?.code === 'fresh_signin_required' || e?.code === 'reauth_required'
    return (
      <p role="alert" className="rounded-md bg-destructive/10 px-3 py-2 text-sm break-words text-destructive">
        {refused ? errorMessage(e) : text(error)}
      </p>
    )
  }
  return (
    <div role="alert" className={box}>
      <p className="flex items-center gap-1.5 font-medium">
        <KeyRound className="size-4 shrink-0" /> {t.errors.freshBanner.title}
      </p>
      {renewsInPlace(need) ? (
        <p className="text-muted-foreground">{t.errors.renew.passkey(again)}</p>
      ) : (
        <>
          <p className="text-muted-foreground">{t.errors.renew.body(t.infra.edit.reauth.how[need.method], again)}</p>
          <a className={link} href={freshUrl(need, currentPage())} target="_blank" rel="noopener noreferrer">
            {t.errors.freshBanner.open}
          </a>
        </>
      )}
    </div>
  )
}
