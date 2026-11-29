import { Link, useLocation } from 'react-router'
import { TriangleAlert } from 'lucide-react'
import { t } from '@/i18n'
import { useSignInBanners } from '@/lib/signinApi'
import { useMeta } from '@/providers/meta'

/**
 * A banner for administrators while something about sign-in needs them: a settings_problem, the outage of the CAPTCHA provider,
 * or an audit log that cannot be written. It asks quietly (nothing is shown if the question fails) and links to the page.
 */
export function SignInAlert() {
  const { meta } = useMeta()
  const { pathname } = useLocation()
  const admin = !!meta.user?.canAdmin
  const q = useSignInBanners(admin)
  const banners = q.data?.banners ?? []
  if (!admin || banners.length === 0 || pathname.startsWith('/admin/signin')) return null
  const first = t.signin.banners[banners[0].code as keyof typeof t.signin.banners]
  return (
    <div role="alert" className="flex flex-wrap items-center gap-x-3 gap-y-1 bg-destructive px-4 py-2 text-sm text-white">
      <TriangleAlert className="size-4 shrink-0" />
      <span className="min-w-0 font-medium break-words">{first?.title ?? t.signin.title}</span>
      <Link to="/admin/signin" className="ml-auto text-xs underline underline-offset-2">
        {t.signin.layoutBanner.view}
      </Link>
    </div>
  )
}
