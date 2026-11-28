import { useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { t } from '@/i18n'
import { loadWidgetScript, mockWidgets, widgetApi, type Challenge } from '@/lib/captcha'

type Props = {
  challenge: Challenge
  /** what the person typed (image) or the token the widget gave (the others); empty = not solved */
  value: string
  onChange: (v: string) => void
  disabled?: boolean
}

/**
 * The CAPTCHA of one attempt. The image provider shows the picture the server drew and a box for the answer; the others
 * load the provider's widget, which hands over a token when it is solved. A widget is made again for every attempt (a
 * challenge is used once), so the parent gives each attempt its own key.
 */
export function Captcha({ challenge, value, onChange, disabled }: Props) {
  const C = t.auth.local.captcha
  if (challenge.provider === 'image') {
    return (
      <div className="space-y-2">
        <Label htmlFor="ls-captcha">{C.imageLabel}</Label>
        <img src={challenge.image} alt={C.imageAlt} width={240} height={80} className="h-20 w-60 max-w-full rounded-md border bg-white" />
        <Input
          id="ls-captcha"
          value={value}
          onChange={(e) => onChange(e.target.value.replace(/\s/g, '').slice(0, 12))}
          autoComplete="off"
          autoCapitalize="none"
          autoCorrect="off"
          spellCheck={false}
          inputMode="numeric"
          disabled={disabled}
          className="tracking-widest tabular-nums"
        />
      </div>
    )
  }
  return <Widget challenge={challenge} onChange={onChange} solved={!!value} />
}

function Widget({ challenge, onChange, solved }: { challenge: Exclude<Challenge, { provider: 'image' }>; onChange: (v: string) => void; solved: boolean }) {
  const C = t.auth.local.captcha
  const box = useRef<HTMLDivElement>(null)
  const [state, setState] = useState<'loading' | 'ready' | 'failed'>(mockWidgets ? 'ready' : 'loading')
  const [tries, setTries] = useState(0)
  const cb = useRef(onChange)
  useEffect(() => {
    cb.current = onChange
  }, [onChange])

  useEffect(() => {
    if (mockWidgets) return
    let id: string | number | undefined
    let gone = false
    loadWidgetScript(challenge.provider)
      .then(() => {
        const api = widgetApi(challenge.provider)
        if (gone || !box.current || !api) {
          if (!gone) setState('failed')
          return
        }
        const draw = () => {
          if (gone || !box.current) return
          const opts: Record<string, unknown> = {
            sitekey: challenge.site_key,
            callback: (token: string) => cb.current(token),
            'expired-callback': () => cb.current(''),
            'error-callback': () => cb.current(''),
          }
          if (challenge.provider === 'turnstile') {
            opts.action = challenge.action
            opts.cData = challenge.cdata
            opts.theme = 'auto'
          }
          id = api.render(box.current, opts)
          setState('ready')
        }
        if (challenge.provider === 'recaptcha' && api.ready) api.ready(draw)
        else draw()
      })
      .catch(() => {
        if (!gone) setState('failed')
      })
    return () => {
      gone = true
      try {
        if (id !== undefined) widgetApi(challenge.provider)?.remove?.(id)
      } catch {
        // the widget is already gone
      }
    }
  }, [challenge, tries])

  if (mockWidgets) {
    // development only: a stand-in for the provider's widget, which the mock cannot reach
    return (
      <div className="space-y-2 rounded-md border border-dashed p-3 text-sm" data-mock-widget={challenge.provider}>
        <p className="text-muted-foreground">{C.mock(challenge.provider)}</p>
        <Button type="button" variant={solved ? 'secondary' : 'outline'} onClick={() => onChange(solved ? '' : 'mock-token')} aria-pressed={solved}>
          {solved ? C.mockSolved : C.mockSolve}
        </Button>
      </div>
    )
  }
  return (
    <div className="space-y-2">
      <p className="text-sm font-medium">{C.title}</p>
      <div ref={box} />
      {state === 'loading' && <p className="text-xs text-muted-foreground">{C.loading}</p>}
      {state === 'failed' && (
        <div className="space-y-2 rounded-md bg-destructive/10 px-3 py-2 text-sm text-destructive" role="alert">
          <p>{C.scriptFailed}</p>
          <Button type="button" variant="outline" size="sm" onClick={() => {
              setState('loading')
              setTries((n) => n + 1)
            }}>
            {C.retry}
          </Button>
        </div>
      )}
    </div>
  )
}
