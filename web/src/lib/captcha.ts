// The CAPTCHA of the sign-in and of opening a link (docs/design-local-accounts.md, 8.5 and 8.7). The server mints an attempt
// (POST /auth/local/attempt) that says whether a CAPTCHA is needed now and, if so, what to show: an image it drew (the
// image provider, which needs nothing from outside) or the parameters of a third-party widget (Turnstile, reCAPTCHA v2,
// hCaptcha). The page sends the attempt back with the solve.
import { postJSON } from '@/lib/localAuth'

export type Challenge =
  | { provider: 'image'; image: string }
  | { provider: 'turnstile'; site_key: string; action: string; cdata: string }
  | { provider: 'recaptcha' | 'hcaptcha'; site_key: string }

export type Attempt = {
  /** the sealed token to send back */
  token: string
  /** the passkey options of the same attempt (a ceremony is always in it) */
  passkey: unknown
  /** set when a CAPTCHA must be solved for this attempt */
  challenge?: Challenge
  /** when it was minted, for the five minutes it lives */
  at: number
}

/** An attempt is good for five minutes; older ones are replaced before they are used. */
export const ATTEMPT_MAX_AGE = 4 * 60 * 1000

export type Kind = 'login' | 'link' | 'reauth' | 'proof'

/**
 * Mints an attempt. The server decides from the network alone whether it carries a CAPTCHA; challenge asks for one anyway, which the
 * page does after a sign-in was answered captcha_required (a typed name can need one, and that is decided at the sign-in, not here).
 */
export async function mintAttempt(kind: Kind, challenge = false): Promise<{ attempt?: Attempt; error?: string }> {
  const r = await postJSON<{ attempt?: string; captcha?: boolean; challenge?: Challenge; passkey?: unknown; error?: string }>('/auth/local/attempt', {
    context: kind,
    ...(challenge ? { challenge: true } : {}),
  })
  if (!r.ok || !r.data.attempt) return { error: String(r.data.error ?? 'internal') }
  return {
    attempt: { token: r.data.attempt, passkey: r.data.passkey, challenge: r.data.captcha ? r.data.challenge : undefined, at: Date.now() },
  }
}

export const stale = (a: Attempt | null) => !a || Date.now() - a.at > ATTEMPT_MAX_AGE

/** The provider's script. Only this origin is in the page's content-security policy, and only while the provider is on. */
const scripts: Record<string, string> = {
  turnstile: 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit',
  recaptcha: 'https://www.google.com/recaptcha/api.js?render=explicit',
  hcaptcha: 'https://js.hcaptcha.com/1/api.js?render=explicit',
}

const loading = new Map<string, Promise<void>>()

/** Loads the widget script once; a failure is forgotten, so a retry loads it again. */
export function loadWidgetScript(provider: string): Promise<void> {
  const src = scripts[provider]
  if (!src) return Promise.reject(new Error('provider'))
  let p = loading.get(src)
  if (!p) {
    p = new Promise<void>((resolve, reject) => {
      const el = document.createElement('script')
      el.src = src
      el.async = true
      el.defer = true
      el.onload = () => resolve()
      el.onerror = () => {
        el.remove()
        loading.delete(src)
        reject(new Error('script'))
      }
      document.head.appendChild(el)
    })
    loading.set(src, p)
  }
  return p
}

/** The mock API (npm run dev:mock) cannot reach a provider, and must not load its scripts: a stand-in widget is shown. */
export const mockWidgets = import.meta.env.MODE === 'mock'

type WidgetApi = {
  render: (el: HTMLElement, opts: Record<string, unknown>) => string | number
  reset?: (id?: string | number) => void
  remove?: (id?: string | number) => void
  ready?: (fn: () => void) => void
}

declare global {
  interface Window {
    turnstile?: WidgetApi
    grecaptcha?: WidgetApi
    hcaptcha?: WidgetApi
  }
}

/** The global each provider's script defines. */
export function widgetApi(provider: string): WidgetApi | undefined {
  return provider === 'turnstile' ? window.turnstile : provider === 'recaptcha' ? window.grecaptcha : window.hcaptcha
}
