import { postJSON } from './localAuth'
import { getCredential, isCancelled, passkeysSupported } from './webauthn'
import { freshUrl, type FreshNeed } from './freshSignInLogic.ts'

export * from './freshSignInLogic.ts'

/** The page the person is on, to come back to after renewing the sign-in elsewhere. */
export const currentPage = () => window.location.pathname + window.location.search

/**
 * Renews a passkey session's sign-in: the browser asks for the passkey with user verification (the server requires it), and the
 * answer is a new session cookie. Resolves true when it worked, false when the person closed the prompt, and throws for any other failure.
 */
export async function confirmWithPasskey(need: FreshNeed): Promise<boolean> {
  if (!passkeysSupported()) throw new Error('passkeys')
  const begin = await postJSON<{ ceremony: string; options: { publicKey: Record<string, any> } }>(need.signin + '/begin', {})
  if (!begin.ok) throw new Error('begin')
  let credential: Record<string, unknown>
  try {
    credential = await getCredential(begin.data.options)
  } catch (e) {
    if (isCancelled(e)) return false
    throw e
  }
  const done = await postJSON(`${need.signin}/finish?ceremony=${encodeURIComponent(begin.data.ceremony)}`, credential)
  if (!done.ok) throw new Error('finish')
  return true
}

const FRESH_EVENT = 'rackbook:fresh-signin-needed'

/** Tells the page that a change was refused for want of a fresh sign-in, so the banner can offer to renew it without leaving the page. */
export function announceFresh(need: FreshNeed): void {
  window.dispatchEvent(new CustomEvent<FreshNeed>(FRESH_EVENT, { detail: need }))
}

/** Listens for announceFresh; returns the way to stop. */
export function onFreshNeeded(cb: (need: FreshNeed) => void): () => void {
  const h = (e: Event) => cb((e as CustomEvent<FreshNeed>).detail)
  window.addEventListener(FRESH_EVENT, h)
  return () => window.removeEventListener(FRESH_EVENT, h)
}

const leaving = new Set<(asked: boolean) => void>()

/**
 * Runs fn just before the page leaves to sign in again, so an editor can keep its unsaved changes; returns the way to stop. asked: the
 * person chose to renew, rather than a request finding the session over.
 */
export function beforeRenew(fn: (asked: boolean) => void): () => void {
  leaving.add(fn)
  return () => void leaving.delete(fn)
}

export function runBeforeRenew(asked: boolean): void {
  leaving.forEach((fn) => fn(asked))
}

/** Goes to renew the sign-in (single sign-on, or a local account's password and second factor) and comes back to this page. */
export function goRenew(need: FreshNeed, returnTo = currentPage()): void {
  runBeforeRenew(true)
  window.location.assign(freshUrl(need, returnTo))
}
