import { useCallback, useEffect, useRef, useState } from 'react'
import { useBlocker } from 'react-router'
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog'
import { subscribeLocale, t } from '@/i18n'
import { decodeDraft, draftKey, encodeDraft, type Stored } from '@/lib/draftStore'
import { beforeRenew } from '@/lib/freshSignIn'
import { askBeforeRemount } from '@/lib/remountCheck'

// Storage can be switched off or full; a draft is then simply not kept.
const read = (path: string) => {
  try {
    return sessionStorage.getItem(draftKey(path))
  } catch {
    return null
  }
}
const remove = (path: string) => {
  try {
    sessionStorage.removeItem(draftKey(path))
  } catch {
    // nothing was kept
  }
}

/** Keeps this page's unsaved changes for the way back from signing in again; null keeps nothing. */
export function writeStoredDraft(user: string, base: string, data: unknown): void {
  const path = window.location.pathname
  remove(path)
  if (data === null || !user) return
  try {
    sessionStorage.setItem(draftKey(path), encodeDraft(user, path, base, data, Date.now()))
  } catch {
    // not kept
  }
}

/**
 * The changes kept for this page, if any are this person's and recent. ready: the page has what it needs to check them, and the stored
 * copy is removed.
 */
export function useStoredDraft(user: string, ready: boolean): Stored | null {
  const [path] = useState(() => window.location.pathname)
  const [stored] = useState(() => decodeDraft(read(path), user, path, Date.now()))
  useEffect(() => {
    if (ready) remove(path)
  }, [ready, path])
  return stored
}

/**
 * Asks before unsaved changes are lost: on a move to another page of the console, and on closing or reloading the tab. Leaving to sign
 * in again is not asked about when onRenew keeps the changes and the person chose it or nothing is lost; without onRenew it is asked about. lost: something typed
 * would not be kept. committing: a commit has been sent and leaving does not stop it. One per page.
 */
export function UnsavedGuard({ dirty, lost, committing, onRenew }: { dirty: boolean; lost?: boolean; committing?: boolean; onRenew?: () => void }) {
  // the page this guard belongs to: the address may already be another when the person answers
  const [path] = useState(() => window.location.pathname)
  const renewing = useRef(false)
  const wrote = useRef(false)
  useEffect(
    () =>
      beforeRenew((asked) => {
        // an expired session with nothing to keep leaves any stored copy alone
        if (!onRenew || (!asked && !dirty)) return
        renewing.current = asked || !lost
        wrote.current = true
        onRenew()
        // if the page is still here shortly after, the navigation was stopped: ask again
        setTimeout(() => (renewing.current = false), 1000)
      }),
    [onRenew, lost, dirty],
  )
  // a change of language remounts the page: keep the changes the same way, so that they come back
  useEffect(() => (onRenew && dirty ? subscribeLocale(onRenew) : undefined), [onRenew, dirty])
  // a stored copy must not bring back what was since discarded or saved
  useEffect(() => {
    if (dirty || !wrote.current) return
    wrote.current = false
    remove(window.location.pathname)
  }, [dirty])
  useEffect(() => {
    // back from the sign-in page without a reload: the page is as it was left, and the stored copy is not needed
    const back = (e: PageTransitionEvent) => {
      if (!e.persisted || !wrote.current) return
      wrote.current = false
      remove(window.location.pathname)
    }
    window.addEventListener('pageshow', back)
    return () => window.removeEventListener('pageshow', back)
  }, [])
  useEffect(() => {
    if (!dirty && !committing) return
    const ask = (e: BeforeUnloadEvent) => {
      if (renewing.current) return
      e.preventDefault()
      e.returnValue = ''
    }
    window.addEventListener('beforeunload', ask)
    return () => window.removeEventListener('beforeunload', ask)
  }, [dirty, committing])
  const hold = dirty || !!committing
  // with no way to keep the changes, a change of language is asked about like a move to another page
  const [answer, setAnswer] = useState<((ok: boolean) => void) | null>(null)
  const keeps = !!onRenew
  useEffect(() => (hold && !keeps ? askBeforeRemount(() => new Promise<boolean>((resolve) => setAnswer(() => resolve))) : undefined), [hold, keeps])
  const reply = (ok: boolean) => {
    answer?.(ok)
    setAnswer(null)
  }
  // a change of only the search or the hash stays on the page
  const blocker = useBlocker(
    useCallback(({ currentLocation, nextLocation }: { currentLocation: { pathname: string }; nextLocation: { pathname: string } }) => hold && currentLocation.pathname !== nextLocation.pathname, [hold]),
  )
  useEffect(() => {
    if (!hold && blocker.state === 'blocked') blocker.reset()
  }, [hold, blocker])
  return (
    <AlertDialog
      open={blocker.state === 'blocked' || !!answer}
      onOpenChange={(open) => {
        if (open) return
        blocker.reset?.()
        reply(false)
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{t.leave.title}</AlertDialogTitle>
          <AlertDialogDescription>{committing ? t.leave.committing : t.leave.body}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{t.leave.stay}</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            onClick={() => {
              // what is discarded here must not come back from a copy kept for an interrupted sign-in
              remove(path)
              blocker.proceed?.()
              reply(true)
            }}
          >
            {t.leave.leave}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
