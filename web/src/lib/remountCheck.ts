// A change of language remounts the page without a change of route. A page that would lose changes by it registers a question here.
type Ask = () => Promise<boolean>

let current: Ask | null = null
const waiting = new Set<() => void>()

/** Registers the question of the open page; returns the unregister function. */
export function askBeforeRemount(ask: Ask): () => void {
  current = ask
  return () => {
    if (current !== ask) return
    current = null
    // after the page has finished what it was doing (a save that moves on); the page may hold on again by then
    setTimeout(() => {
      if (current) return
      for (const run of [...waiting]) run()
    })
  }
}

/** Runs fn once no page holds unsaved changes: now, or when they are saved or given up. Returns the cancel function. */
export function whenRemountable(fn: () => void): () => void {
  if (!current) {
    fn()
    return () => {}
  }
  const run = () => {
    waiting.delete(run)
    fn()
  }
  waiting.add(run)
  return () => void waiting.delete(run)
}

/** Whether the page may be remounted now. */
export function mayRemount(): Promise<boolean> {
  return current ? current() : Promise.resolve(true)
}
