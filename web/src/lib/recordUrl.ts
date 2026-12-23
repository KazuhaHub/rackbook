// Record URLs. An id is the key values joined with "/", where "/" and "%"
// inside a value are written %2F and %25 (see EscapeIDPart in internal/ledger).
// The URL segment is that id passed through encodeURIComponent, so a "/" in a
// key shows up as %252F. Keep both helpers here, free of imports, so
// scripts/check-record-urls.mts can test them.

/**
 * The record id from the URL. React Router decodes params and re-encodes "/", which
 * corrupts ids that contain %2F or %25, so decode the raw path segment exactly once.
 */
export function idFromPath(pathname: string): string | undefined {
  const seg = pathname.split('/')[3]
  if (seg === undefined || seg === '') return undefined
  try {
    return decodeURIComponent(seg)
  } catch {
    return seg
  }
}

export const recordHref = (collection: string, id: string) =>
  `/c/${encodeURIComponent(collection)}/${encodeURIComponent(id)}`

/** The query parameter of the new-record form that says where to go back to. */
export const RETURN_PARAM = '_return'

/**
 * The record page a return parameter names, rebuilt from its parts: only "/c/<known collection>/<id>" with an
 * optional "#tab" is accepted. Anything else (another host, another page, bad encoding) gives undefined.
 */
export function recordReturn(raw: string | null | undefined, known: { has(name: string): boolean }): string | undefined {
  const m = /^\/c\/([^/?#\\]+)\/([^/?#\\]+)(#[A-Za-z0-9_.!~*'():%-]*)?$/.exec(raw ?? '')
  if (!m) return undefined
  let collection: string
  let id: string
  try {
    collection = decodeURIComponent(m[1])
    id = decodeURIComponent(m[2])
  } catch {
    return undefined
  }
  // "." and ".." would be resolved as path steps
  if (!known.has(collection) || id === '.' || id === '..') return undefined
  return recordHref(collection, id) + (m[3] ?? '')
}

/**
 * Where the record form goes after a save. id is the record that was edited (undefined for a new one), savedId
 * the id the server answered with (another one after a rename). With a pull request nothing has changed yet, so
 * the new id may not exist.
 */
export function afterSaveHref({ collection, id, savedId, pr, returnTo }: { collection: string; id?: string; savedId: string; pr?: boolean; returnTo?: string }): string {
  if (returnTo) return returnTo
  if (pr) return id === undefined ? `/c/${encodeURIComponent(collection)}` : recordHref(collection, id)
  return recordHref(collection, savedId)
}
