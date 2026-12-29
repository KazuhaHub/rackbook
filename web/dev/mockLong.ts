// MOCK_LONG=1 of the demo (see the header of dev/mock.ts): values that do not fit, in every second row of each list.
export const LONG = process.env.MOCK_LONG === '1'
export const LONG_NAME = 'a-rather-long-name-that-does-not-fit-in-any-column-of-a-table.example.org'
export const LONG_TEXT = 'This text is long enough to need several lines in a table cell. '.repeat(4).trim()

/** The list with every second entry changed; without MOCK_LONG the list itself. */
export const everySecond = <T>(list: T[], change: (entry: T, index: number) => T): T[] => (LONG ? list.map((x, i) => (i % 2 ? change(x, i) : x)) : list)

type Schema = Record<string, any>
type Data = Record<string, any>

/**
 * Longer values in every second record, changed in place so that lists, pages and edits agree. A change the record's
 * schema refuses is taken back; fields named in `keep` (keys, references, dates) are left as they are.
 */
export function lengthenRecords(rows: Data[], schema: Schema, valid: (d: Data) => boolean, keep: ReadonlySet<string>, refLists: ReadonlySet<string>) {
  const free = (s: Schema) => !s.enum && !s.oneOf && !s.anyOf && !s.pattern && !s.const && (!s.format || s.format === 'textarea')
  rows.forEach((row, i) => {
    if (!(i % 2) || !valid(row)) return
    for (const [field, spec] of Object.entries<Schema>(schema.properties ?? {})) {
      if (keep.has(field)) continue
      const was = row[field]
      let next: unknown
      if (spec.type === 'array') {
        const items: Schema = spec.items ?? {}
        const old: unknown[] = Array.isArray(was) ? was : []
        const words = items.type === 'string' && free(items) && !refLists.has(field)
        const from: unknown[] = old.length ? old : words ? ['value'] : (items.enum ?? [])
        if (!from.length) continue
        next = Array.from({ length: 18 }, (_, n) => (words ? `${String(from[n % from.length])}-${n + 1}` : from[n % from.length]))
      } else if (spec.type === 'string' && free(spec) && typeof was === 'string' && !/^(\d{4}-\d{2}-\d{2}|tbd$|[\d.:/]+$)/.test(was)) {
        next = /notes?|purpose/.test(field) || spec.format === 'textarea' ? `${was}\n${LONG_TEXT}\n${LONG_TEXT}` : `${was} ${LONG_NAME}`
      } else continue
      row[field] = next
      if (!valid(row)) {
        if (was === undefined) delete row[field]
        else row[field] = was
      }
    }
  })
}
