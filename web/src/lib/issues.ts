// A validation problem from the server, worded in the current language.
//
// The server sends each issue with `keyword` (what failed) and `params` (the
// values the message is made of; docs/api.md, GET /api/check) next to an English
// `message`. issueText words the known keywords from the translation files and
// falls back to `message` for anything else, or when a param it needs is
// missing. Like the rest of the console's copy, call it at render time.
// Imports only relative .ts files so scripts/check-console-logic.mts can test it.
import { t, locale } from '../i18n/index.ts'
import { formatNumber } from '../i18n/format.ts'
import { collectionTitle, enumChoices, enumLabel, fieldTitle } from './labels.ts'
import { recordHref } from './recordUrl.ts'
import { pointerSegments, toPointer } from './versionValue.ts'
import type { Prop } from './fieldKind.ts'

export type Issue = {
  collection?: string
  id?: string
  path?: string
  rule?: string
  message: string
  keyword?: string
  params?: Record<string, unknown>
}

/** What issueText needs to know about a collection to name its fields and enum labels. */
export type IssueCollection = { name: string; title?: string; i18n?: Record<string, Record<string, string | undefined>>; schema?: Prop }

const str = (v: unknown): v is string => typeof v === 'string'
const strs = (v: unknown): v is string[] => Array.isArray(v) && v.every(str)
const num = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v)

/** A record value as the message shows it: strings in quotes, anything else as JSON. */
function shown(v: unknown): string {
  return str(v) ? t.issues.quote(v) : JSON.stringify(v) ?? String(v)
}

/** The schema property an issue's JSON pointer points at (undefined without a schema). */
function propOf(schema: Prop | undefined, pointer: string | undefined): Prop | undefined {
  if (!schema || !pointer) return undefined
  let cur: Prop | undefined = schema
  for (const raw of pointer.split('/').slice(1)) {
    const seg = raw.replace(/~1/g, '/').replace(/~0/g, '~')
    const props = cur.properties as Record<string, unknown> | undefined
    const next: unknown = props && Object.hasOwn(props, seg) ? props[seg] : /^\d+$/.test(seg) ? cur.items : undefined
    if (!next || typeof next !== 'object' || Array.isArray(next)) return undefined
    cur = next as Prop
  }
  return cur
}

/** The object property an issue's pointer points at; for required and the like, a field of it is named. */
function fieldsOf(schema: Prop | undefined, pointer: string | undefined, names: string[]): string[] {
  const obj = pointer ? propOf(schema, pointer) : schema
  const props = obj?.properties as Record<string, Prop> | undefined
  return names.map((n) => fieldTitle(props && Object.hasOwn(props, n) ? props[n] : undefined, n))
}

/** "collection.field" as "Collection title · field title" when the collection is known. */
function fieldRef(ref: string, byName: (name: string) => IssueCollection | undefined): string {
  const dot = ref.indexOf('.')
  if (dot < 0) return ref
  const c = byName(ref.slice(0, dot))
  if (!c) return ref
  const f = ref.slice(dot + 1)
  const props = c.schema?.properties as Record<string, Prop> | undefined
  return t.issues.fieldOf(collectionTitle(c), fieldTitle(props && Object.hasOwn(props, f) ? props[f] : undefined, f))
}

/** The rule's own message from rackbook.yml in the current language, if it has one. */
function ruleMessage(p: Record<string, unknown>): string | undefined {
  const tr = p.ruleMessageI18n
  const own = tr && typeof tr === 'object' ? (tr as Record<string, unknown>)[locale] : undefined
  if (str(own) && own) return own
  return str(p.ruleMessage) && p.ruleMessage ? p.ruleMessage : undefined
}

/**
 * The issue's message in the current language. collections names the fields
 * and enum codes with their labels; without it the codes and field keys show.
 */
export function issueText(issue: Issue, collections: IssueCollection[] = []): string {
  const p = issue.params ?? {}
  const byName = (n: string) => collections.find((c) => c.name === n)
  const schema = issue.collection ? byName(issue.collection)?.schema : undefined
  const v = t.validation
  const s = t.issues
  switch (issue.keyword) {
    case 'required':
      if (strs(p.missing)) return s.required(fieldsOf(schema, issue.path, p.missing))
      break
    case 'dependentRequired':
    case 'dependencies':
      if (str(p.property) && strs(p.missing)) return s.dependentRequired(fieldsOf(schema, issue.path, [p.property])[0], fieldsOf(schema, issue.path, p.missing))
      break
    case 'additionalProperties':
      if (strs(p.properties)) return v.additionalProperty(p.properties.join(t.common.listSep))
      break
    case 'type':
      if (strs(p.want)) return v.type(p.want.join(' / '))
      break
    case 'enum': {
      const prop = propOf(schema, issue.path)
      if (str(p.use)) return s.useCode(shown(p.value), p.use, enumLabel(prop, p.use))
      if (strs(p.allowed)) return v.enum(enumChoices(prop, p.allowed))
      break
    }
    case 'const':
      if ('want' in p) return s.const(shown(p.want))
      break
    case 'format':
      if (str(p.format)) return Object.hasOwn(v.formats, p.format) ? v.formats[p.format] : v.formatFallback(p.format)
      break
    case 'pattern':
      if (str(p.pattern)) return v.pattern(p.pattern)
      break
    case 'minLength':
      if (num(p.limit)) return v.minLength(p.limit)
      break
    case 'maxLength':
      if (num(p.limit)) return v.maxLength(p.limit)
      break
    case 'minItems':
      if (num(p.limit)) return s.minItems(p.limit)
      break
    case 'maxItems':
      if (num(p.limit)) return s.maxItems(p.limit)
      break
    case 'minimum':
      if (num(p.limit)) return v.minimum(formatNumber(p.limit))
      break
    case 'maximum':
      if (num(p.limit)) return v.maximum(formatNumber(p.limit))
      break
    case 'exclusiveMinimum':
      if (num(p.limit)) return s.exclusiveMinimum(formatNumber(p.limit))
      break
    case 'exclusiveMaximum':
      if (num(p.limit)) return s.exclusiveMaximum(formatNumber(p.limit))
      break
    case 'multipleOf':
      if (num(p.limit)) return s.multipleOf(formatNumber(p.limit))
      break
    case 'uniqueItems':
      if (num(p.first) && num(p.second)) return s.uniqueItems(p.first + 1, p.second + 1)
      break
    case 'unique':
      if (strs(p.values) && strs(p.fields)) {
        const names = fieldsOf(schema, '', p.fields)
        const vals = p.values.map((x) => s.quote(x)).join(' / ')
        return p.key === true ? s.duplicateKey(vals, names) : s.duplicateValues(vals, names)
      }
      break
    case 'ref':
      if (str(p.value) && str(p.target)) return s.withRule(ruleMessage(p), s.unknownRef(s.quote(p.value), fieldRef(p.target, byName)))
      break
    case 'same_set':
      if (str(p.value) && str(p.left) && str(p.right) && (p.side === 'left' || p.side === 'right')) {
        const left = fieldRef(p.left, byName)
        const rule = ruleMessage(p) ?? s.sameSetRule(left, p.right)
        const val = s.quote(p.value)
        return s.withRule(rule, p.side === 'left' ? s.onlyLeft(val, p.right) : s.onlyRight(val, p.right))
      }
      break
  }
  return issue.message
}

/**
 * The field an issue is about, as path segments ([] when there is none). A missing or undeclared field is
 * reported on the object that holds it, so its name comes from the params.
 */
export function issueTarget(issue: Issue): string[] {
  const path = pointerSegments(issue.path ?? '')
  const p = issue.params ?? {}
  const named =
    issue.keyword === 'required' || issue.keyword === 'dependentRequired' || issue.keyword === 'dependencies'
      ? p.missing
      : issue.keyword === 'additionalProperties'
        ? p.properties
        : undefined
  return strs(named) && named.length ? [...path, named[0]] : path
}

/** The names of the fields along a path: "Ports · Item 2 · Protocol". from skips the first segments. */
export function placeOf(segs: string[], schema: Prop | undefined, from = 0): string {
  const out: string[] = []
  let cur = schema
  for (const seg of segs) {
    const item: boolean = /^\d+$/.test(seg) && !!cur?.items
    const props = cur?.properties as Record<string, Prop> | undefined
    const next: Prop | undefined = item ? (cur?.items as Prop) : props && Object.hasOwn(props, seg) ? props[seg] : undefined
    out.push(item ? t.problems.item(Number(seg) + 1) : fieldTitle(next, seg))
    cur = next
  }
  return out.slice(from).join(' · ')
}

/** Where in the record the issue is, in the current language; "" when it is about no field. */
export function issuePlace(issue: Issue, schema: Prop | undefined): string {
  return placeOf(issueTarget(issue), schema)
}

/** Whether the record the issue names can be opened in the console. */
export function canOpen(issue: Issue, known: { has(name: string): boolean }): boolean {
  if (!issue.collection || !known.has(issue.collection) || !issue.id) return false
  // "#3" of a YAML issue: the item is not a mapping
  if (issue.rule === 'yaml' && /^#\d+$/.test(issue.id)) return false
  // an id that holds a secret is shown redacted and names no record
  return !/…~[0-9a-f]{8}$/.test(issue.id)
}

/** The page that leads to an issue's field: the edit form for someone who may edit; null when it cannot be opened. */
export function problemHref(issue: Issue, editable: boolean, known: { has(name: string): boolean }): string | null {
  if (!canOpen(issue, known)) return null
  const target = issueTarget(issue)
  const field = target.length ? `?field=${encodeURIComponent(toPointer(target))}` : ''
  return recordHref(issue.collection!, issue.id!) + (editable ? '/edit' : '') + field
}

/** The problems of one record. */
export function issuesOf<T extends Issue>(errors: T[], collection: string, id: string): T[] {
  return errors.filter((e) => e.collection === collection && e.id === id)
}

/** The form's error tree, as the form library reads it. */
export type ErrorTree = { __errors?: string[]; [key: string]: any }

/** How many messages are listed before the rest are folded away. */
export const SHOWN_ISSUES = 5

/**
 * The check's issues to hand to the edit form. The form library does not validate the record it opens with, so until it has validated
 * (a change or a save) all are needed; after that only those its own validation does not show.
 */
export function formIssues(issues: Issue[], validated: boolean, whole: ReadonlySet<string>): Issue[] {
  if (!validated) return issues
  return issues.filter((e) => {
    const path = issueTarget(e)
    return e.rule !== 'schema' || !e.keyword || (path.length > 1 && whole.has(path[0]))
  })
}

/**
 * Whether the control id, found by the prefix of a path, belongs to another field whose name starts with the same text
 * ("router" and "router_ip").
 */
export function ofSibling(controlId: string, path: string[], schema: Prop): boolean {
  let holder: Prop | undefined = schema
  for (const seg of path.slice(0, -1)) {
    holder = /^\d+$/.test(seg) ? (holder?.items as Prop | undefined) : (holder?.properties as Record<string, Prop> | undefined)?.[seg]
  }
  const name = path[path.length - 1]
  return Object.keys(holder?.properties ?? {}).some((other) => {
    if (!other.startsWith(`${name}_`)) return false
    const id = `root_${[...path.slice(0, -1), other].join('_')}`
    return controlId === id || controlId.startsWith(`${id}_`)
  })
}

/**
 * Server errors (JSON pointers) as an error tree, so they show under the matching field. The widgets named in
 * whole edit a whole field and only show the errors of that field: nested ones are attached there, after the place.
 */
export function toErrorSchema(errors: Issue[], schema: { properties?: Record<string, unknown> }, collection: string, whole: ReadonlySet<string> = new Set()): ErrorTree {
  const root: ErrorTree = {}
  const lists = new Set<string[]>()
  for (const e of errors) {
    // errors about other collections (e.g. a rename that breaks references) only go to the summary
    if (e.collection && e.collection !== collection) continue
    const path = issueTarget(e)
    if (!path.length || !schema.properties || !Object.hasOwn(schema.properties, path[0])) continue
    const text = issueText(e, [{ name: collection, schema: schema as Prop }])
    const inside = whole.has(path[0]) && path.length > 1
    let node = root
    for (const seg of inside ? path.slice(0, 1) : path) node = node[seg] ??= {}
    const line = inside ? `${placeOf(path, schema as Prop, 1)}${t.common.colon}${text}` : text
    const list: string[] = (node.__errors ??= [])
    // the same problem can come from the check and from a refused save
    if (!list.includes(line)) list.push(line)
    lists.add(list)
  }
  for (const list of lists) {
    if (list.length > SHOWN_ISSUES) list.push(t.problems.more(list.splice(SHOWN_ISSUES).length))
  }
  return root
}
