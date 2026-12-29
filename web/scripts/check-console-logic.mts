import { readFileSync } from 'node:fs'
import { freshNeed, freshWindow, freshUrl, renewNeed, renewsInPlace, safeReturnPath, showsOwnRenewal } from '../src/lib/freshSignInLogic.ts'
import { FOLDS, changedKeys, isSSOKey, mustOpen } from '../src/lib/signinDraft.ts'
import type { SignInSettings } from '../src/lib/signinApi.ts'
import { displayId, idParts } from '../src/lib/recordId.ts'
import { isGeneric, parseTabHash, pickTab, splitGeneric, tabHash, type GenericRule } from '../src/lib/backrefs.ts'
import { filterRows, fitCount, paginate, parsePageSize } from '../src/lib/tableView.ts'
import {
  enumEntries,
  enumForm,
  enumValues,
  itemEnum,
  fieldKind,
  inlineKind,
  listEntryError,
  portEntryError,
  suggestOption,
  suggestValues,
  PORT_PATTERN,
} from '../src/lib/fieldKind.ts'
import { customFormats } from '../src/lib/formats.ts'
import { holdConfirmed } from '../src/lib/secretHold.ts'
import { getAtPath, isLongValue, pointerSegments, restoreStep, sameData, setAtPath, toPointer, shortHash, shortValue, unresolvedHidden, valueText } from '../src/lib/versionValue.ts'
import { isSecretName } from '../src/lib/secretName.ts'
import { applyState, hostState, type HostSnapshot, type SaveMark, type StatusView } from '../src/lib/applyState.ts'
import { MANY_HOSTS, askedChoice, takeAsked, takeFirst, bulkTargets, choose, filterHosts, groupCounts, keepHosts, manyHosts, matchesHost, setTicked, shownHosts, tally, unfiltered } from '../src/lib/hostFilter.ts'
import { DRAFT_TTL_MS, decodeDraft, encodeDraft, addPending, findsSecret, keepHost, keepSSH, keyKind, partlyLost, parseGroups, parseHost, parseSSH, sshChanges, textLooksSecret, emptyAdd, type FeatureShape, type SSHList } from '../src/lib/draftStore.ts'
import { createInfraMock } from '../dev/mockInfra.ts'
import { CERT_MODULE_FIELDS, CERT_SCHEMA_PROPERTIES, createCertsMock } from '../dev/mockCerts.ts'
import * as certs from '../src/lib/certMonitors.ts'
import { prefillData } from '../src/lib/prefill.ts'
import { fingerprintIn, isProposed, keyFile, proposalState, sameKey } from '../src/lib/sshProposals.ts'
import { formatItem, formatPlain, isScalarObject, objectItems } from '../src/lib/objectItems.ts'
import {
  backrefTitle,
  codeForLabel,
  collectionDescription,
  collectionGroup,
  collectionTitle,
  enumChoices,
  enumItemLabel,
  enumLabel,
  enumMatches,
  propAt,
  enumOption,
  enumOptions,
  fieldDefTitle,
  fieldDescription,
  fieldTitle,
  isEnumLike,
  ledgerTitle,
  noteTitle,
  refBackrefTitle,
} from '../src/lib/labels.ts'
import { displayText } from '../src/lib/display.ts'
import { SHOWN_ISSUES, canOpen, formIssues, ofSibling, issuePlace, issueTarget, issueText, issuesOf, problemHref, toErrorSchema, type Issue } from '../src/lib/issues.ts'
import Form from '@rjsf/core'
import validator from '@rjsf/validator-ajv8'
import type { ErrorSchema } from '@rjsf/utils'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { eventSentence } from '../src/lib/eventSentence.ts'
import { activateLocale } from '../src/i18n/index.ts'
import { countryName, flagEmoji, subdivisionCountry } from '../src/lib/countryDisplay.ts'
import { COUNTRY_CODES } from '../src/lib/countries.ts'
import { ADD_KINDS, addEntry, buildEntry, draftChanges, entryKey, hasEntry, kindOf, moveEntry, removeEntry, rolesBody, sameDraft, canName, filterPeople, ownEntry, roleOutcome, widerEntry, withPersonRole, type Draft } from '../src/lib/rolesDraft.ts'
import {
  SSEParser,
  appendOutput,
  errorDetail,
  errorKey,
  failureKey,
  freshSignInUrl,
  isCancellable,
  journalArgs,
  linesError,
  offeredActions,
  priorityOk,
  readPackages,
  secondsText,
  stillFresh,
  unitError,
} from '../src/lib/infraConsoleLogic.ts'
import { HOST_TABS, INFRA_ENTRY, NAV_PAGES, SETTINGS_FOLD, allowedPages, groupFoldKey, hostTabAllowed, hostTabOf, hostTabPath, pageKey, parseFolded } from '../src/lib/navPages.ts'
import { createConsoleRun, type RunAction } from '../src/lib/consoleRun.ts'
import { keepAsking, refreshProblem, refusalHolds, refusedSignInStands, revealOffered, runNews, withoutSpec } from '../src/lib/hostPage.ts'
import { searchHosts, searchPages } from '../src/lib/search.ts'
import { MAX_AGE_MS, attention, currentHosts, sourceOf, type Sources } from '../src/lib/attention.ts'

let failed = 0
function eq(name: string, got: unknown, want: unknown) {
  if (JSON.stringify(got) !== JSON.stringify(want)) {
    console.error('FAIL', name, '\n  got ', JSON.stringify(got), '\n  want', JSON.stringify(want))
    failed++
  }
}

// ids as people read them
eq('id plain', displayId('web-1/SSH'), 'web-1 › SSH')
eq('id slash', displayId('1Panel %2F aaPanel 面板'), '1Panel / aaPanel 面板')
eq('id slash in a compound key', displayId('a%2Fb/c'), 'a/b › c')
eq('id separator char', displayId('a›b/c'), 'a\\›b › c')
eq('id percent', displayId('50%25 of a%2Fb'), '50% of a/b')
eq('id double escape', displayId('a%252Fb'), 'a%2Fb')
eq('id lowercase', displayId('a%2fb'), 'a/b')
eq('id parts', idParts('x%2Fy/z'), ['x/y', 'z'])
eq('id single', displayId('only'), 'only')

// own vs general backref records
const rules: GenericRule[] = [{ field: 'used_by', allow: ['all'], parentValue: 'dev-1' }]
const recs = [
  { id: '1', data: { used_by: ['all'] } },
  { id: '2', data: { used_by: ['dev-1', 'dev-2'] } },
  { id: '3', data: { used_by: ['all', 'dev-1'] } },
  { id: '4', data: { used_by: [] } },
  { id: '5', data: {} },
  { id: '6', data: { used_by: ['dev-2'] } },
]
const s = splitGeneric(recs, rules)
eq('generic ids', s.generic.map((r) => r.id), ['1'])
eq('own ids', s.own.map((r) => r.id), ['2', '3', '4', '5', '6'])
eq('scalar literal', isGeneric({ device: 'all' }, [{ field: 'device', allow: ['all'], parentValue: 'x' }]), true)
eq('scalar own', isGeneric({ device: 'x' }, [{ field: 'device', allow: ['all'], parentValue: 'x' }]), false)
eq('no allow', isGeneric({ device: 'all' }, [{ field: 'device', allow: [], parentValue: 'x' }]), false)
eq('literal is the parent', isGeneric({ device: 'all' }, [{ field: 'device', allow: ['all'], parentValue: 'all' }]), false)
for (const k of [
  { collection: 'credentials', generic: false },
  { collection: 'credentials', generic: true },
  { collection: 'a b/c+d', generic: true },
  { collection: '密钥', generic: false },
]) eq('tab hash ' + k.collection, parseTabHash(tabHash(k)), k)
eq('tab hash empty', parseTabHash(''), undefined)
eq('tab hash bad', parseTabHash('#%E0%A4%A'), undefined)

// search and paging
const rows = ['Alpha web', 'beta DB', 'alpha db', 'gamma']
eq('search all', filterRows(rows, (x) => x, ''), rows)
eq('search one', filterRows(rows, (x) => x, 'ALPHA'), ['Alpha web', 'alpha db'])
eq('search words', filterRows(rows, (x) => x, ' alpha  db '), ['alpha db'])
eq('search none', filterRows(rows, (x) => x, 'zzz'), [])
const many = Array.from({ length: 23 }, (_, i) => i + 1)
const p3 = paginate(many, 3, 10)
eq('page 3', [p3.items, p3.page, p3.pages, p3.from, p3.to, p3.total], [[21, 22, 23], 3, 3, 21, 23, 23])
eq('page clamp high', paginate(many, 9, 10).page, 3)
eq('page clamp low', paginate(many, 0, 10).page, 1)
const all = paginate(many, 2, 0)
eq('page all', [all.items.length, all.page, all.pages, all.from, all.to], [23, 1, 1, 1, 23])
const none = paginate([], 1, 10)
eq('page empty', [none.items.length, none.pages, none.from, none.to], [0, 1, 0, 0])
eq('page size ok', [parsePageSize('10'), parsePageSize('0'), parsePageSize('50')], [10, 0, 50])
eq('page size bad', [parsePageSize(null), parsePageSize(''), parsePageSize('7'), parsePageSize('x')], [25, 25, 25, 25])

// which widget a property gets
const ctx = { isKey: false, isRef: false }
eq('kind text', fieldKind({ type: 'string' }, ctx), 'suggest')
eq('kind nullable text', fieldKind({ type: ['string', 'null'] }, ctx), 'suggest')
eq('kind sole key', fieldKind({ type: 'string' }, { isKey: true, soleKey: true, isRef: false }), 'plain')
eq('kind compound key part', fieldKind({ type: 'string' }, { isKey: true, soleKey: false, isRef: false }), 'suggest')
eq('kind key forced', fieldKind({ type: 'string', 'x-rackbook': { suggest: true } }, { isKey: true, soleKey: true, isRef: false }), 'suggest')
eq('kind ref', fieldKind({ type: 'string' }, { isKey: false, isRef: true }), 'plain')
eq('kind suggest off', fieldKind({ type: 'string', 'x-rackbook': { suggest: false } }, ctx), 'plain')
eq('kind format', fieldKind({ type: 'string', format: 'ipv4' }, ctx), 'plain')
eq('kind format forced', fieldKind({ type: 'string', format: 'ipv4', 'x-rackbook': { suggest: true } }, ctx), 'suggest')
eq('kind pattern', fieldKind({ type: 'string', pattern: '^a' }, ctx), 'plain')
eq('kind textarea', fieldKind({ type: 'string', format: 'textarea' }, ctx), 'textarea')
eq('kind date', fieldKind({ type: ['string', 'null'], format: 'date' }, ctx), 'date')
eq('kind enum', fieldKind({ type: 'string', enum: ['a', 'b'] }, ctx), 'enum')
eq('kind enum+null', fieldKind({ type: ['string', 'null'], enum: ['a', null] }, ctx), 'enum')
eq('kind number enum', fieldKind({ type: 'integer', enum: [1, 2] }, ctx), 'plain')
eq('kind bool', fieldKind({ type: 'boolean' }, ctx), 'boolean')
eq('kind tags', fieldKind({ type: 'array', uniqueItems: true, items: { type: 'string', enum: ['x', 'y'] } }, ctx), 'tags')
eq('kind list', fieldKind({ type: 'array', items: { type: 'string', pattern: PORT_PATTERN } }, ctx), 'list')
eq('kind object list', fieldKind({ type: 'array', items: { type: 'object' } }, ctx), 'plain')
eq('kind integer', fieldKind({ type: 'integer' }, ctx), 'plain')
eq('suggest option', [suggestOption({ 'x-rackbook': { suggest: false } }), suggestOption({}), suggestOption({ 'x-rackbook': { suggest: 'no' } })], [false, undefined, undefined])
eq('inline enum', inlineKind({ type: 'string', enum: ['a'] }, ctx), 'enum')
eq('inline key', inlineKind({ type: 'string', enum: ['a'] }, { isKey: true, isRef: false }), null)
eq('inline ref', inlineKind({ type: 'string', enum: ['a'] }, { isKey: false, isRef: true }), null)
eq('inline text', inlineKind({ type: 'string' }, ctx), null)
eq('inline tags', inlineKind({ type: 'array', items: { type: 'string', enum: ['a'] } }, ctx), 'tags')
eq('inline date', inlineKind({ type: 'string', format: 'date' }, ctx), 'date')

// suggestions come from the values in use, most used first
const sr = [
  { data: { os: 'Debian' } },
  { data: { os: 'Ubuntu' } },
  { data: { os: 'Debian' } },
  { data: { os: '' } },
  { data: { os: null } },
  { data: {} },
  { data: { os: 'Alpine' } },
]
eq('suggest values', suggestValues(sr, 'os'), ['Debian', 'Alpine', 'Ubuntu'])
eq('suggest limit', suggestValues(sr, 'os', 1), ['Debian'])
eq('suggest none', suggestValues(sr, 'nope'), [])

// list entries and ports
const items = { type: 'string', pattern: PORT_PATTERN }
for (const ok of ['443', '20000-20018', '0', '65535', '1-65535']) eq('port ok ' + ok, listEntryError(items, ok, customFormats), undefined)
for (const bad of ['', 'abc', '70000', '1-70000', '90-80', '1-2-3', '443 ', '-5', '123456']) {
  eq('port bad ' + bad, typeof listEntryError(items, bad, customFormats), 'string')
}
eq('port hint', listEntryError(items, 'x', customFormats), '端口或范围，如 443、20000-20018')
eq('port description wins', listEntryError(items, 'x', customFormats, '端口号'), '端口号')
eq('port too big', portEntryError('65536'), '端口不能超过 65535')
eq('format entry', listEntryError({ type: 'string', format: 'ipv4' }, '10.0.0.1', customFormats), undefined)
eq('format entry bad', typeof listEntryError({ type: 'string', format: 'ipv4' }, '10.0.0', customFormats), 'string')
eq('plain entry', listEntryError({ type: 'string' }, 'anything', customFormats), undefined)

// several rules on one collection: naming the record in any of them makes it its own
const two: GenericRule[] = [
  { field: 'a', allow: ['all'], parentValue: 'x' },
  { field: 'b', allow: ['all'], parentValue: 'x' },
]
eq('two rules: own via b', isGeneric({ a: 'all', b: 'x' }, two), false)
eq('two rules: own via a', isGeneric({ a: ['x'], b: 'all' }, two), false)
eq('two rules: general', isGeneric({ a: 'all', b: 'y' }, two), true)
eq('two rules: general via b', isGeneric({ a: 'y', b: ['all'] }, two), true)
eq('two rules: neither', isGeneric({ a: 'y', b: 'z' }, two), false)

// the tab a hash selects
const tabKeys = [
  { collection: 'services', generic: false },
  { collection: 'credentials', generic: false },
  { collection: 'credentials', generic: true },
]
eq('pick tab', pickTab('#credentials+generic', tabKeys), 2)
eq('pick tab own', pickTab('#credentials', tabKeys), 1)
eq('pick tab unknown collection', pickTab('#nope', tabKeys), 0)
eq('pick tab unknown generic', pickTab('#services+generic', tabKeys), 0)
eq('pick tab empty', pickTab('', tabKeys), 0)
eq('pick tab malformed', pickTab('#%E0%A4%A', tabKeys), 0)

// secret-named fields never get suggestions, whatever the option says
for (const n of ['password', 'db_password', 'client_secret', 'api_key', 'apiKey', 'authToken', 'tokens', 'psk', 'private-key', '密码', '访问密钥', 'wpa_passphrase']) {
  eq('secret name ' + n, isSecretName(n), true)
  eq('secret name not suggested ' + n, fieldKind({ type: 'string', 'x-rackbook': { suggest: true } }, { isKey: false, isRef: false, name: n }), 'plain')
}
for (const n of ['name', 'os', 'service', 'token_expiry_note', 'keyboard', 'passport']) eq('plain name ' + n, isSecretName(n), false)
eq('public field', fieldKind({ type: 'string', 'x-rackbook': { public: 'uuid', suggest: true } }, { isKey: false, isRef: false, name: 'x' }), 'plain')
eq('plain name keeps suggest', fieldKind({ type: 'string' }, { isKey: false, isRef: false, name: 'os' }), 'suggest')

// list entries: maxLength, an invalid regex in the schema, a format
eq('list maxLength ok', listEntryError({ type: 'string', maxLength: 3 }, 'abc', customFormats), undefined)
eq('list maxLength', listEntryError({ type: 'string', maxLength: 3 }, 'abcd', customFormats), '最多 3 个字符')
eq('list invalid regex is ignored', listEntryError({ type: 'string', pattern: '([' }, 'x', customFormats), undefined)
eq('list unknown format is ignored', listEntryError({ type: 'string', format: 'nope' }, 'x', customFormats), undefined)

// arrays of flat objects
const portsSchema = {
  type: 'array',
  items: {
    type: 'object',
    required: ['protocol', 'port'],
    properties: {
      protocol: { type: 'string', enum: ['TCP', 'UDP'] },
      port: { type: 'string', pattern: PORT_PATTERN },
      note: { type: 'string' },
    },
  },
}
const spec = objectItems(portsSchema)!
eq('object items found', spec.props.map(([n]) => n), ['protocol', 'port', 'note'])
eq('object items required', spec.required, ['protocol', 'port'])
eq('object items kind', fieldKind(portsSchema, { isKey: false, isRef: false }), 'rows')
eq('object items not inline', inlineKind(portsSchema, { isKey: false, isRef: false }), null)
eq('format item', formatItem({ protocol: 'TCP', port: '443' }, spec), { text: 'TCP 443', title: undefined })
eq('format item note', formatItem({ protocol: 'UDP', port: '443', note: 'quic' }, spec), { text: 'UDP 443', title: 'quic' })
eq('format item only note', formatItem({ note: 'x' }, spec), { text: 'x', title: undefined })
eq('format item empty', formatItem({}, spec), { text: '', title: undefined })
eq('format plain', formatPlain({ protocol: 'TCP', port: 443, note: null }), 'TCP 443')
eq('scalar object', [isScalarObject({ a: 1, b: 'x' }), isScalarObject({ a: { b: 1 } }), isScalarObject([1]), isScalarObject('x')], [true, false, false, false])
eq('nested object items are not flat', objectItems({ type: 'array', items: { type: 'object', properties: { a: { type: 'object' } } } }), undefined)
eq('array of strings is not object items', objectItems({ type: 'array', items: { type: 'string' } }), undefined)
eq('object without properties', objectItems({ type: 'array', items: { type: 'object' } }), undefined)

// the oneOf form of an enum (default-language titles in oneOf, other languages in x-rackbook-i18n)
const ipv4Type = {
  type: 'string',
  title: 'IPv4 类型',
  description: '地址的分配方式',
  oneOf: [{ const: 'static', title: '静态' }, { const: 'dynamic', title: '动态' }, { const: 'nat' }],
  'x-rackbook-i18n': {
    'en-US': { title: 'IPv4 type', description: 'How the address is assigned', enum: { static: 'Static', dynamic: 'Dynamic', nat: 'NAT' } },
    'zh-TW': { title: 'IPv4 類型', enum: { static: '靜態' } },
  },
  'x-rackbook-enum-icons': { static: 'pin', dynamic: 'refresh-cw' },
  'x-rackbook-enum-colors': { static: 'green' },
}
eq('oneOf kind', fieldKind(ipv4Type, ctx), 'enum')
eq('oneOf nullable kind', fieldKind({ ...ipv4Type, type: ['string', 'null'] }, ctx), 'enum')
eq('oneOf values', enumValues(ipv4Type), ['static', 'dynamic', 'nat'])
eq('oneOf entries', enumEntries(ipv4Type), [{ value: 'static', title: '静态' }, { value: 'dynamic', title: '动态' }, { value: 'nat' }])
eq('plain enum entries', enumEntries({ type: 'string', enum: ['a', 'b'] }), [{ value: 'a' }, { value: 'b' }])
eq('oneOf inline', inlineKind(ipv4Type, ctx), 'enum')
eq('oneOf is not an enum with extra keys', enumValues({ type: 'string', oneOf: [{ const: 'a', description: 'x' }] }), undefined)
eq('oneOf is not an enum with a non-string const', enumValues({ type: 'string', oneOf: [{ const: 1 }] }), undefined)
eq('oneOf is not an enum with a schema alternative', enumValues({ type: 'string', oneOf: [{ const: 'a' }, { pattern: '^b' }] }), undefined)
eq('oneOf of a number is not a string enum', enumValues({ type: 'integer', oneOf: [{ const: 'a' }] }), undefined)
eq('empty oneOf', enumValues({ type: 'string', oneOf: [] }), undefined)
const tagsOneOf = { type: 'array', items: { type: 'string', oneOf: [{ const: 'public', title: '公网' }, { const: 'lan', title: '局域网' }] } }
eq('oneOf tags kind', fieldKind(tagsOneOf, ctx), 'tags')
eq('oneOf tags values', itemEnum(tagsOneOf), ['public', 'lan'])
eq('oneOf tags inline', inlineKind(tagsOneOf, ctx), 'tags')
// what the form library gets: plain enum, the original kept for the labels
const formProp = enumForm(ipv4Type) as Record<string, unknown>
eq('form schema has enum', formProp.enum, ['static', 'dynamic', 'nat'])
eq('form schema has no oneOf', 'oneOf' in formProp, false)
eq('form schema keeps the labels', enumLabel(formProp, 'static', 'zh-CN'), '静态')
eq('form schema keeps the translations', enumLabel(formProp, 'static', 'en-US'), 'Static')
eq('form schema kind', fieldKind(formProp, ctx), 'enum')
eq('form schema leaves the original alone', 'oneOf' in ipv4Type, true)
eq('form schema plain enum unchanged', enumForm({ type: 'string', enum: ['a'] }), { type: 'string', enum: ['a'] })
const rowsOneOf = { type: 'array', items: { type: 'object', properties: { protocol: { type: 'string', oneOf: [{ const: 'tcp', title: 'TCP' }] }, port: { type: 'string' } } } }
const rowsForm = enumForm(rowsOneOf) as any
eq('form schema row enum', rowsForm.items.properties.protocol.enum, ['tcp'])
eq('form schema row has no oneOf', 'oneOf' in rowsForm.items.properties.protocol, false)
eq('form schema rows are still rows', fieldKind(rowsForm, ctx), 'rows')
eq('form schema array items', (enumForm(tagsOneOf) as any).items.enum, ['public', 'lan'])
eq('oneOf rows: an enum property is not a note', formatItem({ protocol: 'tcp', port: '1' }, objectItems(rowsOneOf)!), { text: 'tcp', title: '1' })

// labels: the language's translation, else the standard text, else the code
eq('label zh-CN is the standard text', enumLabel(ipv4Type, 'static', 'zh-CN'), '静态')
eq('label en-US', enumLabel(ipv4Type, 'dynamic', 'en-US'), 'Dynamic')
eq('label zh-TW translated', enumLabel(ipv4Type, 'static', 'zh-TW'), '靜態')
eq('label zh-TW falls back to the standard text', enumLabel(ipv4Type, 'dynamic', 'zh-TW'), '动态')
eq('label falls back to the code', enumLabel(ipv4Type, 'nat', 'zh-CN'), 'nat')
eq('label zh-TW code fallback', enumLabel(ipv4Type, 'nat', 'zh-TW'), 'nat')
eq('label of an unknown code', enumLabel(ipv4Type, 'wifi', 'en-US'), 'wifi')
eq('label of a plain enum', enumLabel({ type: 'string', enum: ['a'] }, 'a', 'en-US'), 'a')
eq('label of a non-enum', enumLabel({ type: 'string' }, 'x', 'en-US'), 'x')
eq('label ignores an empty translation', enumLabel({ ...ipv4Type, 'x-rackbook-i18n': { 'en-US': { enum: { static: '' } } } }, 'static', 'en-US'), '静态')
eq('label ignores an unsupported shape', enumLabel({ ...ipv4Type, 'x-rackbook-i18n': 'oops' }, 'static', 'en-US'), '静态')
eq('options en-US', enumOptions(ipv4Type, 'en-US'), [
  { value: 'static', label: 'Static', icon: 'pin', color: 'green' },
  { value: 'dynamic', label: 'Dynamic', icon: 'refresh-cw', color: undefined },
  { value: 'nat', label: 'NAT', icon: undefined, color: undefined },
])
eq('options of a plain enum', enumOptions({ type: 'string', enum: ['x', 'y'] }, 'en-US').map((o) => o.label), ['x', 'y'])
eq('options of a non-enum', enumOptions({ type: 'string' }, 'en-US'), [])
eq('option of an unlisted value', enumOption(ipv4Type, 'wifi', 'en-US'), { value: 'wifi', label: 'wifi' })
eq('options of tags use the items', enumOptions({ ...tagsOneOf, items: { ...tagsOneOf.items, 'x-rackbook-enum-icons': { lan: 'network' } } }, 'zh-CN').map((o) => [o.value, o.label, o.icon]), [['public', '公网', undefined], ['lan', '局域网', 'network']])
eq('enum-like', [isEnumLike(ipv4Type), isEnumLike({ type: 'string', enum: ['a'] }), isEnumLike(tagsOneOf), isEnumLike({ type: 'string' })], [true, true, true, false])
eq('title en-US', fieldTitle(ipv4Type, 'ipv4_type', 'en-US'), 'IPv4 type')
eq('title zh-CN standard', fieldTitle(ipv4Type, 'ipv4_type', 'zh-CN'), 'IPv4 类型')
eq('title falls back to the field name', fieldTitle({ type: 'string' }, 'os', 'en-US'), 'os')
eq('description en-US', fieldDescription(ipv4Type, 'en-US'), 'How the address is assigned')
eq('description zh-TW falls back', fieldDescription(ipv4Type, 'zh-TW'), '地址的分配方式')
eq('no description', fieldDescription({ type: 'string' }, 'en-US'), undefined)

// a typed label stands for its code, in any language
eq('typed code', codeForLabel(ipv4Type, 'static'), 'static')
eq('typed zh label', codeForLabel(ipv4Type, '静态'), 'static')
eq('typed en label', codeForLabel(ipv4Type, 'Static'), 'static')
eq('typed zh-TW label', codeForLabel(ipv4Type, '靜態'), 'static')
eq('typed label ignoring case', codeForLabel(ipv4Type, 'DYNAMIC'), 'dynamic')
eq('typed label with spaces', codeForLabel(ipv4Type, '  动态 '), 'dynamic')
eq('typed unknown', codeForLabel(ipv4Type, 'wifi'), undefined)
eq('typed empty', codeForLabel(ipv4Type, ''), undefined)
eq('typed on a non-enum', codeForLabel({ type: 'string' }, 'x'), undefined)
const clash = { type: 'string', oneOf: [{ const: 'a', title: 'Same' }, { const: 'b', title: 'same' }, { const: 'c' }] }
eq('typed label exact match wins over case-insensitive', codeForLabel(clash, 'Same'), 'a')
eq('typed label ambiguous ignoring case', codeForLabel(clash, 'SAME'), undefined)
eq('typed code wins', codeForLabel({ type: 'string', oneOf: [{ const: 'x', title: 'y' }, { const: 'y', title: 'x' }] }, 'x'), 'x')
eq('search by label in another language', enumMatches(ipv4Type, 'static', 'Stat'), true)
eq('search by code', enumMatches(ipv4Type, 'static', 'STAT'), true)
eq('search by the standard text', enumMatches(ipv4Type, 'static', '静'), true)
eq('search miss', enumMatches(ipv4Type, 'static', 'dyn'), false)
eq('search empty', enumMatches(ipv4Type, 'static', ' '), true)

// meta objects
const coll = { name: 'devices', title: '设备', description: '所有设备', group: '网段规划', i18n: { 'en-US': { title: 'Devices', group: 'Network plans' } } }
eq('collection title en-US', collectionTitle(coll, 'en-US'), 'Devices')
eq('collection title zh-TW falls back', collectionTitle(coll, 'zh-TW'), '设备')
eq('collection description falls back', collectionDescription(coll, 'en-US'), '所有设备')
eq('collection group en-US', collectionGroup(coll, 'en-US'), 'Network plans')
eq('collection group none', collectionGroup({ name: 'x', title: 'X' }, 'en-US'), undefined)
eq('collection title falls back to the name', collectionTitle({ name: 'x', title: '' }, 'en-US'), 'x')
eq('ledger title', [ledgerTitle({ title: '台账', i18n: { 'en-US': { title: 'Ledger' } } }, 'en-US'), ledgerTitle({ title: '台账' }, 'en-US')], ['Ledger', '台账'])
eq('note title', [noteTitle({ title: '规则', i18n: { 'en-US': { title: 'Rule' } } }, 'en-US'), noteTitle({ title: '规则' }, 'zh-TW')], ['Rule', '规则'])
eq('backref title', [backrefTitle({ title: '服务', i18n: { 'en-US': { title: 'Services' } } }, 'en-US'), backrefTitle({}, 'en-US')], ['Services', undefined])

// type editor: a draft read from /api/types/{name} keeps the default language (zh-CN) in the
// standard fields and the others under i18n; the header and the field list show the reader's.
const draft = {
  name: 'devices',
  title: '设备',
  i18n: { 'en-US': { title: 'Devices' }, 'zh-TW': { title: '' } },
  fields: [
    { name: 'name', title: '设备名', i18n: { 'en-US': { title: 'Device name' }, 'zh-TW': { title: '' } } },
    { name: 'os', title: '操作系统' },
    { name: 'notes' },
  ],
  ref: { backrefTitle: '地址', i18n: { 'en-US': { backref_title: 'Addresses' }, 'zh-TW': { backref_title: '' } } },
  enum: { value: 'router', label: '路由器', labels: { 'en-US': 'Router', 'zh-TW': '' } },
}
eq('type editor header en-US', collectionTitle(draft, 'en-US'), 'Devices')
eq('type editor header: empty translation falls back', collectionTitle(draft, 'zh-TW'), '设备')
eq('type editor header: no title shows the name', collectionTitle({ ...draft, title: '', i18n: undefined }, 'en-US'), 'devices')
eq('type editor field list en-US', draft.fields.map((f) => fieldDefTitle(f, 'en-US')), ['Device name', '操作系统', undefined])
eq('type editor field list: empty translation falls back', fieldDefTitle(draft.fields[0], 'zh-TW'), '设备名')
eq('type editor field list zh-CN', draft.fields.map((f) => fieldDefTitle(f, 'zh-CN')), ['设备名', '操作系统', undefined])
eq('type editor backref title', [refBackrefTitle(draft.ref, 'en-US'), refBackrefTitle(draft.ref, 'zh-TW'), refBackrefTitle({}, 'en-US')], ['Addresses', '地址', undefined])
eq('type editor enum label', [enumItemLabel(draft.enum, 'en-US'), enumItemLabel(draft.enum, 'zh-TW'), enumItemLabel({}, 'en-US')], ['Router', '路由器', undefined])

// placeholders and countries as shown
eq('tbd reads as the placeholder word', displayText({ type: 'string' }, 'tbd'), '待补')
eq('tbd in a list', displayText({ type: 'array', items: { type: 'string' } }, ['tbd', 'x']), '待补, x')
eq('enum value reads as its label', displayText(ipv4Type, 'static', 'en-US'), 'Static')
eq('unknown enum value as it is', displayText(ipv4Type, 'wifi', 'en-US'), 'wifi')
eq('tags read as labels', displayText(tagsOneOf, ['public', 'lan'], 'zh-CN'), '公网, 局域网')
const tagsParent = { ...tagsOneOf, 'x-rackbook-i18n': { 'en-US': { enum: { public: 'Public' } } } }
eq('array labels: translation on the parent array', displayText(tagsParent, ['public', 'lan'], 'en-US'), 'Public, 局域网')
eq('array labels agree with the options', enumOptions(tagsParent, 'en-US').map((o) => o.label), ['Public', '局域网'])
eq('country as plain text has no flag', displayText({ type: 'string', format: 'country' }, 'US', 'en-US'), 'United States')
const byName = [{ f: 'JP' }, { f: 'AU' }, { f: 'US' }].sort((a, b) => countryName(a.f, 'en-US').localeCompare(countryName(b.f, 'en-US'))).map((x) => x.f)
eq('country sorts by the shown name, not the flag', byName, ['AU', 'JP', 'US'])
eq('country list is sorted by name in plain text', ['JP', 'AU'].map((c) => displayText({ type: 'string', format: 'country' }, c, 'en-US')).sort(), ['Australia', 'Japan'])
eq('subdivision as plain text is the code', displayText({ type: 'string', format: 'subdivision' }, 'US-OR', 'en-US'), 'US-OR')
eq('country tbd', displayText({ type: 'string', format: 'country' }, 'tbd'), '待补')
eq('plain text as written', displayText({ type: 'string' }, '静态'), '静态')
eq('flag', [flagEmoji('CN'), flagEmoji('cn'), flagEmoji('USA'), flagEmoji('')], ['🇨🇳', '', '', ''])
eq('country name zh-CN', countryName('CN', 'zh-CN'), '中国')
eq('country name en-US', countryName('TW', 'en-US'), 'Taiwan')
eq('country name of a non-code', countryName('tbd', 'en-US'), 'tbd')
eq('subdivision country', [subdivisionCountry('US-OR'), subdivisionCountry('tbd'), subdivisionCountry('us-or')], ['US', undefined, undefined])
eq('country list', [COUNTRY_CODES.length, COUNTRY_CODES.includes('US'), COUNTRY_CODES.includes('XK'), COUNTRY_CODES.includes('UK'), [...COUNTRY_CODES].sort().join() === COUNTRY_CODES.join()], [249, true, false, false, true])
for (const c of COUNTRY_CODES) if (countryName(c, 'en-US') === c) eq('country has a name ' + c, countryName(c, 'en-US'), '(a name)')

// icon names: only real lucide icons have a loader
import lucideLoaders from 'lucide-react/dynamicIconImports'
import { iconLoader } from '../src/lib/iconTable.ts'
const loaders = lucideLoaders as never
eq('icon loader of a real icon', typeof iconLoader(loaders, 'circle-check'), 'function')
eq('icon loader of an alias', typeof iconLoader(loaders, 'circle-help'), 'function')
for (const n of ['icon', 'lucide-provider', 'create-lucide-icon', 'Icon', 'LucideProvider', 'createLucideIcon', 'icons', 'constructor', '__proto__', 'toString', 'nope', '']) {
  eq('icon loader rejects ' + JSON.stringify(n), iconLoader(loaders, n), undefined)
}
eq('icon loader without a table', iconLoader(null, 'circle-check'), undefined)

// error paths and the allowed values an enum error lists
const rootSchema = { type: 'object', properties: { ipv4_type: ipv4Type, exposure: tagsOneOf, ports: rowsOneOf } }
eq('propAt property', propAt(rootSchema, '.ipv4_type'), ipv4Type)
eq('propAt array item', propAt(rootSchema, '.exposure[0]'), tagsOneOf.items)
eq('propAt row property', (propAt(rootSchema, '.ports[2].protocol') as any)?.oneOf?.[0]?.const, 'tcp')
// the form RJSF 6 actually gives e.property: instancePath with "/" turned into "."
eq('propAt array item (RJSF path)', propAt(rootSchema, '.exposure.0'), tagsOneOf.items)
eq('propAt row property (RJSF path)', (propAt(rootSchema, '.ports.2.protocol') as any)?.oneOf?.[0]?.const, 'tcp')
eq('propAt unknown', propAt(rootSchema, '.nope.x'), undefined)
eq('allowed values with labels', enumChoices(ipv4Type, ['static', 'dynamic', 'nat'], 'zh-CN'), ['静态 (static)', '动态 (dynamic)', 'nat'])
eq('allowed values en-US', enumChoices(ipv4Type, ['static', 'nat'], 'en-US'), ['Static (static)', 'NAT (nat)'])
eq('allowed values of a plain enum', enumChoices({ type: 'string', enum: ['a'] }, ['a'], 'en-US'), ['a'])
eq('allowed values without a schema', enumChoices(undefined, ['a'], 'en-US'), ['a'])


// server issues in the current language (keyword + params), the English message as the fallback
{
  const devices = {
    name: 'devices',
    title: '设备',
    i18n: { 'en-US': { title: 'Devices' } },
    schema: { type: 'object', properties: { name: { type: 'string', title: '名称', 'x-rackbook-i18n': { 'en-US': { title: 'Name' } } }, ipv4_type: ipv4Type, owner: { type: 'string' } } },
  }
  const people = { name: 'people', title: '人员', schema: { type: 'object', properties: { name: { type: 'string', title: '姓名' } } } }
  const cols = [devices, people]
  const at = (keyword: string, params: Record<string, unknown>, path = '') => ({ collection: 'devices', path, message: 'english fallback', keyword, params })
  const cases: [string, ReturnType<typeof at>, Record<string, string>][] = [
    ['enum hint', at('enum', { value: '静态', use: 'static' }, '/ipv4_type'), { 'zh-CN': '不能填写“静态”，请改用代码 static（静态）', 'en-US': '"静态" is not allowed; use code static (Static)', 'zh-TW': '不能填寫「静态」，請改用代碼 static（靜態）' }],
    ['enum list', at('enum', { value: 'x', allowed: ['static', 'nat'] }, '/ipv4_type'), { 'zh-CN': '只能是：静态 (static)、nat', 'en-US': 'Must be one of: Static (static), NAT (nat)' }],
    ['required', at('required', { missing: ['name', 'zzz'] }), { 'zh-CN': '缺少必填字段：名称、zzz', 'en-US': 'Missing required fields: Name, zzz' }],
    ['unique key', at('unique', { fields: ['name'], values: ['gw'], key: true }), { 'zh-CN': '键重复：“gw”（名称）', 'en-US': 'Duplicate key "gw" (Name)' }],
    ['ref with rule message', at('ref', { value: 'bob', target: 'people.name', ruleMessage: '负责人不存在', ruleMessageI18n: { 'en-US': 'Unknown owner' } }, '/owner'), { 'zh-CN': '负责人不存在：人员 · 姓名 中没有“bob”', 'en-US': 'Unknown owner: "bob" is not in 人员 · 姓名', 'zh-TW': '负责人不存在：人员 · 姓名 中沒有「bob」' }],
    ['ref without rule message', at('ref', { value: 'bob', target: 'nowhere.x' }, '/owner'), { 'en-US': '"bob" is not in nowhere.x' }],
    ['same_set right side', at('same_set', { value: 'v', side: 'right', left: 'devices.name', right: 'x.yml /a' }), { 'en-US': 'Devices · Name must equal x.yml /a: "v" in x.yml /a has no matching record' }],
    ['format', at('format', { value: 'XX', format: 'country' }, '/c'), { 'en-US': 'Not a valid country code (ISO 3166-1, such as US or CN, or tbd)' }],
    ['minimum', at('minimum', { limit: 1000.5, value: 1 }, '/n'), { 'en-US': 'Out of range (must be ≥ 1,000.5)', 'zh-CN': '超出范围（≥ 1,000.5）' }],
    ['unknown keyword', at('if', {}), { 'en-US': 'english fallback', 'zh-CN': 'english fallback' }],
    ['missing params', at('required', {}), { 'en-US': 'english fallback' }],
    ['no keyword', { collection: 'devices', message: 'english fallback' } as any, { 'zh-TW': 'english fallback' }],
  ]
  for (const loc of ['zh-CN', 'en-US', 'zh-TW'] as const) {
    await activateLocale(loc)
    for (const [name, issue, want] of cases) if (want[loc] !== undefined) eq(`issue ${name} (${loc})`, issueText(issue, cols), want[loc])
  }
  await activateLocale('zh-CN')
}
// version diffs: how values are shown, and what a refused restore leads to
eq('value text string', valueText('a b'), 'a b')
eq('value text number', valueText(0), '0')
eq('value text false', valueText(false), 'false')
eq('value text list', valueText([1, { a: 'x' }]), '[1,{"a":"x"}]')
eq('value text null', valueText(null), '')
eq('long: short one line', isLongValue('abc'), false)
eq('long: many characters', isLongValue('x'.repeat(161)), true)
eq('long: many lines', isLongValue('a\nb\nc\nd'), true)
eq('short value cuts lines', shortValue('a\nb\nc\nd\ne'), 'a\nb\nc…')
eq('short value cuts characters', shortValue('测'.repeat(200)), '测'.repeat(160) + '…')
eq('short value of a short one', shortValue('ab'), 'ab')
eq('short hash', shortHash('0123456789abcdef'), '0123456')
eq('restore: secret', restoreStep({ statusCode: 422, code: 'secret_suspected' }), 'secret')
eq('restore: edit', restoreStep({ statusCode: 409, code: 'restore_needs_edit' }), 'edit')
eq('restore: conflict', restoreStep({ statusCode: 409, code: 'conflict' }), 'conflict')
eq('restore: unchanged', restoreStep({ statusCode: 409, code: 'already_current' }), 'unchanged')
eq('restore: refused', restoreStep({ statusCode: 403, code: 'forbidden' }), 'refused')
eq('restore: a block-tier secret is a failure', restoreStep({ statusCode: 422, code: 'secret_detected' }), 'failed')
eq('restore: not found', restoreStep({ statusCode: 404, code: 'not_found' }), 'failed')
// values an old version hid: where they were, and what still needs a decision
eq('pointer', pointerSegments('/ports/1/a~1b'), ['ports', '1', 'a/b'])
eq('pointer of the record', pointerSegments(''), [])
const hcur = { name: 'x', ports: [{ proto: 'tcp' }, { proto: 'udp', key: 'k' }], token: 'now' }
eq('get at path', getAtPath(hcur, ['ports', '1', 'key']), 'k')
eq('get at a missing path', getAtPath(hcur, ['ports', '5', 'key']), undefined)
eq('set a field', setAtPath(hcur, ['token'], 'new').token, 'new')
eq('set leaves the original alone', hcur.token, 'now')
eq('remove a field', Object.keys(setAtPath(hcur, ['token'], undefined)).includes('token'), false)
eq('set a nested field', (setAtPath(hcur, ['ports', '1', 'key'], 'z') as typeof hcur).ports[1].key, 'z')
eq('remove a list element leaves the others in place', (setAtPath(hcur, ['ports', '0'], undefined) as typeof hcur).ports.length, 2)
const hdraft = { name: 'x', ports: [{ proto: 'tcp' }, { proto: '' }] }
eq('nothing entered: both need a decision', unresolvedHidden(['/token', '/ports/1/proto'], {}, hdraft, hdraft), ['/token', '/ports/1/proto'])
eq('entered a value', unresolvedHidden(['/token', '/ports/1/proto'], {}, { ...hdraft, token: 'typed' }, hdraft), ['/ports/1/proto'])
eq('chose', unresolvedHidden(['/token', '/ports/1/proto'], { '/token': 'keep', '/ports/1/proto': 'empty' }, hdraft, hdraft), [])
eq('typed and cleared again is not a decision', unresolvedHidden(['/token'], {}, { ...hdraft, token: undefined }, hdraft), ['/token'])

// audit events as sentences: a role change (and why it was seen), and a sign-in whose claims were cut off
{
  const changed = { time: '', area: 'audit', kind: 'role_changed', from: 'editor', to: 'viewer', auditor_from: false, auditor_to: false, cause: 'config' } as const
  const cases: [string, Parameters<typeof eventSentence>[0], Record<string, string>][] = [
    ['role changed after a config change', changed, { 'en-US': 'role changed from Editor to Viewer (after a rackbook.yml change)', 'zh-CN': '角色由「编辑」变为「只读」（rackbook.yml 修改后）', 'zh-TW': '角色由「編輯」變更為「唯讀」（rackbook.yml 變更後）' }],
    ['role changed at sign-in, now an auditor', { ...changed, to: 'admin', auditor_to: true, cause: 'sign_in' }, { 'en-US': 'role changed from Editor to Admin, now an auditor (seen at sign-in)', 'zh-CN': '角色由「编辑」变为「管理员」，并成为审计员（登录时发现）', 'zh-TW': '角色由「編輯」變更為「管理員」，並成為稽核員（登入時發現）' }],
    ['auditor flag only', { ...changed, to: 'editor', auditor_from: true }, { 'en-US': 'role unchanged (Editor), no longer an auditor (after a rackbook.yml change)', 'zh-CN': '角色不变（编辑），不再是审计员（rackbook.yml 修改后）', 'zh-TW': '角色不變（編輯），不再是稽核員（rackbook.yml 變更後）' }],
    ['role lost', { ...changed, to: 'none', cause: 'sign_in' }, { 'en-US': 'role changed from Editor to No access (seen at sign-in)' }],
    ['unknown cause', { ...changed, cause: 'whatever' }, { 'en-US': 'role changed from Editor to Viewer (whatever)' }],
    ['sign-in with groups cut off', { time: '', area: 'audit', kind: 'login', role: 'viewer', method: 'oidc', groups: 'overage' }, { 'en-US': 'signed in as Viewer (Single sign-on (OIDC)): the identity provider sent too many groups; the ones past the limit were not used' }],
    ['sign-in with both cut off', { time: '', area: 'audit', kind: 'login', role: 'viewer', method: 'oidc', groups: 'overage', app_roles: 'overage' }, { 'en-US': 'signed in as Viewer (Single sign-on (OIDC)): the identity provider sent too many groups; the ones past the limit were not used; the identity provider sent too many app roles; the ones past the limit were not used' }],
    ['plain sign-in is unchanged', { time: '', area: 'audit', kind: 'login', role: 'viewer', method: 'oidc' }, { 'en-US': 'signed in as Viewer (Single sign-on (OIDC))' }],
    ['ssh key proposed', { time: '', area: 'infra', kind: 'ssh_key_proposed', detail: ['name:alice-laptop', 'fingerprint:SHA256:abc', 'client:Example Agent'] }, { 'en-US': 'proposed the SSH key alice-laptop over MCP (SHA256:abc)', 'zh-CN': '通过 MCP 提出了 SSH 公钥 alice-laptop（SHA256:abc）', 'zh-TW': '透過 MCP 提出了 SSH 公鑰 alice-laptop（SHA256:abc）' }],
    ['console finished, cancelled before the run', { time: '', area: 'infra', kind: 'console_finished', host: 'alpha-host', action: 'journal.tail', outcome: 'cancelled' }, { 'en-US': 'the console action “Show logs” on alpha-host ended: cancelled before it started', 'zh-CN': 'alpha-host 上的远程控制台操作“查看日志”已结束：开始前已取消' }],
    ['console finished, lost by a timeout', { time: '', area: 'infra', kind: 'console_finished', host: 'alpha-host', action: 'apt.update', outcome: 'lost', code: 'timeout' }, { 'en-US': 'the console action “Refresh package lists” on alpha-host ended: connection lost (the machine did not answer in time)' }],
    ['console finished, internal', { time: '', area: 'infra', kind: 'console_finished', host: 'alpha-host', action: 'apt.update', outcome: 'internal', code: 'internal' }, { 'en-US': 'the console action “Refresh package lists” on alpha-host ended: internal error (Rackbook hit an internal error)' }],
    ['console finished, refused for another reason', { time: '', area: 'infra', kind: 'console_finished', host: 'alpha-host', action: 'apt.update', outcome: 'refused', code: 'other' }, { 'en-US': 'the console action “Refresh package lists” on alpha-host ended: refused by the machine (another reason)' }],
    ['console refused, cancelled', { time: '', area: 'infra', kind: 'console_refused', host: 'alpha-host', action: 'unit.status', code: 'cancelled' }, { 'en-US': 'was refused the console action “Status” on alpha-host: the browser left first', 'zh-CN': '在 alpha-host 上执行远程控制台操作“状态”被拒绝：浏览器先离开了' }],
    ['console refused, too many sessions', { time: '', area: 'infra', kind: 'console_refused', host: 'alpha-host', action: 'unit.status', code: 'too_many' }, { 'en-US': 'was refused the console action “Status” on alpha-host: too many sessions were open' }],
    ['console refused, not listening with the hub reason', { time: '', area: 'infra', kind: 'console_refused', host: 'alpha-host', action: 'unit.status', code: 'not_listening', reason: 'unknown_host' }, { 'en-US': 'was refused the console action “Status” on alpha-host: the machine was not listening (unknown_host)' }],
    ['console refused, hub unavailable with its detail', { time: '', area: 'infra', kind: 'console_refused', host: 'alpha-host', action: 'unit.status', code: 'hub_unavailable', reason: 'refused' }, { 'en-US': 'was refused the console action “Status” on alpha-host: the hub could not be reached (refused)' }],
    ['console refused, key of another host', { time: '', area: 'infra', kind: 'console_refused', host: 'alpha-host', action: 'unit.status', code: 'host_key', reason: 'not_this_host' }, { 'en-US': 'was refused the console action “Status” on alpha-host: no usable age key for the machine (also another machine’s key)', 'zh-CN': '在 alpha-host 上执行远程控制台操作“状态”被拒绝：没有可用的机器 age 密钥（同时是另一台机器的密钥）' }],
  ]
  for (const loc of ['zh-CN', 'en-US', 'zh-TW'] as const) {
    await activateLocale(loc)
    for (const [name, item, want] of cases) if (want[loc] !== undefined) eq(`event ${name} (${loc})`, eventSentence(item as Parameters<typeof eventSentence>[0]), want[loc])
  }
  await activateLocale('zh-CN')
}

// the role editor's draft (Users → Roles): what an entry is, what the add form builds, and how a draft is edited
{
  for (const [entry, kind] of [
    ['boss@example.com', 'identity'], ['  Boss@Example.com ', 'identity'], ['*@Team.Example.com', 'domain'], ['*', 'any'], ['group:AbC-1', 'group'],
    ['app-role:Rackbook.Admin', 'app-role'], ['APP-ROLE:x', 'app-role'], ['oidc:sub-1', 'oidc'], ['mcphub:alice', 'mcphub'], ['mcphub:*', 'mcphub'],
    ['oauth:corp:bob', 'oauth'], ['oauth:corp:*', 'oauth'], ['local:alice', 'local'],
    ['', ''], ['a*b@x.org', ''], ['*@', ''], ['*@a@b', ''], ['group:', ''], ['oauth:x', ''], ['oauth::bob', ''], ['app-role:', ''], ['app-role:A*', ''], ['oidc:', ''], ['mcphub:', ''],
  ] as const) eq(`kindOf ${JSON.stringify(entry)}`, kindOf(entry), kind)
  eq('entryKey folds ASCII', entryKey(' Boss@Example.COM '), 'boss@example.com')
  eq('entryKey keeps the case of an app role', entryKey('App-Role: Rackbook.Admin'), 'app-role:Rackbook.Admin')
  eq('entryKey of two app roles apart by case', entryKey('app-role:a') === entryKey('app-role:A'), false)

  for (const ch of ['\u202e', '\u202a', '\u2066', '\u2069', '\u200b', '\u200c', '\u200d', '\ufeff', '\u2028', '\u2029', '\u0085', '\u009f']) {
    eq(`kindOf refuses U+${ch.charCodeAt(0).toString(16)}`, kindOf(`boss${ch}@example.com`), '')
    eq(`build refuses U+${ch.charCodeAt(0).toString(16)}`, buildEntry('identity', `boss${ch}@example.com`), { error: 'invisible' })
  }
  eq('kindOf keeps ordinary non-ASCII', kindOf('李雷@example.com'), 'identity')
  eq('build identity', buildEntry('identity', ' a@b.org '), { value: 'a@b.org' })
  eq('build identity with a space', buildEntry('identity', 'a b'), { error: 'spaces' })
  eq('build identity with a wildcard', buildEntry('identity', '*@b.org'), { error: 'wildcard' })
  eq('build empty', buildEntry('identity', '  '), { error: 'empty' })
  eq('build domain', buildEntry('domain', '@Team.org'), { value: '*@Team.org' })
  eq('build domain with a star', buildEntry('domain', '*@team.org'), { value: '*@team.org' })
  eq('build domain with two at signs', buildEntry('domain', 'a@b.org'), { error: 'domain' })
  eq('build any', buildEntry('any', 'ignored'), { value: '*' })
  eq('build group', buildEntry('group', ' 5a3b '), { value: 'group:5a3b' })
  eq('build app role keeps the case', buildEntry('app-role', 'Rackbook.Admin'), { value: 'app-role:Rackbook.Admin' })
  eq('build app role with a wildcard', buildEntry('app-role', 'a*'), { error: 'wildcard' })
  eq('build mcphub everyone', buildEntry('mcphub', '*'), { value: 'mcphub:*' })
  eq('build oidc', buildEntry('oidc', 'sub-1'), { value: 'oidc:sub-1' })
  eq('build oauth', buildEntry('oauth', 'corp:bob'), { value: 'oauth:corp:bob' })
  eq('build oauth without a user', buildEntry('oauth', 'corp'), { error: 'oauth' })
  eq('every kind of the add form builds something that parses', ADD_KINDS.map((k) => ('value' in buildEntry(k, k === 'oauth' ? 'a:b' : k === 'domain' ? 'x.org' : 'v') ? kindOf((buildEntry(k, k === 'oauth' ? 'a:b' : k === 'domain' ? 'x.org' : 'v') as { value: string }).value) : 'fail')), ADD_KINDS)

  const base: Draft = { admin: ['boss@example.com', 'group:ops'], editor: ['*@team.org'], viewer: ['guest@example.com'], auditors: ['audie@example.com'] }
  eq('has an entry by its key', hasEntry(base, 'admin', 'BOSS@example.com'), true)
  eq('add', addEntry(base, 'viewer', 'new@example.com').viewer, ['guest@example.com', 'new@example.com'])
  eq('add twice is one', addEntry(addEntry(base, 'viewer', 'new@example.com'), 'viewer', 'NEW@example.com').viewer, ['guest@example.com', 'new@example.com'])
  eq('add leaves the base alone', base.viewer, ['guest@example.com'])
  eq('remove', removeEntry(base, 'admin', 'group:ops').admin, ['boss@example.com'])
  const moved = moveEntry(base, 'editor', 'viewer', '*@team.org')
  eq('move', [moved.editor, moved.viewer], [[], ['guest@example.com', '*@team.org']])
  eq('move to the same list', moveEntry(base, 'admin', 'admin', 'group:ops'), base)
  eq('the same draft in another order is the same', sameDraft(base, { ...base, admin: ['group:ops', 'boss@example.com'] }), true)
  eq('a different draft', sameDraft(base, moved), false)
  eq('changes', draftChanges(base, moved), [{ list: 'editor', op: 'remove', value: '*@team.org' }, { list: 'viewer', op: 'add', value: '*@team.org' }])
  eq('no changes', draftChanges(base, base), [])
  eq('request body', rolesBody('v1', base, '  hello '), { version: 'v1', roles: { admin: base.admin, editor: base.editor, viewer: base.viewer }, auditors: base.auditors, message: 'hello' })
  eq('request body without a message', 'message' in rolesBody('v1', base, '  '), false)
}

// the remote console: the event stream, the rules for arguments, what a refusal means (lib/infraConsoleLogic.ts)
{
  const ev = (o: unknown) => `data: ${JSON.stringify(o)}\n\n`
  const all = (chunks: string[]) => {
    const p = new SSEParser()
    return [...chunks.flatMap((c) => p.push(c)), ...p.end()]
  }
  const stream = ev({ type: 'started', ref: 'rb-7' }) + ev({ type: 'output', data: 'a\nb' }) + ev({ type: 'wait' }) + ev({ type: 'done', ok: true, exit: 0 })
  eq('sse whole', all([stream]).map((e) => e.type), ['started', 'output', 'wait', 'done'])
  eq('sse in one-byte chunks', all([...stream]).map((e) => e.type), ['started', 'output', 'wait', 'done'])
  eq('sse keeps the newline inside the data', (all([ev({ type: 'output', data: 'a\nb' })])[0] as { data: string }).data, 'a\nb')
  eq('sse cut in the middle of an event waits', new SSEParser().push('data: {"type":"wait"}'), [])
  eq('sse CRLF', all(['data: {"type":"wait"}\r\n\r\n']).length, 1)
  eq('sse CRLF split between chunks', all(['data: {"type":"wait"}\r', '\n\r', '\n']).length, 1)
  eq('sse comment and other fields are ignored', all([': hi\nevent: x\nid: 3\ndata: {"type":"wait"}\n\n']).length, 1)
  eq('sse data without the space', all(['data:{"type":"wait"}\n\n']).length, 1)
  eq('sse several data lines are one event', all(['data: {"type":\ndata: "wait"}\n\n']).length, 1)
  eq('sse not JSON is dropped', all(['data: nope\n\n', ev({ type: 'wait' })]).length, 1)
  eq('sse an object without a type is dropped', all([ev({ ok: true }), ev([1]), ev('x')]).length, 0)
  eq('sse the last event without an empty line', all(['data: {"type":"wait"}\n']).length, 1)
  eq('sse empty', all(['']), [])
  eq('sse unicode in output', (all([ev({ type: 'output', data: '重启 ✓' })])[0] as { data: string }).data, '重启 ✓')

  eq('unit ok', unitError('nginx.service'), null)
  eq('unit with @ and dash', unitError('getty@tty1.service'), null)
  eq('unit trimmed', unitError('  ssh.service '), null)
  eq('unit missing', unitError(''), 'unit_required')
  eq('unit optional and empty', unitError('', { optional: true }), null)
  eq('unit without a type', unitError('nginx'), 'unit_invalid')
  eq('unit with a wrong type', unitError('nginx.conf'), 'unit_invalid')
  eq('unit with a leading dash', unitError('-x.service'), 'unit_invalid')
  eq('unit with a backslash', unitError('a\\x2d.service'), 'unit_invalid')
  eq('unit with a space', unitError('a b.service'), 'unit_invalid')
  eq('unit 200 characters before the type', unitError('a'.repeat(201) + '.service'), 'unit_invalid')
  eq('unit 200 characters before the type, the limit', unitError('a'.repeat(200) + '.service'), null)
  eq('restart wants a service', unitError('cron.timer', { serviceOnly: true }), 'service_only')
  eq('restart a service', unitError('cron.service', { serviceOnly: true }), null)
  eq('status of a timer', unitError('cron.timer'), null)
  eq('lines default', linesError(''), null)
  eq('lines 1', linesError('1'), null)
  eq('lines 1000', linesError('1000'), null)
  eq('lines 0', linesError('0'), 'lines_invalid')
  eq('lines 1001', linesError('1001'), 'lines_invalid')
  eq('lines text', linesError('12a'), 'lines_invalid')
  eq('lines fraction', linesError('1.5'), 'lines_invalid')
  eq('lines negative', linesError('-3'), 'lines_invalid')
  eq('priority names and digits', ['', 'err', 'debug', '0', '7'].map(priorityOk), [true, true, true, true, true])
  eq('priority unknown', ['8', 'error', '07', 'ERR'].map(priorityOk), [false, false, false, false])
  eq('journal arguments, nothing filled in', journalArgs({ lines: '', unit: '', priority: '' }), {})
  eq('journal arguments, all', journalArgs({ lines: ' 50 ', unit: ' ssh.service', priority: 'err' }), { lines: 50, unit: 'ssh.service', priority: 'err' })

  eq('refusal by a configuration run', failureKey({ code: 'refused', reason: 'config_run' }), 'config_run')
  eq('refusal in the cool-down', failureKey({ code: 'refused', reason: 'cooldown' }), 'cooldown')
  eq('refusal, another action running', failureKey({ code: 'refused', reason: 'console_busy' }), 'console_busy')
  eq('refusal, session ending', failureKey({ code: 'refused', reason: 'ending' }), 'ending')
  eq('refusal for another reason', failureKey({ code: 'refused', reason: 'other' }), 'refused')
  eq('refusal without a reason', failureKey({ code: 'refused' }), 'refused')
  eq('a reason without a refusal is not a refusal', failureKey({ code: 'failed', reason: 'config_run' }), 'failed')
  eq('failure codes', ['denied', 'busy', 'timeout', 'failed', 'not_found', 'bad_request', 'internal'].map((code) => failureKey({ code })), ['denied', 'busy', 'timeout', 'failed', 'not_found', 'bad_request', 'internal'])
  eq('an unknown failure code', failureKey({ code: 'nonsense' }), 'other')
  eq('no error object', failureKey(undefined), 'failed')

  const err = (code: string, body: Record<string, unknown> = {}, message = 'm', unreachable = false) => ({ code, message, body, unreachable })
  const codes = ['fresh_signin_required', 'fresh_signin_unavailable', 'not_listening', 'busy', 'read_only', 'audit_unavailable', 'confirm_required', 'hub_unavailable', 'too_many']
  eq('error keys', codes.map((c) => errorKey(err(c))), codes)
  eq('host key missing', errorKey(err('host_key', { reason: 'missing' })), 'host_key_missing')
  eq('host key not in the rule', errorKey(err('host_key', { reason: 'not_in_sops_rule' })), 'host_key_not_in_sops_rule')
  eq('host key of another host', errorKey(err('host_key', { reason: 'not_this_host' })), 'host_key_not_this_host')
  eq('host key, another reason', errorKey(err('host_key', { reason: 'x' })), 'host_key')
  eq('unknown error code', errorKey(err('strange')), 'other')
  eq('unreachable server', errorKey(err('unreachable', {}, 'm', true)), 'unreachable')
  eq('detail: the reason and the message', errorDetail(err('agent_refused', { reason: 'wrong_nonce' }, 'no answer')), 'wrong_nonce · no answer')
  eq('detail: the same text once', errorDetail(err('hub_unavailable', { detail: 'refused' }, 'refused')), 'refused')

  const pk = readPackages({ packages: [{ name: 'a', current: '1', candidate: '2', origin: 'x' }, { name: 'b', candidate: '3' }, { nope: 1 }, null], total: 9, more: true })
  eq('packages', pk, { rows: [{ name: 'a', current: '1', candidate: '2', origin: 'x' }, { name: 'b', current: '', candidate: '3', origin: '' }], total: 9, more: true })
  eq('packages without more', readPackages({ packages: [] }), { rows: [], total: undefined, more: false })
  eq('no packages in the result', readPackages({ note: 'rebooting' }), null)
  eq('no result', readPackages(undefined), null)

  eq('output kept', appendOutput({ text: 'ab', cut: false }, 'cd', 10), { text: 'abcd', cut: false })
  eq('output keeps the end', appendOutput({ text: 'abcd', cut: false }, 'efg', 5), { text: 'cdefg', cut: true })
  eq('output stays cut', appendOutput({ text: 'x', cut: true }, 'y', 10), { text: 'xy', cut: true })
  eq('seconds', [secondsText(120), secondsText(9400), secondsText(12600), secondsText(95000)], ['0.1', '9.4', '13', '95'])
  eq('sign-in link', freshSignInUrl('/infra/hosts/a b?x=1'), '/auth/oidc/start?fresh=1&return=%2Finfra%2Fhosts%2Fa%20b%3Fx%3D1')
  eq('fresh now', stillFresh({ fresh: true }, 5), true)
  eq('fresh until later', stillFresh({ fresh: true, freshUntil: new Date(1000).toISOString() }, 500), true)
  eq('fresh until it passed', stillFresh({ fresh: true, freshUntil: new Date(1000).toISOString() }, 1500), false)
  eq('not fresh', stillFresh({ fresh: false, freshUntil: new Date(9999999).toISOString() }, 5), false)
  const info = { state: 'listening', fresh: true, maxAgeSeconds: 43200, actions: [{ name: 'unit.status', cancellable: true }, 'apt.upgrade', { name: 'apt.update', cancellable: false }] } as const
  eq('offered actions', [...(offeredActions(info as never) ?? [])], ['unit.status', 'apt.upgrade', 'apt.update'])
  eq('no catalog offers everything', offeredActions({ state: 'listening', fresh: true, maxAgeSeconds: 43200 }), undefined)
  eq('cancellable by the catalog', [isCancellable(info as never, 'unit.status'), isCancellable(info as never, 'apt.update'), isCancellable(info as never, 'apt.upgrade'), isCancellable(info as never, 'system.reboot')], [true, false, false, false])
  eq('cancellable without a catalog', [isCancellable(undefined, 'journal.tail'), isCancellable(undefined, 'packages.repair')], [true, false])

  // the audit events of the console as sentences
  const cases: [string, Parameters<typeof eventSentence>[0], Record<string, string>][] = [
    ['console started', { time: '', area: 'infra', kind: 'console_started', host: 'alpha-host', action: 'unit.restart', detail: ['args:{"unit":"nginx.service"}', 'commit:a1b2c3d'] }, { 'en-US': 'started the console action “Restart” on alpha-host ({"unit":"nginx.service"})', 'zh-CN': '在 alpha-host 上开始了远程控制台操作“重启服务”（{"unit":"nginx.service"}）', 'zh-TW': '在 alpha-host 上開始了遠端主控台操作「重啟服務」（{"unit":"nginx.service"}）' }],
    ['console started without arguments', { time: '', area: 'infra', kind: 'console_started', host: 'alpha-host', action: 'system.reboot', detail: ['args:{}'] }, { 'en-US': 'started the console action “Reboot” on alpha-host' }],
    ['console finished ok', { time: '', area: 'infra', kind: 'console_finished', host: 'alpha-host', action: 'apt.upgrade', outcome: 'ok' }, { 'en-US': 'the console action “Install upgrades” on alpha-host ended: succeeded', 'zh-CN': 'alpha-host 上的远程控制台操作“安装升级”已结束：成功' }],
    ['console finished refused', { time: '', area: 'infra', kind: 'console_finished', host: 'alpha-host', action: 'apt.update', outcome: 'refused', code: 'config_run' }, { 'en-US': 'the console action “Refresh package lists” on alpha-host ended: refused by the machine (a configuration run was in progress)' }],
    ['console finished with an unknown action', { time: '', area: 'infra', kind: 'console_finished', host: 'h', action: 'x.y', outcome: 'weird' }, { 'en-US': 'the console action “x.y” on h ended: weird' }],
    ['console refused, stale sign-in', { time: '', area: 'infra', kind: 'console_refused', host: 'alpha-host', action: 'unit.status', code: 'fresh_signin_required' }, { 'en-US': 'was refused the console action “Status” on alpha-host: sign-in too old', 'zh-CN': '在 alpha-host 上执行远程控制台操作“状态”被拒绝：登录时间太久' }],
    ['console refused by the agent', { time: '', area: 'infra', kind: 'console_refused', host: 'alpha-host', action: 'unit.status', code: 'agent_refused:no_answer' }, { 'en-US': 'was refused the console action “Status” on alpha-host: the machine refused the connection (no_answer)' }],
  ]
  for (const loc of ['zh-CN', 'en-US', 'zh-TW'] as const) {
    await activateLocale(loc)
    for (const [name, item, want] of cases) if (want[loc] !== undefined) eq(`event ${name} (${loc})`, eventSentence(item as Parameters<typeof eventSentence>[0]), want[loc])
  }
  await activateLocale('zh-CN')
}

// the fresh sign-in: what the server says, and where each method renews it
{
  const sso = freshNeed({ error: 'fresh_signin_required', method: 'sso', signin: '/auth/oidc/start?fresh=1&return=/', maxAgeSeconds: 43200 })
  eq('fresh need sso', sso?.method, 'sso')
  eq('fresh sso url', sso && freshUrl(sso, '/admin/roles?x=1'), '/auth/oidc/start?fresh=1&return=%2Fadmin%2Froles%3Fx%3D1')
  eq('fresh sso renews elsewhere', sso && renewsInPlace(sso), false)
  const local = freshNeed({ method: 'local', signin: '/auth/local/reauth?return=%2F', maxAgeSeconds: 43200 })
  eq('fresh local url', local && freshUrl(local, '/admin/accounts'), '/auth/local/reauth?return=%2Fadmin%2Faccounts')
  const pk = freshNeed({ method: 'passkey', signin: '/auth/passkey/fresh' })
  eq('fresh passkey in place', pk && renewsInPlace(pk), true)
  eq('fresh default window', pk?.maxAgeSeconds, 43200)
  eq('fresh window in hours', pk && freshWindow(pk), { count: 12, unit: 'hour' })
  eq('fresh window in minutes', freshWindow({ maxAgeSeconds: 900 }), { count: 15, unit: 'minute' })
  eq('fresh window, not a whole number of hours', freshWindow({ maxAgeSeconds: 5400 }), { count: 90, unit: 'minute' })
  eq('fresh window, at least a minute', freshWindow({ maxAgeSeconds: 10 }), { count: 1, unit: 'minute' })
  eq('fresh no method', freshNeed({ signin: '/auth/oidc/start' }), null)
  eq('fresh unknown method', freshNeed({ method: 'token', signin: '/auth/oidc/start' }), null)
  eq('fresh other place', freshNeed({ method: 'sso', signin: 'https://evil.example/auth/oidc/start' }), null)
  eq('fresh wrong path for method', freshNeed({ method: 'local', signin: '/auth/oidc/start' }), null)
  eq('fresh prefix lookalike', freshNeed({ method: 'passkey', signin: '/auth/passkey/fresh-evil' }), null)
  eq('fresh nothing', freshNeed(null), null)
  eq('fresh return of another site', safeReturnPath('//evil.example'), '/')
  eq('fresh return of the auth pages', safeReturnPath('/auth/login'), '/')
  eq('fresh return of a page', safeReturnPath('/infra/hosts/a'), '/infra/hosts/a')
}

// where a saved infra change stands on a host
{
  const savedAt = Date.parse('2026-01-01T12:00:00Z')
  const commit = 'b'.repeat(40)
  const old = 'a'.repeat(40)
  const save: SaveMark = { commit, savedAt, headBefore: old, receivedBefore: '2026-01-01T11:59:00Z' }
  const ok: StatusView = { hub: 'ok', head: commit }
  const host = (appliedCommit: string | undefined, result: string, receivedAt: string, behind: boolean): HostSnapshot => ({ behind, report: { appliedCommit, result, receivedAt } })
  const later = '2026-01-01T12:01:00Z'
  const earlier = '2026-01-01T11:59:00Z'
  eq('apply: the saved commit', applyState(save, ok, host(commit, 'ok', later, false)), 'applied')
  eq('apply: a short saved commit', applyState(save, ok, host(commit.slice(0, 7), 'ok', later, false)), 'applied')
  eq('apply: still behind', applyState(save, ok, host(old, 'ok', later, true)), 'waiting')
  eq('apply: not behind a head that is still old', applyState(save, { hub: 'ok', head: old }, host(old, 'ok', later, false)), 'waiting')
  eq('apply: not behind, head past the save, report after it', applyState(save, { hub: 'ok', head: 'c'.repeat(40) }, host('c'.repeat(40), 'ok', later, false)), 'applied')
  eq('apply: not behind, but the report is from before', applyState(save, ok, host(old, 'ok', earlier, false)), 'waiting')
  eq('apply: not behind after a failed sync', applyState(save, { ...ok, repoError: 'x' }, host(old, 'ok', later, false)), 'waiting')
  eq('apply: head unknown before the save', applyState({ commit, savedAt }, { hub: 'ok', head: 'c'.repeat(40) }, host(old, 'ok', later, false)), 'waiting')
  for (const bad of ['failed', 'rejected', 'unreachable']) {
    eq(`apply: ${bad} after the save`, applyState(save, ok, host(old, bad, later, true)), 'failed')
    eq(`apply: an old ${bad}`, applyState(save, ok, host(old, bad, earlier, true)), 'waiting')
  }
  eq('apply: failed for the saved commit', applyState(save, ok, host(commit, 'failed', earlier, false)), 'failed')
  eq('apply: the report seen before the save, with a slow browser clock', applyState({ ...save, savedAt: savedAt - 3600_000 }, ok, host(old, 'failed', earlier, true)), 'waiting')
  eq('apply: no report', applyState(save, ok, { behind: false }), 'no_report')
  eq('apply: host not listed', applyState(save, ok, undefined), 'no_report')
  eq('apply: hub stale', applyState(save, { hub: 'stale' }, host(commit, 'ok', later, false)), 'unavailable')
  eq('apply: status failed to load', applyState(save, 'error', undefined), 'unavailable')
  eq('apply: status loading', applyState(save, 'loading', undefined), 'waiting')
}

// where a host stands without a save to go by (the SSH keys page)
{
  const now: StatusView = { hub: 'ok', head: 'abcdef0123' }
  const on = (result: string, behind: boolean, appliedCommit = 'abcdef0123'): HostSnapshot => ({ behind, report: { result, appliedCommit } })
  const at = (host: HostSnapshot | undefined, status: StatusView = now, list = { head: 'abcdef0123', managed: true }) => hostState(status, host, list)
  eq('host on main', at(on('ok', false)), 'applied')
  eq('host unchanged on main', at(on('unchanged', false)), 'applied')
  eq('host behind', at(on('ok', true)), 'waiting')
  eq('host behind after a failure', at(on('failed', true, '1111111')), 'last_failed')
  eq('host behind and unreachable', at(on('unreachable', true, '1111111')), 'waiting')
  eq('host failed on main', at(on('failed', false)), 'failed')
  eq('host on main, hub not reached', at(on('unreachable', false)), 'applied')
  eq('host on main, bundle rejected', at(on('rejected', false)), 'applied')
  eq('applied commit unknown', at({ ...on('ok', true), commitUnknown: true }), null)
  eq('host that only verifies', at(on('verified', true, '')), null)
  eq('nothing applied yet, not behind', at(on('ok', false, '')), 'waiting')
  eq('host without a report', at({ behind: false }), null)
  eq('unknown host', at(undefined), null)
  eq('host not managed', at(on('ok', false), now, { head: 'abcdef0123', managed: false }), null)
  eq('list of an older commit', at(on('ok', false), { ...now, head: '2222222' }), null)
  // with the save still the head, the answer is the saved notice's
  {
    const mark: SaveMark = { commit: 'abcdef0123', savedAt: 1000, receivedBefore: new Date(500).toISOString() }
    const after = (result: string, ms: number): HostSnapshot => ({ behind: true, report: { appliedCommit: '1111111', result, receivedAt: new Date(ms).toISOString() } })
    const list = { head: 'abcdef0123', managed: true }
    eq('failed before the save', hostState(now, after('failed', 500), list, mark), 'waiting')
    eq('failed after the save', hostState(now, after('failed', 2000), list, mark), 'failed')
    eq('failed after the save, not managed', hostState(now, after('failed', 2000), { ...list, managed: false }, mark), null)
    eq('a newer head than the save', hostState({ ...now, head: '2222222' }, after('failed', 2000), { ...list, head: '2222222' }, mark), 'last_failed')
  }
  eq('list head unknown', hostState(now, on('ok', false), { managed: true }), null)
  eq('stale hub', at(on('ok', false), { ...now, hub: 'stale' }), null)
  eq('failed sync', at(on('ok', false), { ...now, repoError: 'x' }), null)
  eq('no head', at(on('ok', false), { hub: 'ok' }), null)

  eq('key kinds', ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com', 'ssh-rsa'].map(keyKind), ['ed25519', 'ecdsa', 'sk', 'sk', null])
}

// the drafts kept over a renewal of the sign-in
{
  const now = 1_000_000_000
  const raw = encodeDraft('me', '/infra/groups', 'base1', { changes: [] }, now)
  eq('draft back', decodeDraft(raw, 'me', '/infra/groups', now + 1000), { base: 'base1', data: { changes: [] } })
  eq('draft of another user', decodeDraft(raw, 'you', '/infra/groups', now), null)
  eq('draft of another page', decodeDraft(raw, 'me', '/infra/ssh-keys', now), null)
  eq('draft too old', decodeDraft(raw, 'me', '/infra/groups', now + DRAFT_TTL_MS + 1), null)
  eq('draft from the future', decodeDraft(raw, 'me', '/infra/groups', now - 1), null)
  eq('draft not JSON', decodeDraft('{', 'me', '/infra/groups', now), null)
  eq('draft not an object', decodeDraft('[1]', 'me', '/infra/groups', now), null)
  eq('draft base not text', decodeDraft(JSON.stringify({ user: 'me', path: '/p', at: now, base: 1 }), 'me', '/p', now), null)

  const changes = [{ host: 'a', group: 'g', member: true }]
  eq('groups draft', parseGroups({ base: 'b', data: { changes } }, ['g'], ['a']), changes)
  eq('groups draft, group gone', parseGroups({ base: 'b', data: { changes } }, ['h'], ['a']), null)
  eq('groups draft, host gone', parseGroups({ base: 'b', data: { changes } }, ['g'], []), null)
  eq('groups draft, wrong type', parseGroups({ base: 'b', data: { changes: [{ host: 'a', group: 'g', member: 'yes' }] } }, ['g'], ['a']), null)

  const list: SSHList = { base: 'b', rows: [{ name: 'k', key: 'ssh-ed25519 AAAA', type: 'ssh-ed25519', fingerprint: 'SHA256:x', fresh: true, removed: false }], hosts: ['a'], was: [] }
  eq('ssh changes', sshChanges(list), 2)
  const add = { ...emptyAdd, line: 'ssh-ed25519 AA', name: 'n' }
  const kept = keepSSH(list, add)
  eq('ssh draft', parseSSH({ base: 'b', data: kept.data }, ['a']), { list, add })
  eq('ssh draft, host gone', parseSSH({ base: 'b', data: kept.data }, []), null)
  eq('ssh draft, bad row', parseSSH({ base: 'b', data: { add: emptyAdd, list: { rows: [{ name: 1 }], hosts: [], was: [] } } }, []), null)
  const asked = { ...add, proposed: 'ssh-ed25519 AA' }
  const marked: SSHList = { ...list, rows: [{ ...list.rows[0], proposed: true }] }
  eq('ssh draft keeps the proposed mark', parseSSH({ base: 'b', data: keepSSH(marked, asked).data }, ['a']), { list: marked, add: asked })
  eq('ssh draft, proposed key not text', parseSSH({ base: 'b', data: { list: null, add: { ...emptyAdd, proposed: true } } }, []), null)
  eq('ssh draft, proposed mark not a flag', parseSSH({ base: 'b', data: { add: emptyAdd, list: { rows: [{ ...list.rows[0], proposed: 'yes' }], hosts: [], was: [] } } }, []), null)
  eq('a proposed mark alone is not a pending key', addPending({ ...emptyAdd, proposed: 'ssh-ed25519 AA' }), false)

  const key = 'ssh-ed25519 AAAA'
  const row = (fresh: boolean, removed = false) => ({ name: 'k', key: `${key} someone@host`, fresh, removed })
  eq('same key', [sameKey(`  ${key}\tcomment\n`, key), sameKey(key, 'ssh-ed25519 AAAB')], [true, false])
  eq(
    'proposed key, by the mark or by a waiting proposal',
    [isProposed(key, `${key} c`, []), isProposed(`${key} c`, undefined, [{ key }]), isProposed(key, 'ssh-ed25519 AAAB', [{ key: 'ssh-ed25519 AAAC' }]), isProposed(key, undefined, [])],
    [true, true, false, false],
  )
  eq('proposal in the unsaved list', proposalState(key, [row(true)], emptyAdd, false), 'draft')
  eq('proposal in the saved list', proposalState(key, [row(false)], emptyAdd, false), 'saved')
  eq('proposal of a key marked for removal', proposalState(key, [row(false, true)], { line: 'x' }, true), 'saved')
  eq('proposal while the form holds another key', proposalState(key, [], { line: 'ssh-ed25519 AAAB' }, true), 'busy')
  eq('proposal while a name is typed', proposalState(key, [], { line: '' }, true), 'busy')
  eq('proposal while the form holds its key', proposalState(key, [], { line: `${key} c` }, true), 'ready')
  eq('proposal', proposalState(key, [], emptyAdd, false), 'ready')

  const fp = 'SHA256:' + 'aB3+/'.repeat(8) + 'xyz'
  eq('fingerprint alone', fingerprintIn(fp), fp)
  eq('fingerprint in a whole line', fingerprintIn(`256 ${fp} someone@host (ED25519)\n`), fp)
  eq('first of two fingerprints', fingerprintIn(`${fp} SHA256:${'z'.repeat(43)}`), fp)
  eq('no fingerprint', ['', 'SHA256:short', 'MD5:aa:bb', 'ssh-ed25519 AAAA', `sha256:${fp.slice(7)}`].map(fingerprintIn), [null, null, null, null, null])
  eq(
    'key files',
    ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'sk-ssh-ed25519@openssh.com', 'sk-ecdsa-sha2-nistp256@openssh.com'].map(keyFile),
    ['~/.ssh/id_ed25519.pub', '~/.ssh/id_ecdsa.pub', '~/.ssh/id_ed25519_sk.pub', '~/.ssh/id_ecdsa_sk.pub'],
  )

  const priv = keepSSH(null, { ...emptyAdd, line: '-----BEGIN OPENSSH PRIVATE KEY-----\nabc' })
  eq('ssh draft never keeps a private key', [priv.lost, JSON.stringify(priv.data).includes('PRIVATE')], [true, false])

  eq('text with a secret key', textLooksSecret('a: 1\nwifi_password: hunter2\n'), true)
  eq('text with a flow secret', textLooksSecret('x: {token: abc}'), true)
  eq('text with a spaced key', textLooksSecret('api key: abc'), true)
  eq('text with a quoted key', textLooksSecret('"private key": abc'), true)
  eq('text with a commented secret', textLooksSecret('# password: old'), true)
  for (const v of ['note: ghp_' + 'a'.repeat(36), 'db: postgres://u:hunter2@h/db', 'aws_access_key_id: AKIA' + 'A'.repeat(16), 'password_hash: x', 'token_file: x', 'credentials: x', 'k: sk-ant-' + 'a'.repeat(30)]) eq('text with a secret: ' + v.slice(0, 20), textLooksSecret(v), true)
  eq('a refused secret counts', findsSecret([{ code: 'secret.found', severity: 'error' }]), true)
  eq('a confirmation counts', findsSecret([{ code: 'secret.found', severity: 'confirm' }]), true)
  eq('a secret the repository already had does not', findsSecret([{ code: 'secret.found', severity: 'warning' }]), false)
  eq('options alone are not a pending key', addPending({ ...emptyAdd, options: ['verify-required'] }), false)
  eq('an API key in the key box is not kept', keepSSH(null, { ...emptyAdd, line: 'sk-ant-' + 'a'.repeat(30) }).lost, true)
  eq('plain text', textLooksSecret('tailscale_ip: 100.64.0.1\nfeatures: {}\n'), false)

  const specs: FeatureShape[] = [{ name: 'f', settings: [{ name: 'url' }, { name: 'key', secret: true }, { name: 'admin_password' }] }]
  const feature = { target: 'feature' as const, name: 'f', base: 'b', enabled: true, vals: { url: 'u', key: 's3cret', admin_password: 'p' } }
  const k = keepHost(feature, specs, false)
  eq('host draft leaves secrets out', [k.lost, JSON.stringify(k.data).includes('s3cret'), JSON.stringify(k.data).includes('"p"')], [true, false, false])
  eq('host feature draft back', parseHost({ base: 'b', data: k.data }, specs, true), { ...feature, vals: { url: 'u' } })
  eq('host draft with a secret setting put back in', parseHost({ base: 'b', data: feature }, specs, true), null)
  eq('host draft of a feature gone', parseHost({ base: 'b', data: k.data }, [], true), null)
  eq('a partly kept draft says so', [partlyLost({ base: 'b', data: k.data }), partlyLost({ base: 'b', data: keepHost({ target: 'vars', base: 'b', text: 'a: 1' }, specs, false).data })], [k.lost, false])
  eq('host draft after a secret-scan confirmation', keepHost(feature, specs, true), { data: null, lost: true })
  const shape: FeatureShape[] = [{ name: 'f', settings: [{ name: 'name' }, { name: 'hub_token' }, { name: 'key', secret: true }] }]
  const around = { target: 'feature' as const, name: 'f', base: 'b', enabled: true, vals: { name: 'two', hub_token: '(hidden)' } }
  eq('host feature draft beside a value the server hides', keepHost(around, shape, false), { data: { target: 'feature', name: 'f', enabled: true, vals: { name: 'two' } }, lost: false })
  eq('host feature draft with a new value there', keepHost({ ...around, vals: { ...around.vals, hub_token: 'mine' } }, shape, false).lost, true)
  eq('host feature draft with a typed secret setting', keepHost({ ...around, vals: { ...around.vals, key: '(hidden)' } }, shape, false).lost, true)
  eq('host vars draft', keepHost({ target: 'vars', base: 'b', text: 'a: 1' }, specs, false), { data: { target: 'vars', text: 'a: 1' }, lost: false })
  eq('host vars draft with a secret', keepHost({ target: 'vars', base: 'b', text: 'token: x' }, specs, false), { data: null, lost: true })
  const masked = 'a: 1\napi_token: (hidden-1)\n# (hidden-2)\n  - password: (hidden-3)\n'
  eq('host vars draft of a masked file', keepHost({ target: 'vars', base: 'b', text: masked }, specs, false).lost, false)
  eq('host vars draft with a secret beside a placeholder', keepHost({ target: 'vars', base: 'b', text: masked + 'token: x (hidden-1)\n' }, specs, false).lost, true)
  eq('host vars draft where the file is hidden', parseHost({ base: 'b', data: { target: 'vars', text: 'a: 1' } }, specs, false), null)
}

// the demo's host_vars editor answers like the server's
{
  const mock = createInfraMock('')
  const save = (host: string, add: string) => {
    const file = mock.vars(host)!
    const r = mock.post(['hosts', host, 'vars'], { base: file.base, content: file.content + add, preview: true })
    return [r?.status, (r?.body as { error?: string; blocked?: boolean }).error ?? (r?.body as { blocked?: boolean }).blocked]
  }
  for (const add of ['z: 1\n', 'use_token: true\n', 'tokens: []\n', 'api_key: ""\n', 'use_token: False # why\n']) eq(`mock: ${add.trim()} beside a hidden value`, save('beta-host', add), [200, false])
  eq('mock: a new secret beside a hidden value', save('beta-host', 'api_token: abc\n'), [422, 'edit_failed'])
  eq('mock: a value that only starts like a plain one', save('beta-host', 'api_token: trueish\n'), [422, 'edit_failed'])
  eq('mock: a placeholder in a file with nothing hidden', save('alpha-host', 'x: (hidden-1)\n'), [422, 'edit_failed'])
  eq('mock: a secret in a file with nothing hidden asks', save('alpha-host', 'api_token: abc\n'), [200, true])
}

{
  const hosts = [
    { name: 'edge-01', groups: ['managed', 'edge'] },
    { name: 'db-03', groups: ['managed', 'db'] },
    { name: 'gamma-host', groups: [] },
  ]
  const names = (l: { name: string }[]) => l.map((h) => h.name)
  eq('toolbar only for a long list', [manyHosts(4), manyHosts(MANY_HOSTS), manyHosts(MANY_HOSTS + 1)], [false, false, true])
  eq('search by host name, any case', names(filterHosts(hosts, ' EDGE-0 ', [])), ['edge-01'])
  eq('search by group name', names(filterHosts(hosts, 'managed', [])), ['edge-01', 'db-03'])
  eq('every word must match', [matchesHost(hosts[1], 'db 03', []), matchesHost(hosts[1], 'db edge', [])], [true, false])
  eq('any chosen group, in the order given', names(filterHosts(hosts, '', ['db', 'edge'])), ['edge-01', 'db-03'])
  eq('search, group and status together', names(filterHosts(hosts, '0', ['managed'], (h) => h === 'db-03')), ['db-03'])
  eq('a kept host stays in its place', names(filterHosts(hosts, '', [], (h) => h === 'gamma-host', new Set(['edge-01']))), ['edge-01', 'gamma-host'])
  eq('group counts', groupCounts(hosts, []), [['db', 1], ['edge', 1], ['managed', 2]])
  eq('a chosen group without hosts stays', groupCounts(hosts, ['old']).at(-1), ['old', 0])

  const many = Array.from({ length: MANY_HOSTS + 1 }, (_, i) => ({ name: `h-${i}`, groups: [i < 2 ? 'db' : 'edge'] }))
  const db = choose(unfiltered, { groups: ['db'] })
  const short = shownHosts(many.slice(0, MANY_HOSTS), db, () => false)
  eq('a short list is not filtered', [short.toolbar, short.active, short.shown.length], [false, false, MANY_HOSTS])
  const all = shownHosts(many, unfiltered)
  eq('nothing chosen', [all.toolbar, all.active, all.shown.length], [true, false, many.length])
  eq('a chosen group narrows a long list', names(shownHosts(many, db).shown), ['h-0', 'h-1'])
  const kept = keepHosts(db, ['h-5'])
  eq('a changed host stays shown', names(shownHosts(many, kept).shown), ['h-0', 'h-1', 'h-5'])
  eq('a new choice lets kept hosts go', names(shownHosts(many, choose(kept, { text: 'h-' })).shown), ['h-0', 'h-1'])
  eq('a bulk tick takes the shown hosts only', bulkTargets(names(shownHosts(many, db).shown), ['h-1', 'h-7'], true), ['h-0'])
  eq('a bulk untick takes the shown hosts only', bulkTargets(names(shownHosts(many, db).shown), ['h-1', 'h-7'], false), ['h-1'])

  const ticked = ['a', 'b', 'gone']
  eq('hosts a bulk tick changes', bulkTargets(['a', 'c', 'd'], ticked, true), ['c', 'd'])
  eq('hosts a bulk untick changes', bulkTargets(['a', 'c', 'd'], ticked, false), ['a'])
  eq('bulk tick', setTicked(ticked, ['a', 'c'], true), ['a', 'b', 'gone', 'c'])
  eq('bulk untick leaves the hosts not named', setTicked(ticked, ['a', 'c'], false), ['b', 'gone'])
  eq('states counted in order, none left out', tally(['failed', 'applied', 'applied'], ['applied', 'waiting', 'failed']), [['applied', 2], ['failed', 1]])
}

// the page list of the sidebar and the search
{
  type Meta = Parameters<typeof allowedPages>[0]
  const meta = (user: object | null, more: object = {}) => ({ collections: [], user, ...more }) as unknown as Meta
  const ids = (m: Meta) => allowedPages(m).map((p) => p.id)
  const daily = ['dashboard', 'activity']
  const infra = ['hosts', 'sshKeys', 'certs', 'iplists', 'commits']
  const settings = ['users', 'signin', 'tokens', 'types', 'modules']
  eq('pages of a viewer', ids(meta({})), daily)
  eq('pages without sign-in', ids(meta(null)), daily)
  eq('expiring needs an expiry field', ids(meta({}, { collections: [{ expiryField: 'expires' }] })), [...daily, 'expiring'])
  eq('pages of an administrator', ids(meta({ canAdmin: true })), [...daily, ...settings])
  eq('authorized clients need the authorization server', ids(meta({ canAdmin: true }, { oauthServer: true })), [...daily, 'users', 'signin', 'tokens', 'grants', 'types', 'modules'])
  eq('pages of an infra auditor', ids(meta({ canInfra: true })), [...daily, ...infra])
  eq('groups need infra write', ids(meta({ canInfra: true, canInfraWrite: true })), [...daily, 'hosts', 'groups', ...infra.slice(1)])
  eq('the infra entry needs canInfra', [INFRA_ENTRY.allowed(meta({ canAdmin: true })), INFRA_ENTRY.allowed(meta({ canInfra: true }))], [false, true])

  const active = (path: string) => NAV_PAGES.filter((p) => p.active(path)).map((p) => p.id)
  eq('dashboard only at the root', active('/'), ['dashboard'])
  eq('users owns its sub pages', active('/admin/users/roles'), ['users'])
  eq('sign-in owns its sub pages', active('/admin/signin/sso'), ['signin'])
  eq('hosts owns a host page', active('/infra/hosts/a/edit'), ['hosts'])
  eq('another infra page is not hosts', active('/infra/certs'), ['certs'])
  eq('the infra entry covers all of /infra', ['/infra', '/infra/certs', '/infra/hosts/a', '/infrared'].map((p) => INFRA_ENTRY.active(p)), [true, true, true, false])

  eq('folds read back', parseFolded(JSON.stringify([SETTINGS_FOLD, groupFoldKey('settings')])), ['settings', 'collections:settings'])
  eq('no collection group folds Settings', groupFoldKey(SETTINGS_FOLD) === SETTINGS_FOLD, false)
  eq('junk folds nothing', [null, '', 'x', '{"a":1}', '7'].map(parseFolded), [[], [], [], [], []])
  eq('junk entries dropped', parseFolded('["a",1,null]'), ['a'])

  // the page of one host
  const tabPaths = HOST_TABS.map((tab) => hostTabPath('a b', tab))
  eq('the tab addresses', tabPaths, ['/infra/hosts/a%20b', '/infra/hosts/a%20b/edit', '/infra/hosts/a%20b/secrets', '/infra/hosts/a%20b/console'])
  eq('each address opens its tab', tabPaths.map(hostTabOf), [...HOST_TABS])
  eq('the tabs of one host share the page', new Set(tabPaths.map(pageKey)).size, 1)
  eq('another host is another page', pageKey('/infra/hosts/a') === pageKey('/infra/hosts/b'), false)
  eq('sign-in keeps one page', ['/admin/signin', '/admin/signin/sso'].map(pageKey), ['/admin/signin', '/admin/signin'])
  eq('any other page by its path', ['/infra', '/infra/certs', '/c/a/1'].map(pageKey), ['/infra', '/infra/certs', '/c/a/1'])
  const shown = (user: object) => HOST_TABS.filter((tab) => hostTabAllowed(meta(user), tab))
  eq('tabs of an infra admin', shown({ canInfra: true, canInfraWrite: true, canInfraConsole: true }), [...HOST_TABS])
  eq('tabs of a read-only admin', shown({ canInfra: true }), ['overview', 'config', 'secrets'])
  eq('tabs of an auditor', shown({ canInfra: true, infraAuditor: true }), ['overview', 'config'])
  eq('no tabs without infra', shown({ canAdmin: true }), [])
  eq('reveal for an admin, also without writes', revealOffered(meta({ canInfra: true })), true)
  eq('no reveal on a read-only server', revealOffered({ ...meta({ canInfra: true }), readOnly: true }), false)
  eq('no reveal for an auditor', revealOffered(meta({ canInfra: true, infraAuditor: true })), false)

  const gone = { statusCode: 404 }
  const down = { statusCode: 500 }
  eq('an unknown host is not asked about again', [keepAsking(undefined, gone), keepAsking(undefined, down), keepAsking({}, gone), keepAsking(undefined, null)], [false, true, true, true])
  eq('what a failed refresh says', [refreshProblem({}, null), refreshProblem({}, down), refreshProblem({}, gone), refreshProblem(undefined, down)], [null, 'failed', 'gone', null])
  eq('features without a spec', withoutSpec([{ name: 'a' }, { name: 'old' }], [{ name: 'a' }]), [{ name: 'old' }])
  const run = (phase: 'done' | 'lost' | 'ended' | 'stopped' | 'error', ok?: boolean) => runNews({ seq: 1, action: 'apt.upgrade', phase, ...(ok === undefined ? {} : { done: { type: 'done' as const, ok } }) })
  eq('what the end of a run announces', [run('done', true), run('done', false), run('lost'), run('ended'), run('error'), run('stopped')], ['finished', 'failed', 'lost', 'failed', 'failed', null])
  eq('a refusal holds through the read right after it, not a later one', [refusalHolds(1000, 900), refusalHolds(1000, 1500), refusalHolds(1000, 16000)], [true, true, false])
  const refused = { at: 1000, signedInAt: 'old' }
  eq('a refused sign-in stands', [refusedSignInStands(refused, { fresh: true, signedInAt: 'old' }, 2000), refusedSignInStands(refused, { fresh: true, signedInAt: 'new' }, 900), refusedSignInStands(refused, { fresh: false, signedInAt: 'new' }, 2000)], [true, true, true])
  eq('a later fresh sign-in clears the refusal', [refusedSignInStands(refused, { fresh: true, signedInAt: 'new' }, 2000), refusedSignInStands(null, { fresh: false }, 0)], [false, false])
}

// header search
{
  const pages = [
    { title: '令牌', section: '设置', path: '/admin/tokens' },
    { title: 'SSH 密钥', section: '基础设施', path: '/infra/ssh-keys' },
    { title: '主机', section: '基础设施', path: '/infra' },
  ]
  const titles = (q: string) => searchPages(pages, q).map((p) => p.title)
  eq('a page by its path', [titles('TOKEN'), titles('ssh')], [['令牌'], ['SSH 密钥']])
  eq('a page by its section', titles('基础设施'), ['SSH 密钥', '主机'])
  eq('every word must match a page', [titles('infra key'), titles('infra token')], [['SSH 密钥'], []])
  eq('every page for an empty search', titles(' ').length, 3)

  const hosts = [
    { name: 'alpha', groups: ['web'] },
    { name: 'web-01', groups: ['edge'] },
    { name: 'beta', groups: ['web'] },
    { name: 'web-02', groups: [] },
  ]
  const found = (q: string) => searchHosts(hosts, q).map((h) => h.name)
  eq('name matches rank above group matches', found('WEB'), ['web-01', 'web-02', 'alpha', 'beta'])
  eq('every word must match a host', found('web edge'), ['web-01'])
  eq('no hosts for an empty search', found(''), [])

  eq('filter from the address', askedChoice('?q=web%2001&status=failed'), { text: 'web 01', groups: [], status: 'failed' })
  eq('the statuses an address may ask for', ['behind', 'noReport', 'ticked', 'nope'].map((s) => askedChoice(`?status=${s}`).status), ['behind', 'noReport', '', ''])
  eq('no filter asked', askedChoice(''), { text: '', groups: [], status: '' })

  const failed = takeFirst({ at: 'k1', choice: askedChoice('?status=failed') })
  eq('the first address is taken', failed.filtering.choice.status, 'failed')
  eq('the same address is not taken again', takeAsked(failed, { at: 'k1', choice: askedChoice('?status=failed') }) === failed, true)
  eq('a new address is taken', takeAsked(failed, { at: 'k2', choice: askedChoice('?q=a') }).filtering.choice, { text: 'a', groups: [], status: '' })
  eq('leaving for a plain address resets', takeAsked(failed, { at: '', choice: askedChoice('') }).filtering.choice, { text: '', groups: [], status: '' })
  eq('a list without an address keeps its filter', takeAsked(failed) === failed, true)
}

// the home page's list of what needs attention
{
  const hubTime = '2026-01-10T00:00:00Z'
  const hub = { state: 'ok' as const, time: hubTime, ageSeconds: 5 }
  const repo = { branch: 'main', syncedAt: hubTime }
  const report = (result: string, time = '2026-01-09T23:59:00Z') => ({ result, time })
  const host = (name: string, more: object = {}) => ({ name, groups: ['managed'], managed: true, hasVars: true, features: [], behind: false, report: report('ok'), ...more })
  const ok = <T,>(data: T) => ({ state: 'ok' as const, data })
  const calm: Sources = {
    hosts: ok({ hub, repo, hosts: [host('a'), { ...host('unmanaged'), managed: false, report: undefined }] }),
    certs: ok({ hub, certs: [{ name: 'c', owner: 'a', failing: false, notAfter: '2026-02-01T00:00:00Z' }] }),
    check: ok({ ok: true, errors: [] }),
    expiry: ok({ today: '2026-01-10', days: 30, items: [] }),
    modules: ok([{ name: 'm', status: 'ok' as const }]),
  }
  const view = (s: Sources) => attention(s).items.map((i) => [i.level, i.kind, i.count, i.names.join()])
  const all = attention(calm)
  eq('all clear', [all.allClear, all.items, all.checked], [true, [], ['hosts', 'certs', 'check', 'expiry', 'modules']])
  eq('a source not allowed is not mentioned', attention({ check: calm.check }).checked, ['check'])
  for (const key of ['hosts', 'certs', 'check', 'expiry', 'modules'] as const) {
    const loading = attention({ ...calm, [key]: { state: 'loading' } })
    const broken = attention({ ...calm, [key]: { state: 'error' } })
    eq(`no all-clear while ${key} loads`, [loading.allClear, loading.pending], [false, [key]])
    eq(`no all-clear when ${key} fails`, [broken.allClear, broken.failed], [false, [key]])
  }

  const troubled: Sources = {
    hosts: ok({
      hub,
      repo: { ...repo, error: 'fetch failed' },
      hosts: [
        host('new', { report: undefined }),
        host('lag', { behind: true }),
        host('quiet', { behind: true, report: report('ok', '2026-01-08T23:00:00Z') }),
        host('broken', { behind: true, report: report('failed', '2026-01-01T00:00:00Z') }),
        host('refused', { report: report('rejected') }),
        host('received', { report: { ...report('ok', '2026-01-01T00:00:00Z'), receivedAt: hubTime } }),
      ],
    }),
    certs: ok({ hub, certs: [{ name: 'bad', owner: 'a', failing: true }, { name: 'old', owner: 'a', failing: false, notAfter: '2026-01-09T00:00:00Z' }] }),
    check: ok({ ok: false, errors: [{ message: 'x' }, { message: 'y' }] }),
    expiry: ok({ today: '2026-01-10', days: 30, items: [{ id: '1', label: 'soon', status: 'expiring' }, { id: '2', label: 'gone', status: 'expired' }] as never }),
    modules: ok([{ name: 'm', status: 'failed' as const }]),
  }
  eq('every item, most serious first', view(troubled), [
    ['bad', 'repo', 1, ''],
    ['bad', 'hostsFailed', 2, 'broken,refused'],
    ['bad', 'certs', 2, 'bad,old'],
    ['bad', 'check', 2, ''],
    ['bad', 'expired', 1, 'gone'],
    ['bad', 'modules', 1, 'm'],
    ['warn', 'noReport', 1, 'new'],
    ['warn', 'silent', 1, 'quiet'],
    ['warn', 'behind', 1, 'lag'],
    ['warn', 'expiring', 1, 'soon'],
  ])
  eq('where the items lead', attention(troubled).items.map((i) => i.href), ['/infra', '/infra?status=failed', '/infra/certs', '/check', '/expiring', '/modules', '/infra?status=noReport', '/infra', '/infra?status=behind', '/expiring'])

  const stale = { state: 'stale' as const, time: hubTime, ageSeconds: 600 }
  const down = { ...troubled, hosts: ok({ hub: stale, repo, hosts: [host('broken', { report: report('failed') })] }) }
  eq('a hub that is not current hides hosts and certificates', view(down).map((i) => i[1]), ['hub', 'check', 'expired', 'modules', 'expiring'])
  const noFile = { state: 'missing' as const, ageSeconds: 0, unconfigured: true }
  const bare = attention({ ...calm, hosts: ok({ hub: noFile, repo, hosts: [host('a', { report: undefined })] }), certs: ok({ hub: noFile, certs: [] }) })
  eq('no status file is not a problem, and hosts are not mentioned', [bare.allClear, bare.checked], [true, ['check', 'expiry', 'modules']])
  eq('the repository is still reported without a status file', view({ check: calm.check, hosts: ok({ hub: noFile, repo: { ...repo, error: 'x' }, hosts: [] }) }).map((i) => i[1]), ['repo'])
  eq('a commit that is not in the clone is not behind', view({ check: calm.check, hosts: ok({ hub, repo, hosts: [host('old', { behind: true, commitUnknown: true })] }) }), [])

  const q = { data: 1, isError: false, fetchStatus: 'idle', dataUpdatedAt: 1000 }
  const state = (more: object, now = 1000) => sourceOf({ ...q, ...more }, now).state
  eq('a query as a source', [state({}), state({ data: undefined }), state({ isError: true }), state({ isError: true, data: undefined })], ['ok', 'loading', 'error', 'error'])
  eq('paused or old data is not current', [state({ fetchStatus: 'paused' }), state({}, 1000 + MAX_AGE_MS), state({}, 1001 + MAX_AGE_MS)], ['loading', 'ok', 'loading'])
  const list = { data: { hub, repo, hosts: [] }, isError: false, fetchStatus: 'idle' }
  eq('hosts are current only after a good request and from a current hub', [list, { ...list, isError: true }, { ...list, fetchStatus: 'paused' }, { ...list, data: { ...list.data, hub: { ...hub, state: 'stale' as const } } }].map((x) => !!currentHosts(x)), [true, false, false, false])

  eq('the certificates alone report the hub', view({ check: calm.check, certs: ok({ hub: stale, certs: [{ name: 'bad', owner: 'a', failing: true }] }) }).map((i) => i[1]), ['hub'])
}

// renewing a sign-in next to the button pressed
{
  const sso = { error: 'reauth_required', reauth: '/auth/oidc/start?return=%2F' }
  const local = { error: 'reauth_required', reauth: '/auth/local/reauth?return=%2F' }
  eq('renew: the recent sign-in of single sign-on and of a local account', [renewNeed(sso)?.method, renewNeed(local)?.method], ['sso', 'local'])
  eq('renew: the fresh sign-in', renewNeed({ error: 'fresh_signin_required', method: 'passkey', signin: '/auth/passkey/fresh' })?.method, 'passkey')
  eq(
    'renew: a page of another place, a look-alike, no page, another code',
    [
      renewNeed({ error: 'reauth_required', reauth: 'https://evil.example/auth/oidc/start' }),
      renewNeed({ error: 'reauth_required', reauth: '/auth/oidc/started' }),
      renewNeed({ error: 'reauth_required' }),
      renewNeed({ error: 'read_only', reauth: '/auth/oidc/start' }),
    ],
    [null, null, null, null],
  )
  eq('renew: the page the person is on replaces the server’s', freshUrl(renewNeed(sso)!, '/admin/tokens'), '/auth/oidc/start?return=%2Fadmin%2Ftokens')
  eq('which pages say it themselves', ['/admin/tokens', '/infra/x', '/account/local/password', '/oauth/consent', '/administrator'].map(showsOwnRenewal), [true, true, false, false, false])
}

// Change role: one person's own entry
{
  const d: Draft = { admin: ['Ann@x.com', 'group:g'], editor: ['*@example.com', 'local:*'], viewer: ['ann@x.com', '*', 'oidc:x'], auditors: ['bo@example.com'] }
  eq(
    'who can be named',
    [
      canName({ id: 'a@b.c', role: 'viewer' }),
      canName({ id: 'oidc:x', method: 'oidc', role: 'viewer' }),
      canName({ id: 'local:bob', method: 'local', role: 'viewer' }),
      canName({ id: 'local:bob', method: 'oidc', role: 'viewer' }),
      canName({ id: 'group:x', role: 'viewer' }),
      canName({ id: '*', role: 'viewer' }),
    ],
    [true, true, true, false, false, false],
  )
  eq('own entry: the highest list, whatever the case', ownEntry(d, 'ann@x.com'), { role: 'admin', value: 'Ann@x.com' })
  const before = JSON.stringify(d)
  const moved = withPersonRole(d, 'ann@x.com', 'editor')
  eq('move: out of both lists, the spelling kept', [moved.admin, moved.editor, moved.viewer], [['group:g'], ['*@example.com', 'local:*', 'Ann@x.com'], ['*', 'oidc:x']])
  eq('add', withPersonRole(d, 'new@x.com', 'viewer').viewer.at(-1), 'new@x.com')
  eq('remove, auditors untouched', [withPersonRole(d, 'bo@example.com', null).auditors, withPersonRole(d, 'ann@x.com', null).viewer], [['bo@example.com'], ['*', 'oidc:x']])
  eq('the input is not changed', JSON.stringify(d), before)
  eq('wider: domain, then *', [widerEntry(d, [], 'bo@example.com')?.value, widerEntry(d, [], 'zed@y.com')?.value], ['*@example.com', '*'])
  eq('wider: a local account only by local:*, an oidc: id by nothing', [widerEntry(d, [], 'local:bob')?.value, widerEntry(d, [], 'oidc:x')], ['local:*', null])
  eq('wider: * never reaches a local account', widerEntry({ ...d, editor: [] }, [], 'local:bob'), null)
  eq('wider: a legacy editor', widerEntry({ ...d, viewer: [] }, ['old@y.com'], 'old@y.com'), { role: 'editor', value: 'old@y.com', legacy: true })
  const gone = { id: 'gone@y.com', role: 'admin' }
  eq('a role older than the lists reads as outside them: the caller refetches both', [roleOutcome(d, [], { ...gone, id: 'new@z.com' }, null).outside, roleOutcome({ ...d, viewer: [] }, [], { ...gone, role: 'none' }, null).outside], [true, false])

  const lists: Draft = { admin: ['boss@example.com'], editor: ['*@example.com'], viewer: ['v@y.com'], auditors: [] }
  const under = roleOutcome(lists, [], { id: 'boss@example.com', role: 'admin' }, 'viewer')
  eq('lowering under a domain entry stops there', [under.role, under.wider?.value, under.outside], ['editor', '*@example.com', false])
  const group = roleOutcome(lists, [], { id: 'g@y.com', role: 'admin' }, 'viewer')
  eq('a role the lists do not explain stays', [group.role, group.outside, group.maybeClaims], ['admin', true, false])
  eq('an auditor is at least a viewer', roleOutcome(lists, [], { id: 'v@y.com', role: 'viewer', auditor: true }, null).role, 'viewer')
  const claims = { ...lists, admin: ['group:g'] }
  eq('a higher group entry may give more', roleOutcome(claims, [], { id: 'v@y.com', method: 'oidc', role: 'viewer' }, 'editor').maybeClaims, true)
  eq('but not to a local account', roleOutcome(claims, [], { id: 'local:bob', method: 'local', role: 'none' }, 'editor').maybeClaims, false)
  const raise = roleOutcome(lists, [], { id: 'v@y.com', role: 'viewer' }, 'admin')
  eq('a plain raise', raise, { role: 'admin', wider: null, outside: false, maybeClaims: false })

  const people = [
    { id: 'a@x.com', name: 'Ann', role: 'admin' },
    { id: 'b@x.com', name: 'Anton', role: 'viewer' },
    { id: 'c@y.com', role: 'viewer' },
  ]
  eq('people by text and role together', [filterPeople(people, 'an', 'viewer').map((u) => u.id), filterPeople(people, 'X.COM', '').length, filterPeople(people, '', 'viewer').length], [['b@x.com'], 2, 2])
}

// Sign-in settings: what differs, and which folds must be open
{
  const s: SignInSettings = {
    login: { mode: 'dual', sso_only: false },
    local: { passwordless: 'off', password_min_length: 12, invite_ttl: '72h', reset_ttl: '24h', reauth_window: '10m' },
    captcha: { enabled: false, provider: 'image', site_key: '', login: true, links: true, trigger: 'always', threshold: 3 },
    throttle: { max: 10, window: '5m' },
    lock: { enabled: false, duration: '15m', scope: 'ip' },
    nist_cap: 100,
    twofa_limits: { totp_per_day: 10, passkey_path_per_hour: 20 },
    oidc: { issuer: '', client_id: '', scopes: ['openid'], identity_claim: 'email', identity: 'claim', name_claim: 'name', label: '', allowed_tenants: [] },
  }
  eq('changed: nothing', changedKeys(s, structuredClone(s)), [])
  eq('changed: a list and an emptied number', changedKeys(s, { ...s, nist_cap: NaN, oidc: { ...s.oidc, scopes: ['openid', 'email'] } }), ['nist_cap', 'oidc.scopes'])
  eq('a fold is open for a change, a problem or a refusal', [mustOpen(FOLDS.throttle, ['throttle.max'], {}, []), mustOpen(FOLDS.throttle, [], { 'throttle.window': 'duration' }, []), mustOpen(FOLDS.throttle, [], {}, ['throttle.max'])], [true, true, true])
  eq('the tab of a setting or secret', ['oidc.issuer', 'oidc_client_secret', 'captcha_secret', 'throttle.max'].map(isSSOKey), [true, true, false, false])
  eq('and closed otherwise', mustOpen(FOLDS.throttle, ['nist_cap'], {}, ['oidc.scopes']), false)
  const missing = Object.values(FOLDS).flat().filter((k) => k.split('.').reduce<any>((o, p) => o?.[p], s) === undefined)
  eq('every folded key is a setting', missing, [])
}

// From a validation problem to its field
{
  const at = (path: string, keyword?: string, params?: Record<string, unknown>): Issue => ({ collection: 'firewall', id: 'edge', path, rule: 'schema', message: 'm', keyword, params })
  eq('target: the pointer', issueTarget(at('/ports/1/port', 'maximum', { limit: 1 })), ['ports', '1', 'port'])
  eq('target: a missing field', issueTarget(at('', 'required', { missing: ['name', 'x'] })), ['name'])
  eq('target: missing inside a row', issueTarget(at('/ports/0', 'required', { missing: ['port'] })), ['ports', '0', 'port'])
  eq('target: dependentRequired and dependencies', [issueTarget(at('', 'dependentRequired', { property: 'a', missing: ['b'] })), issueTarget(at('', 'dependencies', { missing: ['b'] }))], [['b'], ['b']])
  eq('target: an undeclared field', issueTarget(at('', 'additionalProperties', { properties: ['colour'] })), ['colour'])
  eq('target: none', [issueTarget(at('')), issueTarget({ message: 'm' }), issueTarget(at('', 'required'))], [[], [], []])

  const schema = { type: 'object', properties: { ports: { type: 'array', title: 'Ports', items: { type: 'object', properties: { protocol: { type: 'string', title: 'Protocol' } } } } } }
  for (const [loc, item] of [['zh-CN', '第 2 项'], ['zh-TW', '第 2 項'], ['en-US', 'Item 2']] as const) {
    await activateLocale(loc)
    eq(`place in ${loc}`, issuePlace(at('/ports/1/protocol'), schema), `Ports · ${item} · Protocol`)
  }
  eq('place: none and undeclared', [issuePlace(at(''), schema), issuePlace(at('/other'), undefined)], ['', 'other'])

  const known = new Set(['firewall'])
  eq('can open', canOpen(at('/name'), known), true)
  eq('cannot open', [
    canOpen({ message: 'm' }, known),
    canOpen({ ...at(''), id: '' }, known),
    canOpen({ ...at(''), collection: '.rackbook/tokens.yml' }, known),
    canOpen({ ...at(''), id: '#3', rule: 'yaml' }, known),
    canOpen({ ...at(''), id: 'pass…~1a2b3c4d' }, known),
  ], [false, false, false, false, false])
  eq('a position id of another rule opens', canOpen({ ...at(''), id: '#3' }, known), true)
  eq('href for an editor', problemHref(at('/ports/1/port'), true, known), '/c/firewall/edge/edit?field=%2Fports%2F1%2Fport')
  eq('href for a viewer', problemHref(at('', 'required', { missing: ['name'] }), false, known), '/c/firewall/edge?field=%2Fname')
  eq('href without a field', problemHref(at(''), true, known), '/c/firewall/edge/edit')
  eq('href of a record that cannot be opened', problemHref({ ...at(''), id: '' }, true, known), null)
  eq('the problems of one record', issuesOf([at('/a'), { ...at('/b'), id: 'x' }, { ...at('/c'), collection: 'y' }], 'firewall', 'edge').map((e) => e.path), ['/a'])

  for (const segs of [[], ['a'], ['a/b', 'm~n', '0'], ['~1']]) eq(`toPointer round trip ${segs.join(',')}`, pointerSegments(toPointer(segs)), segs)

  eq('sameData: key order and undefined keys', [sameData({ a: 1, b: [{ c: 2, d: undefined }] }, { b: [{ c: 2 }], a: 1 }), sameData(undefined, undefined)], [true, true])
  eq('"not a secret" counts only when ticked, and only for what was held', [
    holdConfirmed(null, { a: 1 }),
    holdConfirmed({ sent: { a: 1 }, ticked: false }, { a: 1 }),
    holdConfirmed({ sent: { a: 1, b: undefined }, ticked: true }, { a: 1 }),
    holdConfirmed({ sent: { a: 1 }, ticked: true }, { a: 2 }),
  ], [false, false, true, false])
  eq('sameData: differences', [sameData({ a: 1 }, { a: '1' }), sameData([1, 2], [2, 1]), sameData({ a: [] }, {}), sameData([], {}), sameData(null, {}), sameData({ a: false }, {})], [false, false, false, false, false, false])

  await activateLocale('en-US')
  const tree = toErrorSchema(
    [at('', 'required', { missing: ['name'] }), at('/ports/1/protocol', 'maxLength', { limit: 3 }), at('', 'additionalProperties', { properties: ['colour'] }), { ...at('/name'), collection: 'other' }],
    { properties: { name: {}, ...schema.properties } },
    'firewall',
    new Set(['ports']),
  )
  eq('errors at their fields', Object.keys(tree).sort(), ['name', 'ports'])
  eq('a whole-field widget gets the place', [Object.keys(tree.ports), tree.ports.__errors?.[0].startsWith('Item 2 · Protocol: ')], [['__errors'], true])
  const nested = toErrorSchema([at('/ports/1/protocol')], schema, 'firewall')
  eq('else the error stays nested', nested.ports['1'].protocol.__errors, ['m'])
  const twice = toErrorSchema([at('/name'), at('/name')], { properties: { name: {} } }, 'firewall')
  eq('the same message once', twice.name.__errors, ['m'])
  const rows = Array.from({ length: 100 }, (_, i) => at(`/ports/${i}/protocol`))
  const capped = toErrorSchema(rows, schema, 'firewall', new Set(['ports']))
  eq('many messages under one field are cut', capped.ports.__errors?.length, SHOWN_ISSUES + 1)

  eq('a sibling with a longer name', [
    ofSibling('root_router_ip', ['router'], { properties: { router: {}, router_ip: {} } }),
    ofSibling('root_router_ip', ['router'], { properties: { router: { properties: { ip: {} } } } }),
    ofSibling('root_a_0_port_range', ['a', '0', 'port'], { properties: { a: { type: 'array', items: { properties: { port: {}, port_range: {} } } } } }),
  ], [true, false, true])

  // the form library does not validate what it opens with: the check's messages must be at their fields before any change
  const record = { type: 'object', required: ['name'], properties: { name: { type: 'string' }, kind: { type: 'string', enum: ['a'] } } }
  const problems = [at('/kind', 'enum', { allowed: ['a'] }), at('', 'required', { missing: ['name'] })]
  const render = (validated: boolean) =>
    renderToStaticMarkup(
      createElement(Form, {
        schema: record,
        formData: { kind: 'b' },
        validator,
        liveValidate: true,
        extraErrors: toErrorSchema(formIssues(problems, validated, new Set()), record, 'firewall') as ErrorSchema,
        showErrorList: false,
      }),
    )
  const opened = render(false)
  eq('an opened form has the messages', problems.map((p) => opened.includes(issueText(p, [{ name: 'firewall', schema: record }]))), [true, true])
  eq('the form itself reports none on opening', render(true).includes('error-detail'), false)
  await activateLocale('zh-CN')
}

// the console run kept above the tabs of a host
{
  let emit: Parameters<RunAction>[1] = () => {}
  let answer: (finished: boolean) => void = () => {}
  let fail: (e: unknown) => void = () => {}
  let settled = 0
  const store = createConsoleRun(
    (_body, onEvent, signal) =>
      new Promise<boolean>((resolve, reject) => {
        emit = onEvent
        answer = resolve
        fail = reject
        signal.addEventListener('abort', () => reject(new Error('aborted')))
      }),
    () => settled++,
    0,
  )
  const state = () => [store.get().run?.phase, store.get().out.text]

  const first = store.start({ action: 'apt.update' })
  eq('a second start is refused', await store.start({ action: 'journal.tail' }), false)
  emit({ type: 'output', data: 'one ' })
  emit({ type: 'output', data: 'two' })
  await new Promise((r) => setTimeout(r, 10))
  eq('output is kept with nobody watching', state(), ['running', 'one two'])
  emit({ type: 'done', ok: true })
  answer(true)
  eq('it ran', await first, true)
  eq('done with its output', [...state(), settled], ['done', 'one two', 1])

  const stopped = store.start({ action: 'journal.tail' })
  emit({ type: 'output', data: 'x' })
  store.stop()
  await stopped
  eq('stopped keeps what came', state(), ['stopped', 'x'])

  const lost = store.start({ action: 'journal.tail' })
  answer(false)
  await lost
  eq('a stream that just ends is lost', state(), ['lost', ''])

  const refused = store.start({ action: 'apt.update' })
  fail({ code: 'fresh_signin_required', message: 'm', unreachable: false })
  await refused
  eq('a refusal is an error and asks to sign in', [store.get().run?.phase, store.get().run?.error?.code, !!store.get().refusedSignIn], ['error', 'fresh_signin_required', true])

  const broken = store.start({ action: 'apt.update' })
  fail(new TypeError('network'))
  await broken
  eq('a broken stream is lost', state(), ['lost', ''])
}

// ---- the certificate module's page (lib/certMonitors.ts), with the demo's data (dev/mockCerts.ts) --------------------------
{
  const rows: Record<string, unknown>[] = []
  const mock = createCertsMock(100, new Set(), () => rows)
  rows.push(...structuredClone(mock.records))
  const records = (): certs.CertRecord[] => rows.map((data) => ({ id: String(data.name), hash: 'h', data }))
  const view = mock.view()
  const settings = view.settings
  const detail = mock.checks()!
  const module = { name: 'certs', fields: CERT_MODULE_FIELDS }
  const properties = ['name', 'kind', 'purpose', 'expires', 'revoked', 'source', ...Object.keys(CERT_SCHEMA_PROPERTIES)]
  const all = () => certs.certRows({ settings: mock.view().settings, detail: mock.checks(), records: records(), module: 'certs' })
  const list = all()
  const row = (id: string) => all().find((r) => r.id === id)!
  const plan = (id: string, writeNames = false) => certs.applyPlan({ row: row(id), records: records(), module, properties, writeNames })!

  eq('certs demo: 100 monitors', [certs.monitorsOf(settings).length, list.length], [100, 100])
  const go = readFileSync(new URL('../../modsettings/certsreport.go', import.meta.url), 'utf8')
  const codes = (prefix: string) => [...go.matchAll(new RegExp(`\\b${prefix}\\w*\\s*=\\s*"([a-z_]+)"`, 'g'))].map((m) => m[1])
  const missing = (want: string[], got: (string | undefined)[]) => want.filter((c) => !got.includes(c))
  eq('certs demo: every state', missing(codes('Cert'), detail.checks.map((c) => c.state)), [])
  eq('certs demo: every note', missing(codes('Note'), detail.checks.flatMap((c) => c.notes ?? [])), [])
  eq('certs demo: every source error', missing(codes('Err'), detail.checks.flatMap((c) => c.sources.map((s) => s.error))), [])

  const counts = certs.certCounts(list)
  eq('certs counts add up', [counts.all, counts.problem, counts.manual, counts.ok + counts.problem], [100, view.problems, view.toHandOver, 100])
  eq('certs filters match their counts', certs.CERT_FILTERS.map((f) => certs.filterCertRows(list, f, '').length), certs.CERT_FILTERS.map((f) => counts[f]))
  eq('certs problems come first', list.slice(0, counts.problem).every((r) => r.needsAttention), true)
  eq('certs search: names and paths, every word', [certs.filterCertRows(list, 'all', 'GIT.example').map((r) => r.id), certs.filterCertRows(list, 'all', '/srv/certs/cert-www/').map((r) => r.id), certs.certCounts(list, 'nothing-at-all').all], [['cert-git'], ['cert-www'], 0])
  eq('certs filter from the address', [certs.parseCertFilter('manual'), certs.parseCertFilter('x'), certs.parseCertFilter(null)], ['manual', 'all', 'all'])
  eq('certs states', ['cert-shop', 'cert-docs', 'cert-www', 'cert-mail'].map((id) => [row(id).stateKey, row(id).tone]), [['manual_equal', 'muted'], ['manual_differs', 'warn'], ['ok', 'ok'], ['read_failed', 'bad']])
  eq('certs state words', [certs.stateText({ duplicate: 'taken by {other}' }, 'duplicate', 'a$&'), certs.stateText({}, 'new_state')], ['taken by a$&', 'new_state'])
  eq('certs missing file', certs.missingFiles(row('cert-mail').check), ['/srv/certs/cert-mail-removed/fullchain.pem'])
  eq('certs orphans', certs.orphanRecords(records(), settings, 'certs').map((r) => r.id), ['cert-forgotten'])
  eq('certs files without a monitor', certs.unmonitoredFound(detail, settings).map((f) => f.path.split('/')[3]), ['spare', 'unknown', 'broken'])
  eq('certs outdated', [certs.resultsOutdated(detail, view.version), certs.resultsOutdated(detail, 'x'), certs.resultsOutdated(null, 'x')], [false, true, false])

  const candidates = certs.handoverCandidates(all(), records(), false).map((r) => r.id)
  eq('certs handover: matching rows with a file or a connect address', ['cert-shop', 'cert-blog', 'cert-docs', 'cert-cdn', 'cert-wildcard'].map((id) => candidates.includes(id)), [true, true, true, false, false])
  eq('certs handover: none while outdated', certs.handoverCandidates(all(), records(), true), [])
  eq('certs look-alike', certs.lookAlikes(row('cert-wildcard').record!, records()).map((r) => r.id), ['cert-wildcard-old'])
  eq('certs no CDN to confirm with a file or a connect address', [plan('cert-cdn').confirmNoCdn, plan('cert-blog').confirmNoCdn, plan('cert-shop').confirmNoCdn], [true, false, false])
  eq('certs handover of a matching record changes only the source', plan('cert-shop').changes.map((c) => c.field), ['source'])
  eq('certs handover writes the certificate', plan('cert-docs').changes.map((c) => c.field), ['expires', 'not_before', 'serial', 'fingerprint', 'source'])
  eq('certs handover keeps a serial written differently', (() => {
    const r = row('cert-shop')
    const data = { ...r.record!.data, serial: String(r.record!.data.serial).replace(/^0/, '').toLowerCase() }
    return certs.applyPlan({ row: { ...r, record: { ...r.record!, data } }, records: records(), module, properties })!.changes.map((c) => c.field)
  })(), ['source'])
  eq('certs accept: which states', ['cert-relay', 'cert-git', 'cert-firewall', 'cert-ldap', 'cert-crm', 'cert-staging', 'cert-vpn', 'cert-www'].map((id) => certs.canAccept(row(id))), [true, true, true, true, true, false, false, false])
  eq('certs accept: names are written only when asked', [plan('cert-git').namesDiffer, plan('cert-git').canWriteNames, plan('cert-git').data.san, plan('cert-git', true).data.san], [true, true, ['git.example.org'], ['git.example.org', 'registry.example.org']])
  eq('certs accept: issuer without a CA record', [plan('cert-crm').blocked, plan('cert-wiki').blocked, plan('cert-wiki').data.issuer], ['issuer_missing', undefined, 'example-g2'])
  eq('certs accept: self-signed follows the certificate', [plan('cert-ldap').data.self_signed, plan('cert-ldap').data.source], [true, 'certs'])
  eq('certs accept: only fields of the schema', Object.keys(certs.applyPlan({ row: row('cert-relay'), records: records(), module, properties: ['expires', 'source'] })!.data).filter((k) => !(k in row('cert-relay').record!.data)), [])
  const ca = new URLSearchParams(certs.newCaQuery(row('cert-crm').cert!, properties))
  eq('certs new CA record', [ca.get('kind'), ca.get('name'), certs.parseDN(ca.get('subject')!).O], ['ca', 'Other CA G2', 'Other Authority'])

  const unknown = certs.unmonitoredFound(detail, settings).find((f) => !f.suggest && f.info)!
  const query = new URLSearchParams(certs.newRecordQuery(unknown.info!, properties, records()))
  const schema = { san: { type: 'array' }, self_signed: { type: 'boolean' }, subject: { type: 'string' }, issuer: { type: 'string' } }
  eq('certs new record is prefilled with every name', prefillData(query, schema), { subject: 'unknown.example.org', san: ['unknown.example.org', 'www.unknown.example.org'], issuer: 'example-r3' })
  eq('prefill: booleans, lists, unknown and skipped names', prefillData(new URLSearchParams('self_signed=true&san=a&nope=1&_return=/x&subject=b'), { ...schema, _return: {} }, '_return'), { self_signed: true, san: ['a'], subject: 'b' })
  eq('prefill: a boolean that is neither', prefillData(new URLSearchParams('self_signed=yes&toString=1'), schema), {})

  // accepting never records what the module would not trust, or guess between two certificates
  eq('certs accept: an untrusted certificate is refused', [row('cert-portal').untrusted, row('cert-portal').nameUncovered, plan('cert-portal').blocked, plan('cert-git').blocked], [true, true, 'untrusted', undefined])
  eq('certs accept: different certificates are refused', [row('cert-share').mixed, plan('cert-share').blocked, row('cert-git').mixed], [true, 'mixed', false])

  const draft2 = (more: Partial<certs.MonitorDraft>): certs.MonitorDraft => ({ record: 'cert-spare', files: [], online: [], ...more })
  // names the report cut short are not compared here
  const cut = (id: string) => {
    const r = row(id)
    const all = Array.from({ length: 25 }, (_, i) => `n${String(i).padStart(2, '0')}.example.org`)
    const record = { ...r.record!, data: { ...r.record!.data, san: all } }
    return certs.applyPlan({ row: { ...r, record, cert: { ...r.cert!, names: all.slice(0, 20), more_names: 5 } }, records: records(), module, properties, writeNames: true })!
  }
  eq('certs cut names: the module matched them', [cut('cert-shop').namesDiffer, (cut('cert-shop').data.san as string[]).length], [false, 25])
  eq('certs cut names: the module found a difference', [cut('cert-git').namesDiffer, cut('cert-git').canWriteNames, (cut('cert-git').data.san as string[]).length], [true, false, 25])

  eq('certs handover: the CDN question is not answered for several', certs.handoverCandidates(all().map((r) => (r.id === 'cert-shop' ? { ...r, monitor: { record: r.id, online: [{ host: 'a.example.org', connect: '192.0.2.1' }, { host: 'b.example.org' }] } } : r)), records(), false).some((r) => r.id === 'cert-shop'), false)
  eq('certs failed sources', certs.failedSources(row('cert-mail').check).map((s) => s.error), ['file_missing'])

  // accepted or handed over after the check: the row waits for the next one
  const before = rows.map((r) => ({ ...r }))
  for (const id of ['cert-relay', 'cert-ldap', 'cert-wiki']) Object.assign(rows.find((r) => r.name === id)!, plan(id).data)
  eq('certs accepted: waiting, without the button', ['cert-relay', 'cert-ldap', 'cert-wiki'].map((id) => [row(id).waiting, certs.canAccept(row(id)), row(id).needsAttention]), [[true, false, false], [true, false, false], [true, false, false]])
  Object.assign(rows.find((r) => r.name === 'cert-git')!, plan('cert-git').data)
  eq('certs accepted without the names: they can still be written', [row('cert-git').waiting, certs.canAccept(row('cert-git'))], [false, true])
  Object.assign(rows.find((r) => r.name === 'cert-shop')!, plan('cert-shop').data)
  eq('certs handed over: the row waits', [row('cert-shop').waiting, row('cert-shop').tone], [true, 'muted'])
  rows.splice(0, rows.length, ...before)

  // the editor's guards
  eq('certs editor: the wrong input of an address', certs.draftErrors(draft2({ online: [{ ...certs.emptyOnline('x.example.org'), connect: 'a b' }, { ...certs.emptyOnline('y.example.org'), port: 'p' }] }), [], undefined).map((e) => e.part), ['connect', 'port'])
  const monitors = certs.monitorsOf(settings)
  const errors = (d: certs.MonitorDraft, editing?: string) => certs.draftErrors(d, monitors, editing).map((e) => e.code)
  const draft = (more: Partial<certs.MonitorDraft>): certs.MonitorDraft => ({ record: 'cert-spare', files: [], online: [], ...more })
  eq('certs editor: a source is needed', [errors(draft({})), errors(draft({ record: '' }))], [['needSource'], ['noRecord', 'needSource']])
  eq('certs editor: taken record, file and address', errors(draft({ record: 'cert-www', files: ['/srv/certs/cert-www/fullchain.pem'], online: [certs.emptyOnline('WWW.example.org.', '127.0.0.1')] })), ['recordTaken', 'fileTaken', 'addressTaken'])
  eq('certs editor: the edited monitor keeps its own', errors(certs.draftOf(monitors.find((m) => m.record === 'cert-www')), 'cert-www'), [])
  eq('certs editor: bad values', errors(draft({ files: ['relative.pem', '/a/../b.pem', '/dir/'], online: [certs.emptyOnline('https://x.example.org'), certs.emptyOnline('10.0.0.300'), { ...certs.emptyOnline('x.example.org'), port: '70000' }] })), ['path', 'path', 'path', 'host', 'host', 'port'])
  eq('certs editor: port 443 is not stored', certs.monitorOf(draft({ record: ' r ', online: [{ host: ' h.example.org ', port: '443', serverName: '', connect: '' }, certs.emptyOnline()] })), { record: 'r', online: [{ host: 'h.example.org' }] })
  eq('certs editor: records offered', certs.recordChoices(records(), monitors).some((r) => ['cert-www', 'cert-retired'].includes(r.id)), false)
  eq('certs editor: the edited record is offered', certs.recordChoices(records(), monitors, 'cert-www').some((r) => r.id === 'cert-www'), true)
  eq('certs editor: check on this server once', certs.alsoHere(certs.alsoHere(draft({}), 'a.example.org'), 'A.example.org').online.length, 1)
  eq('certs patterns', ['/srv/certs/a/fullchain.pem', '/srv/certs/a/b/fullchain.pem', '/srv/certs/a/key.pem'].map((p) => certs.fileAllowed(p, ['/srv/certs/*/fullchain.pem'])), [true, false, false])
  eq('certs remove a file', certs.monitorsOf(certs.removeFile(settings, 'cert-mail', '/srv/certs/cert-mail-removed/fullchain.pem')).find((m) => m.record === 'cert-mail')!.files, ['/srv/certs/cert-mail/fullchain.pem'])
  eq('certs the only source stays', certs.removeFile({ certificates: [{ record: 'r', files: ['/a.pem'] }] }, 'r', '/a.pem'), { certificates: [{ record: 'r', files: ['/a.pem'] }] })
  eq('certs add, replace and remove', [certs.upsertMonitor(settings, { record: 'n', files: ['/n.pem'] }), certs.removeMonitor(settings, 'cert-www')].map((s) => certs.monitorsOf(s).length), [101, 99])

  // a handover saved, then checked: the record is no longer waiting and becomes up to date
  const handed = plan('cert-docs')
  Object.assign(rows.find((r) => r.name === 'cert-docs')!, handed.data)
  eq('certs handed over: not waiting before the next check', row('cert-docs').toHandOver, false)
  mock.runNow()
  eq('certs handed over: up to date after it', [row('cert-docs').stateKey, row('cert-docs').needsAttention], ['ok', false])

  // the home page
  const mods = (list: { name: string; status: 'ok'; problems?: number; toHandOver?: number; stale?: boolean }[]) =>
    attention({ check: { state: 'ok', data: { ok: true, errors: [] } }, modules: { state: 'ok', data: list } }).items.map((i) => [i.level, i.kind, i.count, i.href])
  eq('attention: certificate modules', mods([{ name: 'certs', status: 'ok', problems: 3, toHandOver: 2, stale: true }]), [['bad', 'certChecks', 3, '/modules/certs?filter=problem'], ['bad', 'modulesStale', 1, '/modules/certs'], ['warn', 'certHandover', 2, '/modules/certs?filter=manual']])
  eq('attention: two modules link to the list', mods([{ name: 'a', status: 'ok', problems: 1 }, { name: 'b', status: 'ok', problems: 2 }]), [['bad', 'certChecks', 3, '/modules']])
}

// values on one line of a table cell: each costs its characters and 3
eq('fit nothing', fitCount([], 24), 0)
eq('fit one overlong', fitCount(['x'.repeat(40), 'y'], 24), 1)
eq('fit all', fitCount(['ab', 'cd'], 10), 2)
eq('fit some', fitCount(['abcd', 'efgh', 'ijkl'], 20), 2)
eq('fit wide text counts double', [fitCount(['abc', 'def', 'ghi'], 18), fitCount(['中文字', '中文字', '中文字'], 18)], [3, 2])

if (failed) process.exit(1)
console.log('console logic: ok')
