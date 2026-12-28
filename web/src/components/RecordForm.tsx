import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import Form, { generateTemplates } from '@rjsf/shadcn'
import { customizeValidator } from '@rjsf/validator-ajv8'
import { TranslatableString, type ErrorSchema, type FieldTemplateProps, type RJSFSchema, type RJSFValidationError, type UiSchema } from '@rjsf/utils'
import { Ajv2020 } from 'ajv/dist/2020.js'
import localizeEn from 'ajv-i18n/localize/en'
import localizeZh from 'ajv-i18n/localize/zh'
import localizeZhTW from 'ajv-i18n/localize/zh-TW'
import { locale, t, type Messages } from '@/i18n'
import { useAllRecords } from '@/lib/hooks'
import { enumForm, fieldKind, suggestValues, type Prop } from '@/lib/fieldKind'
import { enumChoices, fieldDescription, fieldTitle, propAt } from '@/lib/labels'
import { str } from '@/lib/ledger'
import type { CheckError, Collection } from '@/lib/types'
import { formIssues, issueTarget, ofSibling, toErrorSchema } from '@/lib/issues'
import { customFormats, formatHint } from '@/lib/formats'
import { CountryWidget, DateWidget, EnumWidget, ListWidget, RefManyWidget, RowsWidget, RefWidget, SuggestWidget, SwitchWidget, TagsWidget, type RefItem } from './form-widgets'

// Draft 2020-12, the same dialect the server validates with.
// Ajv's own messages are translated by ajv-i18n for the keywords transformErrors
// does not rewrite; the language is chosen when a validation runs, not at load.
const localizers = { 'zh-CN': localizeZh, 'zh-TW': localizeZhTW, 'en-US': localizeEn }
const validator = customizeValidator(
  {
    AjvClass: Ajv2020 as any,
    customFormats,
  },
  (errors) => localizers[locale](errors),
)

const widgets = { CountryWidget, RefWidget, RefManyWidget, SwitchWidget, EnumWidget, TagsWidget, SuggestWidget, DateWidget, ListWidget, RowsWidget }

// A field shows its errors once the user has been in it (or tried to save), not while it is untouched.
// formContext carries plain data (not a function) so the fields re-render when it changes.
// `setPending(field, text)` is how a list field reports the text left in its input box.
type FormCtx = { touched: string[]; all: boolean; setPending: (field: string, text: string) => void }
const BaseFieldTemplate = generateTemplates().FieldTemplate!
function FieldTemplate(props: FieldTemplateProps) {
  const ctx = props.registry.formContext as FormCtx
  const show = ctx.all || ctx.touched.includes(props.id)
  return <BaseFieldTemplate {...props} rawErrors={show ? props.rawErrors : []} errors={(show ? props.errors : null) as FieldTemplateProps['errors']} />
}
const templates = { FieldTemplate }

/** The widgets that edit a whole field: they only show the errors of that field. */
const WHOLE_FIELD = new Set(['RowsWidget', 'ListWidget', 'TagsWidget', 'RefManyWidget'])

const FOCUSABLE = 'input:not([type="hidden"]), select, textarea, button, [tabindex]'

/** The control to focus for an element: a switch keeps its id on a hidden input after what is seen. */
function control(el: Element | null): HTMLElement | null {
  const seen = el?.matches('[aria-hidden="true"]') ? el.previousElementSibling : el
  return seen instanceof HTMLElement && seen.matches(FOCUSABLE) && !seen.matches(':disabled') ? seen : null
}

/** The control of a field path in the form, else of the nearest thing that holds it. */
function findControl(formId: string, path: string[], schema: Prop): HTMLElement | null {
  const form = document.getElementById(formId)
  // a field the schema does not declare has no control
  if (!form || !Object.hasOwn(schema.properties ?? {}, path[0])) return null
  for (let n = path.length; n > 0; n--) {
    const id = `root_${path.slice(0, n).join('_')}`
    const exact = control(form.querySelector(`[id="${CSS.escape(id)}"]`))
    if (exact) return exact
    for (const el of form.querySelectorAll(`[id^="${CSS.escape(id + '_')}"]`)) {
      const found = ofSibling(el.id, path.slice(0, n), schema) ? null : control(el)
      if (found) return found
    }
  }
  return null
}

function transformErrors(errors: RJSFValidationError[], root: Prop): RJSFValidationError[] {
  const v = t.validation
  return errors.map((e) => {
    const p = e.params ?? {}
    let message = e.message
    switch (e.name) {
      case 'required':
        message = t.form.required
        break
      case 'pattern':
        message = v.pattern(String(p.pattern))
        break
      case 'type':
        message = v.type(String(p.type))
        break
      case 'enum':
        // the allowed codes with their labels in the current language
        message = v.enum(enumChoices(propAt(root, e.property ?? ''), (p.allowedValues ?? []).map(String)))
        break
      case 'minLength':
        message = v.minLength(Number(p.limit))
        break
      case 'maxLength':
        message = v.maxLength(Number(p.limit))
        break
      case 'minimum':
        message = v.minimum(p.limit)
        break
      case 'maximum':
        message = v.maximum(p.limit)
        break
      case 'format':
        message = formatHint(String(p.format)) ?? v.formatFallback(String(p.format))
        break
      case 'additionalProperties':
        message = v.additionalProperty(String(p.additionalProperty))
        break
    }
    return { ...e, message }
  })
}

/** TranslatableString -> its message in t.rjsf; the Record type makes the compiler check every member is covered. */
const rjsfKeys: Record<TranslatableString, keyof Messages['rjsf']> = {
  [TranslatableString.ArrayItemTitle]: 'arrayItemTitle',
  [TranslatableString.MissingItems]: 'missingItems',
  [TranslatableString.EmptyArray]: 'emptyArray',
  [TranslatableString.YesLabel]: 'yesLabel',
  [TranslatableString.NoLabel]: 'noLabel',
  [TranslatableString.CloseLabel]: 'closeLabel',
  [TranslatableString.ErrorsLabel]: 'errorsLabel',
  [TranslatableString.NewStringDefault]: 'newStringDefault',
  [TranslatableString.AddButton]: 'addButton',
  [TranslatableString.AddItemButton]: 'addItemButton',
  [TranslatableString.CopyButton]: 'copyButton',
  [TranslatableString.ExpandButton]: 'expandButton',
  [TranslatableString.MoveDownButton]: 'moveDownButton',
  [TranslatableString.MoveUpButton]: 'moveUpButton',
  [TranslatableString.RemoveButton]: 'removeButton',
  [TranslatableString.NowLabel]: 'nowLabel',
  [TranslatableString.ClearLabel]: 'clearLabel',
  [TranslatableString.AriaDateLabel]: 'ariaDateLabel',
  [TranslatableString.PreviewLabel]: 'previewLabel',
  [TranslatableString.DecrementAriaLabel]: 'decrementAriaLabel',
  [TranslatableString.IncrementAriaLabel]: 'incrementAriaLabel',
  [TranslatableString.OptionalObjectAdd]: 'optionalObjectAdd',
  [TranslatableString.OptionalObjectRemove]: 'optionalObjectRemove',
  [TranslatableString.OptionalObjectEmptyMsg]: 'optionalObjectEmptyMsg',
  [TranslatableString.Type]: 'type',
  [TranslatableString.Value]: 'value',
  [TranslatableString.ClearButton]: 'clearButton',
  [TranslatableString.UnknownFieldType]: 'unknownFieldType',
  [TranslatableString.OptionPrefix]: 'optionPrefix',
  [TranslatableString.TitleOptionPrefix]: 'titleOptionPrefix',
  [TranslatableString.KeyLabel]: 'keyLabel',
  [TranslatableString.DeprecatedLabel]: 'deprecatedLabel',
  [TranslatableString.CycleDetected]: 'cycleDetected',
  [TranslatableString.InvalidObjectField]: 'invalidObjectField',
  [TranslatableString.UnsupportedField]: 'unsupportedField',
  [TranslatableString.UnsupportedFieldWithId]: 'unsupportedFieldWithId',
  [TranslatableString.UnsupportedFieldWithReason]: 'unsupportedFieldWithReason',
  [TranslatableString.UnsupportedFieldWithIdAndReason]: 'unsupportedFieldWithIdAndReason',
  [TranslatableString.FilesInfo]: 'filesInfo',
}

/** Form library texts in the current language; read t at call time so a language switch applies. */
function translateString(str: TranslatableString, params: string[] = []): string {
  const m = t.rjsf[rjsfKeys[str]]
  return typeof m === 'function' ? (m as (...a: string[]) => string)(...params) : m
}

const NO_ISSUES: CheckError[] = []

function useRefItems(col: Collection) {
  const refs = useMemo(() => col.refs ?? [], [col])
  const results = useAllRecords(
    refs.map((r) => r.to),
    true,
  )
  const stamp = results.map((r) => r.dataUpdatedAt).join(',')
  return useMemo(() => {
    const out: Record<string, RefItem[]> = {}
    refs.forEach((r, i) => {
      const items: RefItem[] = (results[i]?.data ?? [])
        .map((rec) => str(rec.data[r.toField]))
        .filter(Boolean)
        .map((v) => ({ value: v, label: v }))
      for (const lit of r.allow ?? []) if (!items.some((x) => x.value === lit)) items.push({ value: lit, label: lit, literal: true })
      out[r.field] = items
    })
    return out
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refs, stamp])
}

export function RecordForm({
  col,
  formId,
  formData,
  onChange,
  onSubmit,
  serverErrors,
  disabled,
  onInvalid,
  checkIssues = NO_ISSUES,
  focusPath,
  onFocusMissing,
  onPending,
}: {
  col: Collection
  formId: string
  formData: Record<string, unknown>
  /** byUser: the change came from a field, not from the form filling in defaults */
  onChange: (d: Record<string, unknown>, byUser: boolean) => void
  onSubmit: (d: Record<string, unknown>) => void
  serverErrors: CheckError[]
  disabled?: boolean
  onInvalid?: (messages: string[]) => void
  /** problems the check reports for the record being edited, shown at their fields from the start */
  checkIssues?: CheckError[]
  /** the field to scroll to and focus, once, when the form is ready */
  focusPath?: string[]
  onFocusMissing?: () => void
  /** whether a list field holds text that was typed and not added */
  onPending?: (pending: boolean) => void
}) {
  const refItems = useRefItems(col)
  const own = useAllRecords([col.name], true)[0]
  const ownRecords = own?.data
  const [touched, setTouched] = useState<string[]>([])
  const [tried, setTried] = useState(false)
  const pending = useRef<Record<string, string>>({})
  const setPending = useCallback((field: string, text: string) => {
    pending.current[field] = text
    onPending?.(Object.values(pending.current).some(Boolean))
  }, [onPending])
  const touch = (id: string) => id && setTouched((x) => (x.includes(id) ? x : [...x, id]))

  const { schema, uiSchema } = useMemo(() => {
    const s = structuredClone(col.schema) as RJSFSchema
    // the page header already carries the collection title; the root object needs no heading
    delete s.title
    delete s.description
    delete s.$schema
    const ui: UiSchema = { 'ui:submitButtonOptions': { norender: true } }
    for (const [field, original] of Object.entries(s.properties ?? {}) as [string, any][]) {
      // the oneOf enum form becomes plain enum for the form library; titles and descriptions follow the language
      const prop = enumForm(original as Prop) as any
      s.properties![field] = prop
      prop.title = fieldTitle(original, field)
      const description = fieldDescription(original)
      if (description) prop.description = description
      else delete prop.description
      if (refItems[field]) {
        ui[field] = { 'ui:widget': prop.type === 'array' ? 'RefManyWidget' : 'RefWidget', 'ui:options': { items: refItems[field] } }
        continue
      }
      switch (fieldKind(prop as Prop, { isKey: !!col.key?.includes(field), soleKey: col.key?.length === 1 && col.key[0] === field, isRef: false, name: field })) {
        case 'textarea':
          delete prop.format
          ui[field] = { 'ui:widget': 'textarea', 'ui:options': { rows: 4 } }
          break
        case 'boolean':
          ui[field] = { 'ui:widget': 'SwitchWidget' }
          break
        case 'enum':
          ui[field] = { 'ui:widget': 'EnumWidget' }
          break
        case 'tags':
          ui[field] = { 'ui:widget': 'TagsWidget' }
          break
        case 'rows':
          ui[field] = { 'ui:widget': 'RowsWidget' }
          break
        case 'list':
          ui[field] = { 'ui:widget': 'ListWidget' }
          break
        case 'date':
          ui[field] = { 'ui:widget': 'DateWidget' }
          break
        case 'country':
          ui[field] = { 'ui:widget': 'CountryWidget' }
          break
        case 'suggest':
          ui[field] = { 'ui:widget': 'SuggestWidget', 'ui:options': { suggestions: suggestValues(ownRecords ?? [], field) } }
          break
      }
    }
    return { schema: s, uiSchema: ui }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [col, refItems, own?.dataUpdatedAt, locale])

  const whole = useMemo(() => new Set(Object.keys(uiSchema).filter((k) => WHOLE_FIELD.has(uiSchema[k]?.['ui:widget']))), [uiSchema])
  // set by the first change or save, from then on the form shows what its own validation finds
  const [validated, setValidated] = useState(false)
  const extraErrors = useMemo(
    () => toErrorSchema([...serverErrors, ...formIssues(checkIssues, validated, whole)], schema, col.name, whole) as ErrorSchema,
    [serverErrors, checkIssues, validated, schema, col.name, whole],
  )
  // fields with a problem show their messages before they were visited
  const problemIds = checkIssues.flatMap((e) => issueTarget(e).map((_, i, path) => `root_${path.slice(0, i + 1).join('_')}`))

  const focused = useRef(false)
  const userChanged = useRef(false)
  const ready = !!own?.isFetched
  useEffect(() => {
    if (focused.current || !ready || !focusPath?.length) return
    // after the next paint: the form library renders its own state a step behind its props
    let frame = requestAnimationFrame(() => {
      frame = requestAnimationFrame(() => {
        focused.current = true
        // the person is already at work in the form: leave the focus where it is
        if (userChanged.current || document.getElementById(formId)?.contains(document.activeElement)) return
        const el = findControl(formId, focusPath, col.schema as Prop)
        if (!el) return onFocusMissing?.()
        el.scrollIntoView({ block: 'center' })
        el.focus({ preventScroll: true })
      })
    })
    return () => cancelAnimationFrame(frame)
  }, [ready, focusPath, formId, onFocusMissing, col])

  return (
    <div
      onBlur={(e) => touch((e.target as HTMLElement).id)}
      // keypress, not keydown: the pickers stop keydown from bubbling, and the browser submits the form on the keypress
      onKeyPressCapture={(e) => {
        // Enter in a dropdown picks the highlighted option; it must never submit the form
        if (e.key === 'Enter' && (e.target as HTMLElement).closest('[role="combobox"]')) e.preventDefault()
      }}
    >
    <Form
      id={formId}
      schema={schema}
      uiSchema={uiSchema}
      formData={formData}
      validator={validator}
      widgets={widgets}
      templates={templates}
      formContext={{ touched: [...touched, ...problemIds], all: tried || serverErrors.length > 0, setPending } satisfies FormCtx}
      customValidate={(_data, errors) => {
        // text typed into a list field but not added would be lost on save
        for (const [name, text] of Object.entries(pending.current)) {
          if (text) (errors as any)[name]?.addError(t.form.pendingEntry)
        }
        return errors
      }}
      liveValidate
      disabled={disabled}
      noHtml5Validate
      showErrorList={false}
      transformErrors={(errs) => transformErrors(errs, col.schema as Prop)}
      translateString={translateString}
      extraErrors={extraErrors}
      experimental_defaultFormStateBehavior={{ emptyObjectFields: 'populateRequiredDefaults' }}
      onChange={(e, id) => {
        touch(id ?? '')
        if (id !== undefined) {
          userChanged.current = true
          setValidated(true)
        }
        onChange((e.formData ?? {}) as Record<string, unknown>, id !== undefined)
      }}
      onSubmit={(e) => {
        setTried(true)
        setValidated(true)
        onSubmit((e.formData ?? {}) as Record<string, unknown>)
      }}
      onError={(errs) => { setTried(true); setValidated(true); onInvalid?.(errs.map((e) => (e.property && e.property !== '.' ? `${e.property.replace(/^\./, '')}${t.common.colon}` : '') + (e.message ?? e.stack ?? '')))}}
    />
    </div>
  )
}
