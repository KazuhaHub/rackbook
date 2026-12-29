// ?field=value fills in a new record form. Import-free so scripts/check-console-logic.mts can test it.

/**
 * The values a query gives for the properties of a schema. A list takes every value of its name (?san=a&san=b), a boolean is "true"
 * or "false", anything else is text. Names the schema does not have, and `skip`, are left out.
 */
export function prefillData(params: URLSearchParams, properties: Record<string, { type?: unknown } | undefined>, skip?: string): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const key of new Set(params.keys())) {
    if (key === skip || !Object.hasOwn(properties, key)) continue
    const type = properties[key]?.type
    const values = params.getAll(key)
    const last = values[values.length - 1]
    if (type === 'array') out[key] = values
    else if (type === 'boolean') {
      if (last === 'true' || last === 'false') out[key] = last === 'true'
    } else out[key] = last
  }
  return out
}
