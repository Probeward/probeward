/**
 * Turns the JSON Schema a sensor kind publishes for its parameters into form fields, and
 * form values back into a parameter object. Only the subset the kinds use is supported:
 * integer, number, string (with enum or uuid format), boolean and arrays of integers or strings.
 * A list of objects (the counters of a performance sensor, the channels of a REST or WQL
 * sensor) is edited as JSON text.
 */

export interface JsonSchema {
  type?: string
  properties?: Record<string, JsonSchemaProperty>
  required?: string[]
  $defs?: Record<string, JsonSchemaProperty>
}

export interface JsonSchemaProperty {
  /** An optional value is typed `["integer", "null"]`. */
  type?: string | string[]
  $ref?: string
  description?: string
  default?: unknown
  enum?: unknown[]
  format?: string
  minimum?: number
  maximum?: number
  minLength?: number
  items?: JsonSchemaProperty
  properties?: Record<string, unknown>
}

export type FieldKind =
  'integer' | 'number' | 'text' | 'select' | 'boolean' | 'integers' | 'strings' | 'uuid' | 'json'

export interface FormField {
  key: string
  label: string
  kind: FieldKind
  required: boolean
  description?: string
  default?: unknown
  options?: string[]
  min?: number
  max?: number
}

const humanise = (key: string) => {
  const s = key.replace(/_/g, ' ')
  return s.charAt(0).toUpperCase() + s.slice(1)
}

export function fieldsFromSchema(schema: unknown): FormField[] {
  const s = (schema ?? {}) as JsonSchema
  const required = new Set(s.required ?? [])
  const out: FormField[] = []
  for (const [key, own] of Object.entries(s.properties ?? {})) {
    // Enums are shared definitions (`$ref: #/$defs/Scheme`); the property's own default and
    // description win over the definition's.
    const ref = own.$ref?.match(/^#\/\$defs\/(.+)$/)?.[1]
    const merged = { ...(ref ? s.$defs?.[ref] : undefined), ...own }
    const type = Array.isArray(merged.type) ? merged.type.find((t) => t !== 'null') : merged.type
    const p = { ...merged, type }
    let kind: FieldKind = 'text'
    if (p.enum) kind = 'select'
    else if (p.type === 'integer') kind = 'integer'
    else if (p.type === 'number') kind = 'number'
    else if (p.type === 'boolean') kind = 'boolean'
    else if (p.type === 'array') {
      // An item that is neither text nor a number is an object (often a shared definition).
      const item = p.items?.type
      kind =
        item === 'string'
          ? 'strings'
          : item === 'integer' || item === 'number'
            ? 'integers'
            : 'json'
    } else if (p.type === 'string' && p.format === 'uuid') kind = 'uuid'
    out.push({
      key,
      label: humanise(key),
      kind,
      required: required.has(key),
      description: p.description,
      default: p.default,
      options: p.enum?.map(String),
      min: p.minimum,
      max: p.maximum,
    })
  }
  // Required fields first, then the order the schema gave.
  return out.sort((a, b) => Number(b.required) - Number(a.required))
}

/** Form state is text for every field so partly typed numbers are not lost. */
export type FormValues = Record<string, string | boolean>

export function initialValues(
  fields: FormField[],
  params: Record<string, unknown> = {},
): FormValues {
  const v: FormValues = {}
  for (const f of fields) {
    const current = params[f.key]
    if (f.kind === 'boolean') {
      v[f.key] = typeof current === 'boolean' ? current : Boolean(f.default ?? false)
    } else if (f.kind === 'json') {
      const shown = current ?? f.default
      const empty = shown === undefined || shown === null || (Array.isArray(shown) && !shown.length)
      v[f.key] = empty ? '' : JSON.stringify(shown, null, 2)
    } else if (current !== undefined && current !== null) {
      v[f.key] = Array.isArray(current) ? current.join(', ') : String(current)
    } else {
      v[f.key] = Array.isArray(f.default)
        ? f.default.join(', ')
        : f.default !== undefined && f.default !== null
          ? String(f.default)
          : ''
    }
  }
  return v
}

const sameList = (a: unknown[], d: unknown) =>
  Array.isArray(d) && d.length === a.length && d.every((x, i) => String(x) === String(a[i]))

export interface BuildResult {
  params: Record<string, unknown>
  errors: Record<string, string>
}

/**
 * Builds the parameter object. Empty optional fields are left out so the sensor's own defaults
 * apply; a field left at its schema default is also left out for the same reason.
 */
export function buildParams(fields: FormField[], values: FormValues): BuildResult {
  const params: Record<string, unknown> = {}
  const errors: Record<string, string> = {}
  for (const f of fields) {
    const raw = values[f.key]
    if (f.kind === 'boolean') {
      if (raw !== Boolean(f.default ?? false)) params[f.key] = raw
      continue
    }
    const text = typeof raw === 'string' ? raw.trim() : ''
    if (text === '') {
      if (f.required) errors[f.key] = 'This field is required.'
      continue
    }
    switch (f.kind) {
      case 'integer':
      case 'number': {
        const n = Number(text)
        if (!Number.isFinite(n) || (f.kind === 'integer' && !Number.isInteger(n))) {
          errors[f.key] = f.kind === 'integer' ? 'Enter a whole number.' : 'Enter a number.'
        } else if (f.min !== undefined && n < f.min) {
          errors[f.key] = `Must be at least ${f.min}.`
        } else if (f.max !== undefined && n > f.max) {
          errors[f.key] = `Must be at most ${f.max}.`
        } else if (String(f.default) !== text || f.required) {
          params[f.key] = n
        }
        break
      }
      case 'json': {
        try {
          const parsed: unknown = JSON.parse(text)
          if (!Array.isArray(parsed)) errors[f.key] = 'Enter a JSON list, such as [ { ... } ].'
          else if (f.required || JSON.stringify(parsed) !== JSON.stringify(f.default ?? []))
            params[f.key] = parsed
        } catch {
          errors[f.key] = 'This is not valid JSON.'
        }
        break
      }
      case 'integers': {
        const parts = text.split(/[\s,]+/).filter(Boolean)
        const nums = parts.map(Number)
        if (nums.some((n) => !Number.isInteger(n)))
          errors[f.key] = 'Enter whole numbers separated by commas.'
        else if (f.required || !sameList(nums, f.default)) params[f.key] = nums
        break
      }
      case 'strings': {
        const parts = text.split(/[\s,]+/).filter(Boolean)
        if (f.required || !sameList(parts, f.default)) params[f.key] = parts
        break
      }
      default:
        if (String(f.default) !== text || f.required) params[f.key] = text
    }
  }
  return { params, errors }
}
