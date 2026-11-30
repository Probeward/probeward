/**
 * The parameters of the two derived kinds, a combined sensor and a business process, as the form
 * edits them. The sources are chosen from the tree, never typed as ids. Everything here is pure.
 */

export const COMBINED = 'combined'
export const BUSINESS_PROCESS = 'business_process'

export const isDerivedKind = (kind: string | undefined): boolean =>
  kind === COMBINED || kind === BUSINESS_PROCESS

export type RuleStates = 'down' | 'warning_down'
export type UnknownAs = 'warning' | 'down' | 'ignore'
export type Aggregate = 'sum' | 'average' | 'min' | 'max' | 'difference'
export type Missing = 'unknown' | 'skip'

export interface RuleForm {
  /** `all` ignores `count`. */
  mode: 'at_least' | 'all'
  count: number
  states: RuleStates
}

export interface ProcessForm {
  sources: string[]
  down: RuleForm
  warning: RuleForm
  unknownAs: UnknownAs
}

export interface InputForm {
  sensor: string
  channel: string
}

export interface ChannelForm {
  key: string
  name: string
  unit: string
  fn: Aggregate
  inputs: InputForm[]
  /** Once the key is edited by hand it stops following the name. */
  keyTouched: boolean
}

export interface CombinedForm {
  channels: ChannelForm[]
  stateFromSources: boolean
  missing: Missing
}

export const FUNCTIONS: { value: Aggregate; label: string }[] = [
  { value: 'sum', label: 'Sum' },
  { value: 'average', label: 'Average' },
  { value: 'min', label: 'Minimum' },
  { value: 'max', label: 'Maximum' },
  { value: 'difference', label: 'Difference (first minus second)' },
]

export const MAX_SOURCES = 100
export const MAX_CHANNELS = 20
export const MAX_INPUTS = 50

type Json = Record<string, unknown>

const asRecord = (v: unknown): Json => (v && typeof v === 'object' ? (v as Json) : {})
const asList = (v: unknown): unknown[] => (Array.isArray(v) ? v : [])

function ruleFromParams(v: unknown, fallback: RuleForm): RuleForm {
  const r = asRecord(v)
  if (!Object.keys(r).length) return { ...fallback }
  const states = asList(r.states)
  return {
    mode: r.all === true ? 'all' : 'at_least',
    count: typeof r.at_least === 'number' ? r.at_least : 1,
    states: states.includes('warning') ? 'warning_down' : 'down',
  }
}

function ruleToParams(r: RuleForm): Json {
  const states = r.states === 'down' ? ['down'] : ['warning', 'down']
  return r.mode === 'all' ? { states, all: true } : { states, at_least: r.count }
}

export const DEFAULT_DOWN: RuleForm = { mode: 'at_least', count: 1, states: 'down' }
export const DEFAULT_WARNING: RuleForm = { mode: 'at_least', count: 1, states: 'warning_down' }

export function processFromParams(params: Json | undefined): ProcessForm {
  const p = asRecord(params)
  const unknown = p.unknown_as
  return {
    sources: asList(p.sources).filter((x): x is string => typeof x === 'string'),
    down: ruleFromParams(p.down_when, DEFAULT_DOWN),
    warning: ruleFromParams(p.warning_when, DEFAULT_WARNING),
    unknownAs: unknown === 'down' || unknown === 'ignore' ? unknown : 'warning',
  }
}

export function processToParams(f: ProcessForm): Json {
  return {
    sources: f.sources,
    down_when: ruleToParams(f.down),
    warning_when: ruleToParams(f.warning),
    unknown_as: f.unknownAs,
  }
}

/** A channel key from a name: lower-case letters, digits and underscores. */
export function keyFromName(name: string): string {
  return name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 64)
}

export function emptyChannel(): ChannelForm {
  return { key: '', name: '', unit: '', fn: 'sum', inputs: [], keyTouched: false }
}

export function combinedFromParams(params: Json | undefined): CombinedForm {
  const p = asRecord(params)
  const channels = asList(p.channels).map((c): ChannelForm => {
    const r = asRecord(c)
    const fn = FUNCTIONS.find((f) => f.value === r.function)?.value ?? 'sum'
    return {
      key: String(r.key ?? ''),
      name: String(r.name ?? ''),
      unit: String(r.unit ?? ''),
      fn,
      inputs: asList(r.inputs).map((i) => ({
        sensor: String(asRecord(i).sensor ?? ''),
        channel: String(asRecord(i).channel ?? ''),
      })),
      keyTouched: true,
    }
  })
  return {
    channels: channels.length ? channels : [emptyChannel()],
    stateFromSources: p.state_from_sources !== false,
    missing: p.missing === 'skip' ? 'skip' : 'unknown',
  }
}

export function combinedToParams(f: CombinedForm): Json {
  return {
    channels: f.channels.map((c) => ({
      key: c.key,
      name: c.name,
      ...(c.unit ? { unit: c.unit } : {}),
      function: c.fn,
      inputs: c.inputs.map((i) => ({ sensor: i.sensor, channel: i.channel })),
    })),
    state_from_sources: f.stateFromSources,
    missing: f.missing,
  }
}

export type Errors = Record<string, string>

function ruleErrors(field: string, r: RuleForm, sources: number, out: Errors) {
  if (r.mode === 'at_least') {
    if (!Number.isInteger(r.count) || r.count < 1) out[field] = 'Enter a whole number, at least 1.'
    else if (r.count > sources) out[field] = `There are only ${sources} sources.`
  }
}

export function validateProcess(f: ProcessForm): Errors {
  const out: Errors = {}
  if (!f.sources.length) out.sources = 'Choose at least one sensor.'
  if (f.sources.length > MAX_SOURCES) out.sources = `Choose at most ${MAX_SOURCES} sensors.`
  ruleErrors('down_when', f.down, f.sources.length, out)
  ruleErrors('warning_when', f.warning, f.sources.length, out)
  return out
}

export function validateCombined(f: CombinedForm): Errors {
  const out: Errors = {}
  if (!f.channels.length) out.channels = 'Define at least one channel.'
  f.channels.forEach((c, i) => {
    const at = (k: string) => `channels[${i}].${k}`
    if (!/^[a-z0-9_]{1,64}$/.test(c.key)) out[at('key')] = 'Use lower-case letters, digits and _.'
    else if (f.channels.some((o, j) => j < i && o.key === c.key))
      out[at('key')] = 'Another channel has this key.'
    if (!c.name.trim()) out[at('name')] = 'Give the channel a name.'
    if (!c.inputs.length) out[at('inputs')] = 'Choose at least one input.'
    else if (c.inputs.some((x) => !x.sensor || !x.channel))
      out[at('inputs')] = 'Choose a sensor and a channel for every input.'
    else if (c.fn === 'difference' && c.inputs.length !== 2)
      out[at('inputs')] = 'A difference takes exactly two inputs: the first minus the second.'
    else if (c.inputs.length > MAX_INPUTS) out[at('inputs')] = `At most ${MAX_INPUTS} inputs.`
  })
  return out
}

/** The same as the server's own wording for a field, mapped onto the form's keys. */
export function serverField(field: string): string {
  return field.replace(/^params\./, '')
}
