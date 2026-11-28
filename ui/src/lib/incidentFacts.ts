/**
 * The incident's `facts` field is free-form JSON in the API description. The engine writes the
 * trigger, the last good sample and the dependency path into it; read them defensively, so an
 * older or partial record still renders what it has.
 */
import { formatChannelValue, type MetaOf } from './channelNames'
import { formatValue } from './format'

export interface FactCheck {
  sensor: string
  device: string
  detail: string | null
}

export interface Facts {
  trigger: { label: string; value: string }[]
  lastGood: { values: { name: string; text: string }[]; ageSecs: number | null } | null
  dependencyPath: FactCheck[]
  suppressed: FactCheck[]
  raw: unknown
}

type Obj = Record<string, unknown>
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)
const str = (v: unknown): string | null =>
  typeof v === 'string' ? v : typeof v === 'number' ? String(v) : null

function check(v: unknown): FactCheck | null {
  if (!isObj(v)) return null
  const sensor = isObj(v.sensor) ? str(v.sensor.name) : null
  const device = isObj(v.device) ? str(v.device.name) : null
  if (!sensor && !device) return null
  const status = isObj(v.status) ? str(v.status.health) : null
  return {
    sensor: sensor ?? 'unknown sensor',
    device: device ?? 'unknown device',
    detail: str(v.reason) ?? status,
  }
}

function list(v: unknown): FactCheck[] {
  return Array.isArray(v) ? v.map(check).filter((c): c is FactCheck => c !== null) : []
}

function humanise(key: string): string {
  const s = key.replace(/_/g, ' ')
  return s.charAt(0).toUpperCase() + s.slice(1)
}

const TRIGGER_TYPE: Record<string, string> = {
  failure: 'The poll failed',
  limit: 'A channel crossed a limit',
  verdict: "The sensor's own verdict",
  simulated: 'Simulated error',
  probe_not_reporting: 'The probe stopped reporting',
}
const TRIGGER_LABEL: Record<string, string> = {
  kind: 'Failure',
  message: 'Message',
  channel: 'Channel',
  value: 'Value',
  bound: 'Limit crossed',
  limit: 'Limit',
  health: 'Health',
}
const BOUND: Record<string, string> = {
  error_max: 'error maximum',
  error_min: 'error minimum',
  warn_max: 'warning maximum',
  warn_min: 'warning minimum',
  auth_failed: 'Authentication failed',
}

/**
 * `metaOf` looks a channel up by key (see `metaOfDetail`), so the trigger and the last good sample
 * show the channel's name, its unit and the label of a state instead of the raw key and number.
 * Without it the keys and plain numbers are shown, as an older record carries them.
 */
export function readFacts(facts: unknown, metaOf?: MetaOf): Facts {
  const f = isObj(facts) ? facts : {}
  const trigger: Facts['trigger'] = []
  if (isObj(f.trigger)) {
    const meta = metaOf && typeof f.trigger.channel === 'string' ? metaOf(f.trigger.channel) : null
    for (const [k, v] of Object.entries(f.trigger)) {
      // `by` is a user id; the summary and the SIMULATED mark already say what it means.
      if (k === 'type' || k === 'by') continue
      const raw = str(v) ?? (v === null ? 'none' : JSON.stringify(v))
      let text = k === 'bound' || k === 'kind' ? (BOUND[raw] ?? humanise(raw)) : raw
      if (meta && k === 'channel') text = meta.name
      // The value is shown as the channel shows it. The limit is a number on the same scale.
      if (meta && k === 'value' && typeof v === 'number') text = formatChannelValue(v, meta)
      if (meta && k === 'limit' && typeof v === 'number') text = formatValue(v, meta.unit)
      trigger.push({ label: TRIGGER_LABEL[k] ?? humanise(k), value: text })
    }
    const t = str(f.trigger.type)
    if (t) trigger.unshift({ label: 'Trigger', value: TRIGGER_TYPE[t] ?? humanise(t) })
  }
  let lastGood: Facts['lastGood'] = null
  if (isObj(f.last_good)) {
    const sample = isObj(f.last_good.sample) ? f.last_good.sample : null
    const channels = sample && Array.isArray(sample.channels) ? sample.channels : []
    lastGood = {
      values: channels.filter(isObj).map((c) => {
        const key = str(c.key) ?? '?'
        const meta = metaOf?.(key)
        const value = typeof c.value === 'number' ? c.value : null
        return {
          name: meta?.name ?? key,
          text:
            value === null || !meta
              ? c.value === null || c.value === undefined
                ? 'no value'
                : String(c.value)
              : formatChannelValue(value, meta),
        }
      }),
      ageSecs: typeof f.last_good.age_secs === 'number' ? f.last_good.age_secs : null,
    }
  }
  return {
    trigger,
    lastGood,
    dependencyPath: list(f.dependency_path),
    suppressed: list(f.suppressed),
    raw: facts,
  }
}
