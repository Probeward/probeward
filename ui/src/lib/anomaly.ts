/** Anomaly settings of a channel: defaults, form validation and wording. Pure. */
import type {
  ActiveAnomaly,
  AnomalyBreach,
  AnomalyDevice,
  AnomalyDirection,
  AnomalySensitivity,
  AnomalySettings,
} from '@/api/types'
import { formatValue } from './format'

export const DIRECTION_LABEL: Record<AnomalyDirection, string> = {
  off: 'Off',
  above: 'Above the usual range',
  below: 'Below the usual range',
  both: 'Above or below',
}

export const SENSITIVITY_LABEL: Record<AnomalySensitivity, string> = {
  low: 'Low (wide range)',
  medium: 'Medium',
  high: 'High (narrow range)',
}

export const DIRECTIONS = Object.keys(DIRECTION_LABEL) as AnomalyDirection[]
export const SENSITIVITIES = Object.keys(SENSITIVITY_LABEL) as AnomalySensitivity[]

/** What a channel without any setting has: detection off, with the usual 3 of 5 persistence. */
export const OFF_SETTINGS: AnomalySettings = {
  direction: 'off',
  sensitivity: 'medium',
  min_deviation: 0,
  persist_n: 3,
  persist_m: 5,
}

export const MAX_PERSIST = 20

/**
 * Settings by channel as the server sends them, every field filled. The schema marks the fields
 * optional because a request may leave them out, so the gaps are filled from the off settings.
 */
export function settingsByChannel(
  rec: Record<string, Partial<AnomalySettings>> | null | undefined,
): Record<string, AnomalySettings> | undefined {
  if (!rec) return undefined
  return Object.fromEntries(Object.entries(rec).map(([k, v]) => [k, { ...OFF_SETTINGS, ...v }]))
}

/** Whether the value on a channel is the template's default or this sensor's own override. */
export type AnomalySource = 'default' | 'override'

export function anomalySource(
  key: string,
  overrides: Record<string, AnomalySettings> | undefined,
): AnomalySource {
  return overrides && key in overrides ? 'override' : 'default'
}

export function effectiveSettings(
  key: string,
  effective: Record<string, AnomalySettings> | undefined,
): AnomalySettings {
  return effective?.[key] ?? OFF_SETTINGS
}

/** The form's fields as typed: a number input yields text or a number depending on its content. */
export interface AnomalyDraft {
  direction: AnomalyDirection
  sensitivity: AnomalySensitivity
  min_deviation: string | number
  persist_n: string | number
  persist_m: string | number
}

export function draftOf(s: AnomalySettings): AnomalyDraft {
  return {
    direction: s.direction,
    sensitivity: s.sensitivity,
    min_deviation: String(s.min_deviation),
    persist_n: String(s.persist_n),
    persist_m: String(s.persist_m),
  }
}

export interface AnomalyCheck {
  settings: AnomalySettings | null
  errors: Partial<Record<'min_deviation' | 'persist', string>>
}

function whole(v: string | number): number | null {
  const t = String(v).trim()
  if (t === '') return null
  const n = Number(t)
  return Number.isInteger(n) ? n : null
}

/** Checks a draft by the API's rules: 1 <= n <= m <= 20 and a minimum deviation of zero or more. */
export function checkAnomalyDraft(d: AnomalyDraft): AnomalyCheck {
  const errors: AnomalyCheck['errors'] = {}
  const t = String(d.min_deviation).trim()
  const dev = t === '' ? 0 : Number(t)
  if (!Number.isFinite(dev) || dev < 0) {
    errors.min_deviation = 'The minimum deviation must be a number, zero or more.'
  }
  const n = whole(d.persist_n)
  const m = whole(d.persist_m)
  if (n === null || m === null) {
    errors.persist = 'Both persistence numbers must be whole numbers.'
  } else if (m < 1 || m > MAX_PERSIST) {
    errors.persist = `The window must be between 1 and ${MAX_PERSIST} polls.`
  } else if (n < 1 || n > m) {
    errors.persist = 'The polls outside the range must be at least 1 and no more than the window.'
  }
  if (errors.min_deviation || errors.persist || n === null || m === null) {
    return { settings: null, errors }
  }
  return {
    settings: {
      direction: d.direction,
      sensitivity: d.sensitivity,
      min_deviation: dev,
      persist_n: n,
      persist_m: m,
    },
    errors,
  }
}

/** One line for a channel's setting, with the minimum deviation in the channel's unit. */
export function describeAnomaly(s: AnomalySettings, unit: string): string {
  if (s.direction === 'off') return 'off'
  const side = s.direction === 'both' ? 'above or below' : s.direction
  const min = s.min_deviation > 0 ? `, at least ${formatValue(s.min_deviation, unit)} away` : ''
  return `${side}, ${s.sensitivity} sensitivity${min}, ${s.persist_n} of ${s.persist_m} polls`
}

export const BREACH_LABEL: Record<AnomalyBreach, string> = { above: 'above', below: 'below' }

/** The usual range with its unit, each end scaled as the channel's values are. */
export function usualRange(a: Pick<ActiveAnomaly, 'lower' | 'upper' | 'unit'>): string {
  return `${formatValue(a.lower, a.unit)} to ${formatValue(a.upper, a.unit)}`
}

/** The folded line of a device: "3 channels on web-01". */
export function foldedLabel(d: Pick<AnomalyDevice, 'anomalies' | 'device_name'>): string {
  const n = d.anomalies.length
  return `${n} ${n === 1 ? 'channel' : 'channels'} on ${d.device_name}`
}

export function totalAnomalies(devices: AnomalyDevice[]): number {
  return devices.reduce((n, d) => n + d.anomalies.length, 0)
}
