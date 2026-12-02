/**
 * Status presentation and roll-up.
 *
 * Three aspects are kept apart: health, freshness and handling. This file never merges
 * them into one value for display. `level` exists only to order things (worst child first, the
 * roll-up of a group); it is not a fourth aspect.
 */
import type { SensorStatus } from '@/api/types'

export type Level = 'down' | 'failure' | 'warning' | 'anomaly' | 'unknown' | 'up'

/** Higher is worse. */
export const LEVEL_RANK: Record<Level, number> = {
  down: 6,
  failure: 5,
  warning: 4,
  anomaly: 3,
  unknown: 2,
  up: 1,
}

export const LEVEL_LABEL: Record<Level, string> = {
  down: 'Down',
  failure: 'Collection failure',
  warning: 'Warning',
  anomaly: 'Anomaly',
  unknown: 'Unknown',
  up: 'Up',
}

/** The ordering level of one sensor. A measured Down outranks a failed collection. */
export function sensorLevel(status: SensorStatus | null | undefined): Level {
  if (!status) return 'unknown'
  if (status.health === 'down') return 'down'
  if (status.freshness === 'collection_failure') return 'failure'
  if (status.health === 'warning') return 'warning'
  if (status.health === null || status.health === undefined || status.freshness === 'unknown') {
    return 'unknown'
  }
  // An anomaly has its own level so roll-ups, the tree and the sunburst show it apart from a
  // limit warning. It ranks below one because it never pages; the measured health stays Up.
  return hasAnomaly(status) ? 'anomaly' : 'up'
}

/** Whether the sensor has an active anomaly on any channel. */
export function hasAnomaly(status: SensorStatus | null | undefined): boolean {
  return (status?.anomalies?.length ?? 0) > 0
}

/**
 * How a badge shows anomalies: `orange` when the anomaly is the only reason for a warning
 * (health is Up), so the badge is a Warning drawn in the anomaly colour; `marker` when the
 * level has its own colour already (limit warning, down, collection failure) and the badge only
 * gains the marker; `null` without anomalies.
 */
export type AnomalyMark = 'orange' | 'marker'

export function anomalyMark(status: SensorStatus | null | undefined): AnomalyMark | null {
  if (!hasAnomaly(status)) return null
  return status?.health === 'up' ? 'orange' : 'marker'
}

export interface Counts {
  down: number
  failure: number
  warning: number
  anomaly: number
  unknown: number
  up: number
  total: number
  /** Handling, counted on top of the levels. */
  paused: number
  suppressed: number
  acknowledged: number
  simulated: number
  /**
   * Suppressed sensors by level, already counted under `down` and `failure`: a dependency
   * explains them, so they are drawn and counted apart from the problems that need attention.
   */
  suppressedDown: number
  suppressedFailure: number
}

export function emptyCounts(): Counts {
  return {
    down: 0,
    failure: 0,
    warning: 0,
    anomaly: 0,
    unknown: 0,
    up: 0,
    total: 0,
    paused: 0,
    suppressed: 0,
    acknowledged: 0,
    simulated: 0,
    suppressedDown: 0,
    suppressedFailure: 0,
  }
}

/** Adds one sensor to a set of counts. A paused node is paused for its sensors too. */
export function countSensor(
  counts: Counts,
  status: SensorStatus | null | undefined,
  pausedByAncestor = false,
): void {
  const level = sensorLevel(status)
  counts[level]++
  counts.total++
  if (status?.paused || pausedByAncestor) counts.paused++
  if (status?.suppressed) {
    counts.suppressed++
    if (level === 'down') counts.suppressedDown++
    else if (level === 'failure') counts.suppressedFailure++
  }
  if (status?.acknowledged) counts.acknowledged++
  if (status?.simulated) counts.simulated++
}

export function mergeCounts(into: Counts, from: Counts): void {
  for (const k of Object.keys(into) as (keyof Counts)[]) into[k] += from[k]
}

/** The worst level present, or `null` for a node with no sensors. */
export function worstLevel(c: Counts): Level | null {
  if (c.total === 0) return null
  for (const l of ['down', 'failure', 'warning', 'anomaly', 'unknown'] as const) {
    if (c[l] > 0) return l
  }
  return 'up'
}

export interface Glyphed {
  /** A lucide icon name; the component maps it. */
  glyph: string
  label: string
  /** A CSS colour token. */
  colour: string
}

export const LEVEL_PRESENT: Record<Level, Glyphed> = {
  down: { glyph: 'CircleX', label: 'Down', colour: 'var(--status-down)' },
  failure: { glyph: 'Unplug', label: 'Collection failure', colour: 'var(--status-failure)' },
  warning: { glyph: 'TriangleAlert', label: 'Warning', colour: 'var(--status-warning)' },
  // Its own glyph as well as its own colour, the one the Anomalies page and timeline use.
  anomaly: { glyph: 'TrendingUp', label: 'Anomaly', colour: 'var(--status-anomaly)' },
  unknown: { glyph: 'CircleHelp', label: 'Unknown', colour: 'var(--status-unknown)' },
  up: { glyph: 'CircleCheck', label: 'Up', colour: 'var(--status-up)' },
}

/** The warning that is only an anomaly: orange, never to be taken for the yellow limit warning. */
export const ANOMALY_PRESENT: Glyphed = {
  glyph: 'TrendingUp',
  label: 'Warning',
  colour: 'var(--status-anomaly)',
}

export const HANDLING_PRESENT = {
  paused: { glyph: 'CirclePause', label: 'Paused', colour: 'var(--status-paused)' },
  acknowledged: { glyph: 'UserCheck', label: 'Acknowledged', colour: 'var(--muted-foreground)' },
  suppressed: { glyph: 'Link2Off', label: 'Suppressed', colour: 'var(--muted-foreground)' },
  simulated: { glyph: 'FlaskConical', label: 'SIMULATED', colour: 'var(--status-simulated)' },
  maintenance: { glyph: 'Wrench', label: 'Maintenance', colour: 'var(--status-paused)' },
  outside_schedule: {
    glyph: 'CalendarClock',
    label: 'Outside schedule',
    colour: 'var(--status-paused)',
  },
} as const

export type HandlingKey = keyof typeof HANDLING_PRESENT

/** The handling flags that apply to one sensor, in display order. */
export function handlingOf(status: SensorStatus | null | undefined, paused = false): HandlingKey[] {
  const out: HandlingKey[] = []
  if (!status) return paused ? ['paused'] : out
  if (status.simulated) out.push('simulated')
  if (status.maintenance) out.push('maintenance')
  if (status.outside_schedule) out.push('outside_schedule')
  if (status.paused || paused) out.push('paused')
  if (status.suppressed) out.push('suppressed')
  if (status.acknowledged) out.push('acknowledged')
  return out
}

/** The measured health as a label: `Up`, `Warning`, `Down`, or `No reading` before a first poll. */
export function healthLabel(status: SensorStatus | null | undefined): string {
  switch (status?.health) {
    case 'up':
      return 'Up'
    case 'warning':
      return 'Warning'
    case 'down':
      return 'Down'
    default:
      return 'No reading'
  }
}

export function freshnessLabel(status: SensorStatus | null | undefined): string {
  switch (status?.freshness) {
    case 'fresh':
      return 'Fresh'
    case 'collection_failure':
      return 'Collection failure'
    default:
      return 'Unknown'
  }
}
