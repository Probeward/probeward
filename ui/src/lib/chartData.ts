/** Turns the API's downsampled series and limits into what a chart draws. Pure. */
import type { Limits } from '@/api/types'

export interface SeriesPoint {
  bucket_start: string
  min: number
  avg: number
  max: number
}

export type Pt = [number, number | null]

export interface ChartSeries {
  avg: Pt[]
  min: Pt[]
  /** max - min, stacked on `min` to draw the band. */
  band: Pt[]
  /** The bucket width the points were built with, in ms. */
  bucketMs: number
}

/**
 * Builds the three line series. A missing bucket (no scan landed in it, or all of its values
 * were unknown) becomes a `null` point so the line breaks there instead of joining across it.
 */
export function buildSeries(points: SeriesPoint[], bucketSecs: number): ChartSeries {
  const bucketMs = Math.max(1, bucketSecs) * 1000
  const avg: Pt[] = []
  const min: Pt[] = []
  const band: Pt[] = []
  let prev: number | null = null
  for (const p of points) {
    const t = Date.parse(p.bucket_start)
    if (Number.isNaN(t)) continue
    if (prev !== null && t - prev > bucketMs * 1.5) {
      const gap = prev + bucketMs
      avg.push([gap, null])
      min.push([gap, null])
      band.push([gap, null])
    }
    avg.push([t, p.avg])
    min.push([t, p.min])
    band.push([t, p.max - p.min])
    prev = t
  }
  return { avg, min, band, bucketMs }
}

export type LimitSide = 'warn' | 'error'

export interface LimitLine {
  value: number
  side: LimitSide
  label: string
}

export function limitLines(limits: Limits | null | undefined): LimitLine[] {
  if (!limits) return []
  const out: LimitLine[] = []
  if (limits.error_min != null)
    out.push({ value: limits.error_min, side: 'error', label: 'error below' })
  if (limits.warn_min != null)
    out.push({ value: limits.warn_min, side: 'warn', label: 'warning below' })
  if (limits.warn_max != null)
    out.push({ value: limits.warn_max, side: 'warn', label: 'warning above' })
  if (limits.error_max != null)
    out.push({ value: limits.error_max, side: 'error', label: 'error above' })
  return out
}

export type LimitState = 'ok' | 'warning' | 'down' | 'none'

/** Where a value sits against a channel's limits. Bounds are exclusive. */
export function limitState(
  value: number | null | undefined,
  limits: Limits | null | undefined,
): LimitState {
  if (value === null || value === undefined) return 'none'
  if (!limits) return 'ok'
  if (
    (limits.error_max != null && value > limits.error_max) ||
    (limits.error_min != null && value < limits.error_min)
  ) {
    return 'down'
  }
  if (
    (limits.warn_max != null && value > limits.warn_max) ||
    (limits.warn_min != null && value < limits.warn_min)
  ) {
    return 'warning'
  }
  return 'ok'
}

export interface RangeOption {
  key: string
  label: string
  hours: number
}

export const RANGES: RangeOption[] = [
  { key: '1h', label: '1 h', hours: 1 },
  { key: '6h', label: '6 h', hours: 6 },
  { key: '24h', label: '24 h', hours: 24 },
  { key: '7d', label: '7 d', hours: 24 * 7 },
  { key: '30d', label: '30 d', hours: 24 * 30 },
  { key: '90d', label: '90 d', hours: 24 * 90 },
  { key: '1y', label: '1 y', hours: 24 * 365 },
]

/** The picker offers these and then "Custom". */
export const CUSTOM_RANGE = 'custom'

/** What the series says about itself: the level that served it and how wide a bucket is. */
export function resolutionLabel(level: string, bucketSecs: number): string {
  const width =
    bucketSecs >= 3600 && bucketSecs % 3600 === 0
      ? `${bucketSecs / 3600} h`
      : bucketSecs >= 60 && bucketSecs % 60 === 0
        ? `${bucketSecs / 60} min`
        : `${bucketSecs} s`
  const source =
    level === 'raw'
      ? 'raw polls'
      : level === '5m'
        ? '5-minute rollups'
        : level === '1h'
          ? 'hourly rollups'
          : level
  return `${width} per point, from ${source}`
}

export interface OutcomeBucketLike {
  bucket_start: string
  failed: number
}

/**
 * Where to mark failed polls: each listed failure, plus the start of each rolled-up bucket that
 * had failed polls where no listed failure falls inside it (the raw polls are gone there).
 */
export function failureMarks(
  failures: number[],
  buckets: OutcomeBucketLike[],
  bucketSecs: number,
): number[] {
  const width = Math.max(1, bucketSecs) * 1000
  const sorted = [...failures].sort((a, b) => a - b)
  const marks = [...sorted]
  for (const b of buckets) {
    if (b.failed <= 0) continue
    const start = Date.parse(b.bucket_start)
    if (Number.isNaN(start)) continue
    const covered = sorted.some((f) => f >= start && f < start + width)
    if (!covered) marks.push(start + width / 2)
  }
  return marks.sort((a, b) => a - b)
}

/** `99.87 %`, or an en dash without polls. */
export function formatAvailability(percent: number | null | undefined): string {
  if (percent === null || percent === undefined) return '\u2013'
  if (percent >= 100) return '100 %'
  // Never round a bad stretch up to a clean 100.
  const floored = Math.floor(percent * 100) / 100
  return `${floored.toFixed(2)} %`
}

/** `datetime-local` input value for a date, in the browser's time zone. */
export function toLocalInput(d: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export interface YExtent {
  min: number
  max: number
  /** Limit lines too far from the data to draw without flattening it. */
  offChart: LimitLine[]
}

/**
 * The y-axis extent. It covers the data and every limit line that is reasonably near it; a limit
 * far above a quiet signal would flatten the signal to a line at the bottom, so such limits are
 * returned in `offChart` for the caption instead.
 */
export function yExtent(series: ChartSeries, lines: LimitLine[]): YExtent | null {
  const values: number[] = []
  for (const p of series.min) if (p[1] !== null) values.push(p[1])
  for (let i = 0; i < series.band.length; i++) {
    const lo = series.min[i]?.[1]
    const w = series.band[i]?.[1]
    if (lo != null && w != null) values.push(lo + w)
  }
  if (values.length === 0) return null
  const dLo = Math.min(...values)
  const dHi = Math.max(...values)
  const span = dHi - dLo
  const reach = Math.max(span * 3, Math.abs(dHi) * 0.5, 1e-9)
  let lo = dLo
  let hi = dHi
  const offChart: LimitLine[] = []
  for (const l of lines) {
    if (l.value > dHi + reach || l.value < dLo - reach) offChart.push(l)
    else {
      lo = Math.min(lo, l.value)
      hi = Math.max(hi, l.value)
    }
  }
  // A flat signal gets a visible band around it rather than a hair-thin axis.
  const pad = hi - lo > 0 ? (hi - lo) * 0.08 : Math.max(Math.abs(hi) * 0.5, 1)
  return { min: lo - pad, max: hi + pad, offChart }
}

export interface YAxis {
  min: number
  max: number
  /** The distance between ticks: 1, 2 or 5 times a power of ten. */
  interval: number
}

/**
 * Round ticks for an extent: at most `ticks` steps of 1, 2 or 5 times a power of ten, plus up to
 * one more at each end, where both ends are put on a step. Left to itself the chart starts at the
 * padded minimum, which gives labels such as `2.1M` under `3M`.
 */
export function niceAxis(min: number, max: number, ticks = 5): YAxis {
  const span = max - min > 0 ? max - min : Math.max(Math.abs(max), 1)
  const raw = span / ticks
  const mag = 10 ** Math.floor(Math.log10(raw))
  const r = raw / mag
  const interval = (r <= 1 ? 1 : r <= 2 ? 2 : r <= 5 ? 5 : 10) * mag
  return {
    min: Math.floor(min / interval) * interval,
    max: Math.ceil(max / interval) * interval,
    interval,
  }
}
