/** Turns the band the API returns into what the channel graph draws. Pure. */
import type { BandPoint, BandResponse } from '@/api/types'
import type { Pt } from './chartData'

/** The band has one point per 5-minute slot. */
export const SLOT_MS = 5 * 60_000

/** The API answers at most this long a range. */
export const MAX_BAND_MS = 31 * 86_400_000

/** Days of history a channel needs before a band is drawn. */
export const LEARNING_DAYS = 7

export interface BandSeries {
  lower: Pt[]
  /** upper - lower, stacked on `lower` to shade the usual range. */
  width: Pt[]
  usual: Pt[]
}

/**
 * Builds the three line series. A slot missing from the answer breaks the line, as in the
 * value series, so a gap is never drawn as a usual range.
 */
export function bandSeries(points: BandPoint[]): BandSeries {
  const lower: Pt[] = []
  const width: Pt[] = []
  const usual: Pt[] = []
  let prev: number | null = null
  for (const p of points) {
    const t = Date.parse(p.t)
    if (Number.isNaN(t)) continue
    if (prev !== null && t - prev > SLOT_MS * 1.5) {
      const gap = prev + SLOT_MS
      lower.push([gap, null])
      width.push([gap, null])
      usual.push([gap, null])
    }
    lower.push([t, p.lower])
    width.push([t, Math.max(0, p.upper - p.lower)])
    usual.push([t, p.usual])
    prev = t
  }
  return { lower, width, usual }
}

/** The part of a time window the band can be asked for: the newest 31 days of it. */
export function bandWindow(from: number, to: number): { from: number; to: number } {
  return { from: Math.max(from, to - MAX_BAND_MS), to }
}

/** The note under a graph while the channel has no band yet, or `null` when there is nothing to say. */
export function learningNote(
  band: Pick<BandResponse, 'mode' | 'learned_days'> | null | undefined,
): string | null {
  if (!band || band.mode !== 'learning') return null
  const days = Math.min(Math.max(0, Math.floor(band.learned_days)), LEARNING_DAYS)
  return `learning, ${days} of ${LEARNING_DAYS} days`
}

/** The smallest and largest value the band reaches, for widening the y axis. */
export function bandExtent(points: BandPoint[]): { min: number; max: number } | null {
  if (points.length === 0) return null
  let min = Infinity
  let max = -Infinity
  for (const p of points) {
    min = Math.min(min, p.lower)
    max = Math.max(max, p.upper)
  }
  return Number.isFinite(min) && Number.isFinite(max) ? { min, max } : null
}
