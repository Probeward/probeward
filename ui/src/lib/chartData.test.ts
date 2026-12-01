import { describe, expect, it } from 'vitest'
import {
  buildSeries,
  failureMarks,
  formatAvailability,
  limitLines,
  limitState,
  niceAxis,
  RANGES,
  resolutionLabel,
  toLocalInput,
  yExtent,
} from './chartData'

const t = (min: number) => new Date(Date.UTC(2026, 10, 27, 12, min)).toISOString()
const pt = (min: number, avg: number, lo = avg - 1, hi = avg + 1) => ({
  bucket_start: t(min),
  min: lo,
  avg,
  max: hi,
})

describe('buildSeries', () => {
  it('builds average, minimum and a band of max minus min', () => {
    const s = buildSeries([pt(0, 10, 8, 14), pt(5, 11, 9, 12)], 300)
    expect(s.avg.map((p) => p[1])).toEqual([10, 11])
    expect(s.min.map((p) => p[1])).toEqual([8, 9])
    expect(s.band.map((p) => p[1])).toEqual([6, 3])
  })

  it('breaks the line where buckets are missing, instead of joining across the gap', () => {
    const s = buildSeries([pt(0, 10), pt(5, 11), pt(30, 12)], 300)
    expect(s.avg.map((p) => p[1])).toEqual([10, 11, null, 12])
    // The break is placed just after the last known bucket.
    expect(s.avg[2]![0]).toBe(Date.parse(t(10)))
  })

  it('does not break the line for ordinary jitter between buckets', () => {
    const s = buildSeries([pt(0, 10), pt(5, 11), pt(11, 12)], 300)
    expect(s.avg.some((p) => p[1] === null)).toBe(false)
  })

  it('handles no data', () => {
    expect(buildSeries([], 60).avg).toEqual([])
  })
})

describe('limits', () => {
  it('lists the limit lines that are set', () => {
    expect(limitLines({ warn_max: 80, error_max: 95 })).toEqual([
      { value: 80, side: 'warn', label: 'warning above' },
      { value: 95, side: 'error', label: 'error above' },
    ])
    expect(limitLines({ error_min: 7, warn_min: 21 }).map((l) => l.value)).toEqual([7, 21])
    expect(limitLines(null)).toEqual([])
  })

  it('judges a value against exclusive bounds', () => {
    const l = { warn_max: 80, error_max: 95 }
    expect(limitState(80, l)).toBe('ok')
    expect(limitState(81, l)).toBe('warning')
    expect(limitState(95, l)).toBe('warning')
    expect(limitState(96, l)).toBe('down')
    expect(limitState(5, { error_min: 7, warn_min: 21 })).toBe('down')
    expect(limitState(15, { error_min: 7, warn_min: 21 })).toBe('warning')
    expect(limitState(null, l)).toBe('none')
    expect(limitState(10, null)).toBe('ok')
  })
})

describe('yExtent', () => {
  it('covers the data and limits near it', () => {
    const s = buildSeries([pt(0, 70, 60, 80), pt(5, 75, 65, 85)], 300)
    const e = yExtent(s, limitLines({ warn_max: 85, error_max: 95 }))!
    expect(e.min).toBeLessThan(60)
    expect(e.max).toBeGreaterThan(95)
    expect(e.offChart).toEqual([])
  })

  it('keeps a quiet signal readable instead of squashing it under a far limit', () => {
    const s = buildSeries([pt(0, 4, 3, 5), pt(5, 6, 4, 8)], 300)
    const e = yExtent(s, limitLines({ warn_max: 200, error_max: 1000 }))!
    expect(e.max).toBeLessThan(20)
    expect(e.offChart.map((l) => l.value)).toEqual([200, 1000])
  })

  it('gives a flat signal a readable axis', () => {
    const e = yExtent(buildSeries([pt(0, 0, 0, 0), pt(5, 0, 0, 0)], 300), [])!
    expect(e.max - e.min).toBeGreaterThanOrEqual(2)
  })

  it('is null when there is nothing to draw', () => {
    expect(yExtent(buildSeries([], 60), [])).toBeNull()
  })
})

describe('time ranges', () => {
  it('offers the ranges up to a year', () => {
    expect(RANGES.map((r) => r.label)).toEqual(['1 h', '6 h', '24 h', '7 d', '30 d', '90 d', '1 y'])
  })
})

describe('resolution label', () => {
  it('says which level served and how wide a point is', () => {
    expect(resolutionLabel('raw', 288)).toBe('288 s per point, from raw polls')
    expect(resolutionLabel('5m', 900)).toBe('15 min per point, from 5-minute rollups')
    expect(resolutionLabel('1h', 7200)).toBe('2 h per point, from hourly rollups')
  })
})

describe('failure marks', () => {
  const start = Date.UTC(2026, 10, 1, 0, 0)
  const bucket = (offsetMin: number, failed: number) => ({
    bucket_start: new Date(start + offsetMin * 60_000).toISOString(),
    failed,
  })

  it('keeps listed failures and adds buckets that have failures nobody listed', () => {
    const listed = [start + 6 * 60_000]
    const marks = failureMarks(listed, [bucket(5, 1), bucket(60, 2), bucket(120, 0)], 300)
    expect(marks).toEqual([start + 6 * 60_000, start + 60 * 60_000 + 150_000])
  })

  it('does not mark a bucket twice when its failure is listed', () => {
    expect(failureMarks([start + 61 * 60_000], [bucket(60, 1)], 300)).toHaveLength(1)
  })
})

describe('availability figure', () => {
  it('never rounds a bad stretch up to 100', () => {
    expect(formatAvailability(99.999)).toBe('99.99 %')
    expect(formatAvailability(100)).toBe('100 %')
    expect(formatAvailability(87.5)).toBe('87.50 %')
    expect(formatAvailability(null)).toBe('\u2013')
  })
})

describe('custom range input', () => {
  it('formats a local date for a datetime-local input', () => {
    expect(toLocalInput(new Date(2026, 10, 28, 9, 5))).toBe('2026-11-28T09:05')
  })
})

describe('niceAxis', () => {
  it('puts both ends on a round step', () => {
    expect(niceAxis(2.1e6, 6.3e6)).toEqual({ min: 2e6, max: 7e6, interval: 1e6 })
  })

  it('gives a narrow range near a large value small steps', () => {
    const a = niceAxis(150.02, 150.58)
    expect(a.interval).toBeCloseTo(0.2)
    expect(a.min).toBeCloseTo(150)
    expect(a.max).toBeCloseTo(150.6)
  })

  it('keeps a short range to a few labels', () => {
    const a = niceAxis(1.8214e9, 1.8228e9)
    const steps = Math.round((a.max - a.min) / a.interval)
    expect(steps).toBeGreaterThanOrEqual(2)
    expect(steps).toBeLessThanOrEqual(6)
  })

  it('copes with a range of zero width', () => {
    const a = niceAxis(5, 5)
    expect(a.interval).toBe(1)
    expect(a.min).toBeLessThanOrEqual(5)
    expect(a.max).toBeGreaterThanOrEqual(5)
  })
})
