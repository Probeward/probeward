import { describe, expect, it } from 'vitest'
import type { BandPoint } from '@/api/types'
import { bandExtent, bandSeries, bandWindow, learningNote, MAX_BAND_MS } from './anomalyBand'

const at = (min: number) => new Date(Date.UTC(2026, 11, 1, 10, min)).toISOString()
const point = (min: number, lower: number, usual: number, upper: number): BandPoint => ({
  t: at(min),
  lower,
  usual,
  upper,
})

describe('bandSeries', () => {
  it('stacks the width on the lower bound and keeps the usual line', () => {
    const s = bandSeries([point(0, 10, 20, 40), point(5, 12, 22, 30)])
    expect(s.lower.map((p) => p[1])).toEqual([10, 12])
    expect(s.width.map((p) => p[1])).toEqual([30, 18])
    expect(s.usual.map((p) => p[1])).toEqual([20, 22])
    expect(s.lower[0]?.[0]).toBe(Date.parse(at(0)))
  })

  it('breaks the line where slots are missing', () => {
    const s = bandSeries([point(0, 1, 2, 3), point(5, 1, 2, 3), point(30, 1, 2, 3)])
    expect(s.lower.map((p) => p[1])).toEqual([1, 1, null, 1])
    expect(s.width[2]).toEqual([Date.parse(at(10)), null])
  })

  it('never draws a negative width', () => {
    expect(bandSeries([point(0, 5, 5, 4)]).width[0]?.[1]).toBe(0)
  })

  it('is empty without points, and has an extent only with them', () => {
    expect(bandSeries([]).lower).toEqual([])
    expect(bandExtent([])).toBeNull()
    expect(bandExtent([point(0, 2, 3, 9), point(5, 1, 3, 4)])).toEqual({ min: 1, max: 9 })
  })
})

describe('learning note and window', () => {
  it('says how many of the 7 days are learnt', () => {
    expect(learningNote({ mode: 'learning', learned_days: 3 })).toBe('learning, 3 of 7 days')
    expect(learningNote({ mode: 'learning', learned_days: 0 })).toBe('learning, 0 of 7 days')
    expect(learningNote({ mode: 'learning', learned_days: 12 })).toBe('learning, 7 of 7 days')
  })

  it('has no note once there is a band, or without one', () => {
    expect(learningNote({ mode: 'weekly', learned_days: 30 })).toBeNull()
    expect(learningNote({ mode: 'daily', learned_days: 8 })).toBeNull()
    expect(learningNote(null)).toBeNull()
  })

  it('asks for at most the newest 31 days', () => {
    const to = Date.UTC(2026, 11, 1)
    expect(bandWindow(to - 90 * 86_400_000, to)).toEqual({ from: to - MAX_BAND_MS, to })
    expect(bandWindow(to - 3_600_000, to)).toEqual({ from: to - 3_600_000, to })
  })
})
