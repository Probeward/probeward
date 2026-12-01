import { describe, expect, it } from 'vitest'
import {
  ageOf,
  formatAge,
  formatAxisNumber,
  formatBytes,
  formatDuration,
  formatNumber,
  formatSeconds,
  formatUntil,
  formatValue,
} from './format'

describe('formatDuration', () => {
  it('shows seconds under a minute', () => {
    expect(formatDuration(0)).toBe('0 s')
    expect(formatDuration(59)).toBe('59 s')
  })
  it('keeps two units at most', () => {
    expect(formatDuration(90)).toBe('1 m 30 s')
    expect(formatDuration(3600)).toBe('1 h')
    expect(formatDuration(3 * 86400 + 5 * 3600 + 20 * 60)).toBe('3 d 5 h')
  })
  it('never goes negative', () => {
    expect(formatDuration(-5)).toBe('0 s')
  })
})

describe('formatAge', () => {
  const now = Date.UTC(2026, 10, 27, 12, 0, 0)
  it('rounds down to the largest whole unit', () => {
    expect(formatAge(now - 12_000, now)).toBe('12 s')
    expect(formatAge(now - 5 * 60_000 - 40_000, now)).toBe('5 m')
    expect(formatAge(now - 3 * 3600_000, now)).toBe('3 h')
    expect(formatAge(now - 2 * 86400_000, now)).toBe('2 d')
  })
  it('treats a time in the future as zero', () => {
    expect(formatAge(now + 5000, now)).toBe('0 s')
  })
  it('handles missing and invalid input', () => {
    expect(ageOf(null, now)).toBeNull()
    expect(ageOf('not a date', now)).toBeNull()
    expect(ageOf(new Date(now - 90_000).toISOString(), now)).toBe('1 m')
  })
  it('says when something is due', () => {
    expect(formatUntil(new Date(now + 14 * 60_000).toISOString(), now)).toBe('in 14 m')
    expect(formatUntil(new Date(now - 1000).toISOString(), now)).toBe('now')
  })
})

describe('formatNumber', () => {
  it('keeps a few significant digits', () => {
    expect(formatNumber(0)).toBe('0')
    expect(formatNumber(0.00432)).toBe('0.004')
    expect(formatNumber(12.345)).toBe('12.3')
    expect(formatNumber(123.6)).toBe('124')
    expect(formatNumber(1500)).toBe('1.5k')
    expect(formatNumber(3_200_000)).toBe('3.2M')
    expect(formatNumber(-2500)).toBe('-2.5k')
  })
})

describe('formatBytes', () => {
  it('uses binary prefixes', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(1023)).toBe('1023 B')
    expect(formatBytes(1024)).toBe('1 KiB')
    expect(formatBytes(42_000_000_000)).toBe('39.1 GiB')
  })
})

describe('formatValue', () => {
  it('puts the unit after the number', () => {
    expect(formatValue(12.34, 'ms')).toBe('12.3 ms')
    expect(formatValue(97, '%')).toBe('97 %')
    expect(formatValue(200, '')).toBe('200')
  })
  it('converts units that have a larger form', () => {
    expect(formatValue(1200, 'ms')).toBe('1.2 s')
    expect(formatValue(1_900_000, 's')).toBe('21 d 23 h')
    expect(formatValue(30, 's')).toBe('30 s')
    expect(formatValue(2048, 'B')).toBe('2 KiB')
  })
  it('says so when there is no value', () => {
    expect(formatValue(null, 'ms')).toBe('no value')
    expect(formatValue(undefined, 'ms')).toBe('no value')
  })
})

describe('formatSeconds', () => {
  it('calls zero off', () => {
    expect(formatSeconds(0)).toBe('off')
    expect(formatSeconds(60)).toBe('1 m')
  })
})

describe('formatAxisNumber', () => {
  it('tells ticks 0.1 apart near 150 from each other', () => {
    const labels = [150, 150.1, 150.2, 150.3].map((v) => formatAxisNumber(v, 0.1))
    expect(labels).toEqual(['150', '150.1', '150.2', '150.3'])
  })

  it('keeps the SI suffix and adds decimals only when the step needs them', () => {
    expect(formatAxisNumber(3e6, 1e6)).toBe('3M')
    expect(formatAxisNumber(4.5e6, 5e5)).toBe('4.5M')
    expect(formatAxisNumber(2500, 500)).toBe('2.5k')
  })

  it('shows small steps and negatives', () => {
    expect(formatAxisNumber(-0.5, 0.5)).toBe('-0.5')
    expect(formatAxisNumber(0.002, 0.001)).toBe('0.002')
    expect(formatAxisNumber(0, 0.1)).toBe('0')
  })
})
