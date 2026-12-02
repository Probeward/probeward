import { describe, expect, it } from 'vitest'
import type { AnomalyDevice, AnomalySettings } from '@/api/types'
import {
  anomalySource,
  checkAnomalyDraft,
  describeAnomaly,
  draftOf,
  effectiveSettings,
  foldedLabel,
  OFF_SETTINGS,
  settingsByChannel,
  totalAnomalies,
} from './anomaly'

const both: AnomalySettings = {
  direction: 'both',
  sensitivity: 'medium',
  min_deviation: 1_000_000,
  persist_n: 3,
  persist_m: 5,
}

describe('checkAnomalyDraft', () => {
  const draft = (over: Partial<ReturnType<typeof draftOf>> = {}) => ({ ...draftOf(both), ...over })

  it('accepts settings the API accepts', () => {
    expect(checkAnomalyDraft(draft()).settings).toEqual(both)
    expect(checkAnomalyDraft(draft({ persist_n: 20, persist_m: 20 })).errors).toEqual({})
    expect(checkAnomalyDraft(draft({ persist_n: 1, persist_m: 1 })).errors).toEqual({})
    expect(checkAnomalyDraft(draft({ min_deviation: 0 })).errors).toEqual({})
  })

  it('treats an empty minimum deviation as zero', () => {
    expect(checkAnomalyDraft(draft({ min_deviation: '' })).settings?.min_deviation).toBe(0)
  })

  it('rejects a negative or non-numeric minimum deviation', () => {
    expect(checkAnomalyDraft(draft({ min_deviation: -1 })).errors.min_deviation).toBeTruthy()
    expect(checkAnomalyDraft(draft({ min_deviation: 'abc' })).errors.min_deviation).toBeTruthy()
    expect(checkAnomalyDraft(draft({ min_deviation: -1 })).settings).toBeNull()
  })

  it('requires 1 <= n <= m <= 20', () => {
    const bad: [string | number, string | number][] = [
      [0, 5],
      [6, 5],
      [3, 21],
      [1, 0],
      [2.5, 5],
      ['', 5],
    ]
    for (const [n, m] of bad) {
      const r = checkAnomalyDraft(draft({ persist_n: n, persist_m: m }))
      expect(r.errors.persist, `${n} of ${m}`).toBeTruthy()
      expect(r.settings).toBeNull()
    }
  })
})

describe('defaults and overrides', () => {
  it('says whether a channel has its own override', () => {
    expect(anomalySource('in_bps', { in_bps: both })).toBe('override')
    expect(anomalySource('out_bps', { in_bps: both })).toBe('default')
    expect(anomalySource('in_bps', undefined)).toBe('default')
  })

  it('falls back to off when the kind has nothing for the channel', () => {
    expect(effectiveSettings('x', {})).toEqual(OFF_SETTINGS)
    expect(effectiveSettings('in_bps', { in_bps: both })).toEqual(both)
  })

  it('describes a setting with the minimum deviation in the channel unit', () => {
    expect(describeAnomaly(OFF_SETTINGS, 'bit/s')).toBe('off')
    const text = describeAnomaly({ ...both, min_deviation: 50 }, 'ms')
    expect(text).toContain('above or below')
    expect(text).toContain('medium')
    expect(text).toContain('3 of 5')
    expect(text).toContain('50 ms')
  })
})

describe('device summary', () => {
  const device = (name: string, n: number): AnomalyDevice => ({
    device_id: name,
    device_name: name,
    group_path: [],
    anomalies: Array.from({ length: n }, (_, i) => ({
      sensor_id: `s${i}`,
      sensor_name: 'port',
      channel: 'in_bps',
      channel_name: 'In',
      unit: 'bit/s',
      breach: 'above' as const,
      since: '2026-12-01T10:00:00Z',
      value: 4e8,
      lower: 1e6,
      usual: 5e7,
      upper: 7e7,
    })),
  })

  it('folds a device to "N channels on <device>"', () => {
    expect(foldedLabel(device('web-01', 3))).toBe('3 channels on web-01')
    expect(foldedLabel(device('web-01', 1))).toBe('1 channel on web-01')
  })

  it('counts every channel on every device', () => {
    expect(totalAnomalies([device('a', 3), device('b', 2)])).toBe(5)
    expect(totalAnomalies([])).toBe(0)
  })
})

describe('settings from the server', () => {
  it('fills fields the schema calls optional and keeps absence as absence', () => {
    expect(settingsByChannel(null)).toBeUndefined()
    expect(settingsByChannel({ in_bps: { direction: 'both' } })).toEqual({
      in_bps: { ...OFF_SETTINGS, direction: 'both' },
    })
  })
})
