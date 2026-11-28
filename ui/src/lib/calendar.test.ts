import { describe, expect, it } from 'vitest'
import { mount } from '@vue/test-utils'
import type { MaintenanceWindow } from '@/api/types'
import HandlingChips from '@/components/status/HandlingChips.vue'
import {
  activeByNode,
  choiceFromValue,
  choiceValue,
  describeDays,
  describeSpec,
  describeTiming,
  fromLocalInput,
  isLocalTime,
  nextQuarter,
  parseDates,
  toLocalInput,
} from './calendar'
import { handlingOf } from './status'
import { status } from './testData'

describe('describeDays', () => {
  it('joins runs of three or more days', () => {
    expect(describeDays(['mon', 'tue', 'wed', 'thu', 'fri'])).toBe('Mon-Fri')
    expect(describeDays(['fri', 'mon', 'wed'])).toBe('Mon, Wed, Fri')
    expect(describeDays(['sat', 'sun'])).toBe('Sat, Sun')
    expect(describeDays(['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'])).toBe('Every day')
  })
})

describe('describeSpec', () => {
  it('lists ranges, the zone and the exception count', () => {
    expect(
      describeSpec({
        time_zone: 'Europe/Sarajevo',
        ranges: [
          { days: ['mon', 'tue', 'wed', 'thu', 'fri'], start: '08:00', end: '17:00' },
          { days: ['sat'], start: '22:00', end: '02:00' },
        ],
        exceptions: ['2026-12-25'],
      }),
    ).toBe(
      'Mon-Fri 08:00-17:00; Sat 22:00-02:00 (next day) (Europe/Sarajevo), closed on 1 exception date',
    )
  })
})

describe('describeTiming', () => {
  it('describes recurring windows with their elapsed duration', () => {
    expect(
      describeTiming({
        type: 'weekly',
        time_zone: 'UTC',
        days: ['sun'],
        start: '22:00',
        duration_minutes: 150,
      }),
    ).toBe('Weekly on Sun at 22:00 for 2 h 30 m (UTC)')
    expect(
      describeTiming({
        type: 'monthly',
        time_zone: 'America/New_York',
        day: { type: 'weekday', week: 'second', weekday: 'tue' },
        start: '02:00',
        duration_minutes: 60,
      }),
    ).toBe('Monthly on the second Tuesday at 02:00 for 1 h (America/New_York)')
    expect(
      describeTiming({
        type: 'monthly',
        time_zone: 'UTC',
        day: { type: 'day', day: 31 },
        start: '01:00',
        duration_minutes: 30,
      }),
    ).toContain('on day 31')
  })
})

describe('schedule choice', () => {
  it('maps the select value to the setting and back', () => {
    expect(choiceValue('always')).toBe('always')
    expect(choiceValue({ schedule: 's1' })).toBe('s1')
    expect(choiceValue(null)).toBe('')
    expect(choiceFromValue('always')).toBe('always')
    expect(choiceFromValue('s1')).toEqual({ schedule: 's1' })
    expect(choiceFromValue('')).toBeNull()
  })
})

describe('parseDates and isLocalTime', () => {
  it('accepts real dates only, sorted and without repeats', () => {
    expect(parseDates('2026-12-26\n2026-12-25, 2026-12-25')).toEqual({
      dates: ['2026-12-25', '2026-12-26'],
      invalid: [],
    })
    expect(parseDates('2026-02-30 tomorrow').invalid).toEqual(['2026-02-30', 'tomorrow'])
  })
  it('accepts 24:00 only as itself', () => {
    expect(isLocalTime('08:30')).toBe(true)
    expect(isLocalTime('24:00')).toBe(true)
    expect(isLocalTime('24:01')).toBe(false)
    expect(isLocalTime('8:30')).toBe(false)
  })
})

describe('local inputs', () => {
  it('round-trips a datetime-local value', () => {
    const d = new Date(2026, 11, 2, 9, 45)
    const v = toLocalInput(d)
    expect(v).toBe('2026-12-02T09:45')
    expect(fromLocalInput(v)).toBe(d.toISOString())
    expect(fromLocalInput('nonsense')).toBeNull()
  })
  it('rounds up to the next quarter hour', () => {
    const t = Date.UTC(2026, 11, 2, 9, 7)
    expect(nextQuarter(t).toISOString()).toBe('2026-12-02T09:15:00.000Z')
  })
})

function win(over: Partial<MaintenanceWindow>): MaintenanceWindow {
  return {
    id: 'w1',
    name: 'Upgrade',
    reason: 'Firmware',
    node: { type: 'device', id: 'd1' },
    node_name: 'web-1',
    timing: { type: 'once', start: '2026-12-02T09:00:00Z', end: '2026-12-02T10:00:00Z' },
    stop_polling: false,
    active: true,
    current: { start: '2026-12-02T09:00:00Z', end: '2026-12-02T10:00:00Z' },
    upcoming: [],
    created_at: '2026-12-01T00:00:00Z',
    updated_at: '2026-12-01T00:00:00Z',
    version: 1,
    ...over,
  }
}

describe('activeByNode', () => {
  it('keeps the window that lasts longest per node and skips inactive ones', () => {
    const m = activeByNode([
      win({}),
      win({
        id: 'w2',
        name: 'Longer',
        current: { start: '2026-12-02T09:00:00Z', end: '2026-12-02T12:00:00Z' },
      }),
      win({ id: 'w3', node: { type: 'group', id: 'g1' }, active: false, current: null }),
    ])
    expect(m.get('device:d1')?.name).toBe('Longer')
    expect(m.has('group:g1')).toBe(false)
  })
})

describe('maintenance handling', () => {
  it('flags a sensor in a window or outside its schedule', () => {
    const s = status({
      maintenance: {
        window: 'w1',
        name: 'Upgrade',
        until: '2026-12-02T10:00:00Z',
        stop_polling: false,
      },
      outside_schedule: null,
    })
    expect(handlingOf(s)).toEqual(['maintenance'])
    expect(
      handlingOf(status({ outside_schedule: { schedule: 's', name: 'Office', until: null } })),
    ).toEqual(['outside_schedule'])
  })

  it('names the window and its end', () => {
    const w = mount(HandlingChips, {
      props: {
        flags: ['maintenance'],
        maintenance: { name: 'Upgrade', until: '2026-12-02T10:00:00Z' },
      },
    })
    expect(w.text()).toContain('Maintenance')
    expect(w.text()).toContain('Upgrade until')
  })
})
