import { describe, expect, it } from 'vitest'
import {
  combinedFromParams,
  combinedToParams,
  emptyChannel,
  isDerivedKind,
  keyFromName,
  processFromParams,
  processToParams,
  validateCombined,
  validateProcess,
} from './derivedParams'

describe('a business process', () => {
  it('reads what the server stores and writes it back unchanged', () => {
    const stored = {
      sources: ['a', 'b', 'c'],
      down_when: { states: ['down'], at_least: 2 },
      warning_when: { states: ['warning', 'down'], at_least: 1 },
      unknown_as: 'ignore',
    }
    const form = processFromParams(stored)
    expect(form.down).toEqual({ mode: 'at_least', count: 2, states: 'down' })
    expect(form.warning.states).toBe('warning_down')
    expect(processToParams(form)).toEqual(stored)
  })

  it('falls back to the server defaults for a new sensor', () => {
    const form = processFromParams(undefined)
    expect(form.sources).toEqual([])
    expect(form.unknownAs).toBe('warning')
    expect(processToParams(form).down_when).toEqual({ states: ['down'], at_least: 1 })
  })

  it('writes "all" without a count', () => {
    const form = processFromParams({ sources: ['a'], down_when: { states: ['down'], all: true } })
    expect(form.down.mode).toBe('all')
    expect(processToParams(form).down_when).toEqual({ states: ['down'], all: true })
  })

  it('asks for sources and a count that fits them', () => {
    const form = processFromParams({ sources: ['a', 'b'] })
    expect(validateProcess({ ...form, sources: [] }).sources).toBeTruthy()
    form.down.count = 3
    expect(validateProcess(form).down_when).toMatch(/only 2 sources/)
    form.down.count = 2
    expect(validateProcess(form)).toEqual({})
  })
})

describe('a combined sensor', () => {
  const stored = {
    channels: [
      {
        key: 'total',
        name: 'Total',
        unit: 'bit/s',
        function: 'sum',
        inputs: [{ sensor: 'a', channel: 'in_bps' }],
      },
    ],
    state_from_sources: false,
    missing: 'skip',
  }

  it('round-trips its channels', () => {
    expect(combinedToParams(combinedFromParams(stored))).toEqual(stored)
  })

  it('makes a key from a name', () => {
    expect(keyFromName('Total traffic (in + out)')).toBe('total_traffic_in_out')
    expect(keyFromName('  ')).toBe('')
  })

  it('checks keys, inputs and the two inputs of a difference', () => {
    const f = combinedFromParams(undefined)
    expect(f.channels).toHaveLength(1)
    const e = validateCombined(f)
    expect(e['channels[0].key']).toBeTruthy()
    expect(e['channels[0].inputs']).toBeTruthy()
    const c = { ...emptyChannel(), key: 'gap', name: 'Gap', fn: 'difference' as const }
    c.inputs = [{ sensor: 'a', channel: 'x' }]
    expect(validateCombined({ ...f, channels: [c] })['channels[0].inputs']).toMatch(/exactly two/)
    c.inputs.push({ sensor: 'b', channel: 'x' })
    expect(validateCombined({ ...f, channels: [c] })).toEqual({})
    const twice = validateCombined({ ...f, channels: [c, { ...c }] })
    expect(twice['channels[1].key']).toMatch(/Another channel/)
  })
})

it('knows the two kinds', () => {
  expect(isDerivedKind('combined')).toBe(true)
  expect(isDerivedKind('business_process')).toBe(true)
  expect(isDerivedKind('ping')).toBe(false)
})
