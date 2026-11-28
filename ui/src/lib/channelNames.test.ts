import { describe, expect, it } from 'vitest'
import type { SensorKindInfo } from '@/api/types'
import {
  buildIndex,
  channelMeta,
  formatChannelValue,
  hasUndescribedKey,
  metaOfDetail,
  valueLabel,
} from './channelNames'
import { readFacts } from './incidentFacts'
import { status } from './testData'
import { valueParts, valueSummary } from './sensorView'

function kind(): SensorKindInfo {
  return {
    kind: 'script',
    display_name: 'Script',
    description: '',
    failure_means: '',
    suggested_interval_secs: 60,
    reachability: false,
    params_schema: {},
    admin_only: true,
    credential: null,
    channels: [
      { key: 'run_ms', name: 'Run time', unit: 'ms', value_map: [], optional: false },
      { key: 'plain', name: 'Plain thing', unit: '', value_map: [], optional: false },
    ],
  }
}

const index = buildIndex([
  {
    sensor_id: 's1',
    channels: [
      { key: 'queue', name: 'Queue depth', unit: 'messages', value_map: [] },
      { key: 'run_ms', name: 'Own run time', unit: 's', value_map: [] },
    ],
  },
])

describe('channel metadata lookup order', () => {
  it("prefers the sensor's own names, then the kind's, then the bare key", () => {
    const names = index.get('s1')
    const m = (name: string, unit: string) => ({ name, unit, value_map: [] })
    expect(channelMeta('queue', names, kind())).toEqual(m('Queue depth', 'messages'))
    // The server already resolved who wins for a key it lists, so the list is taken as it is.
    expect(channelMeta('run_ms', names, kind())).toEqual(m('Own run time', 's'))
    expect(channelMeta('plain', names, kind())).toEqual(m('Plain thing', ''))
    expect(channelMeta('mystery', names, kind())).toEqual(m('mystery', ''))
    expect(channelMeta('mystery', undefined, undefined)).toEqual(m('mystery', ''))
    expect(channelMeta('run_ms', undefined, kind())).toEqual(m('Run time', 'ms'))
  })

  it('shows names as plain text and keeps an unknown unit as it came', () => {
    const odd = buildIndex([
      {
        sensor_id: 's2',
        channels: [{ key: 'a', name: '<b>x</b>', unit: 'furlongs', value_map: [] }],
      },
    ])
    const parts = valueParts(
      status({ last_values: [{ key: 'a', value: 3 }] }),
      undefined,
      odd.get('s2'),
    )
    expect(parts).toEqual([{ key: 'a', name: '<b>x</b>', text: '3 furlongs' }])
  })

  it('formats values by the unit the sensor reported', () => {
    const st = status({
      last_values: [
        { key: 'queue', value: 12 },
        { key: 'run_ms', value: 90 },
        { key: 'other', value: 1.5 },
        { key: 'plain', value: null },
      ],
    })
    const parts = valueParts(st, kind(), index.get('s1'))
    expect(parts.map((p) => `${p.name}: ${p.text}`)).toEqual([
      'Queue depth: 12 messages',
      'Own run time: 1 m 30 s',
      'other: 1.5',
      'Plain thing: no value',
    ])
    expect(valueSummary(st, kind(), 2, index.get('s1'))).toBe('12 messages · 1 m 30 s +2')
  })

  it('notices a channel nothing describes', () => {
    const names = index.get('s1')
    expect(hasUndescribedKey(['queue', 'run_ms'], names, kind())).toBe(false)
    expect(hasUndescribedKey(['plain'], undefined, kind())).toBe(false)
    expect(hasUndescribedKey(['fresh_key'], names, kind())).toBe(true)
  })
})

describe('value labels', () => {
  const state = buildIndex([
    {
      sensor_id: 's3',
      channels: [
        {
          key: 'svc',
          name: 'Service',
          unit: '',
          value_map: [
            { value: 1, label: 'Running', health: 'up' },
            { value: 0, label: 'Stopped', health: 'down' },
          ],
        },
      ],
    },
  ])

  it('shows the label of a state in summaries and the number when there is none', () => {
    const names = state.get('s3')
    const st = status({
      last_values: [
        { key: 'svc', value: 1 },
        { key: 'svc', value: 2 },
        { key: 'svc', value: 0.5 },
      ],
    })
    expect(valueParts(st, undefined, names).map((p) => p.text)).toEqual(['Running', '2', '0.5'])
    const meta = channelMeta('svc', names, undefined)
    expect(valueLabel(1, meta)).toBe('Running')
    expect(valueLabel(null, meta)).toBeNull()
    expect(formatChannelValue(0, meta)).toBe('Stopped')
  })

  it('reads an incident with the channel names, units and labels of its sensor', () => {
    const meta = metaOfDetail([
      { key: 'svc', name: 'Service', unit: '', value_map: [{ value: 1, label: 'Running' }] },
      { key: 'rtt', name: 'Round trip', unit: 'ms', value_map: [] },
    ] as never)
    const f = readFacts(
      {
        trigger: { type: 'limit', channel: 'rtt', value: 812, bound: 'error_max', limit: 500 },
        last_good: {
          age_secs: 5,
          sample: {
            channels: [
              { key: 'svc', value: 1 },
              { key: 'rtt', value: 40 },
              { key: 'gone', value: 3 },
              { key: 'rtt', value: null },
            ],
          },
        },
      },
      meta,
    )
    expect(f.trigger).toContainEqual({ label: 'Channel', value: 'Round trip' })
    expect(f.trigger).toContainEqual({ label: 'Value', value: '812 ms' })
    expect(f.trigger).toContainEqual({ label: 'Limit', value: '500 ms' })
    expect(f.lastGood?.values).toEqual([
      { name: 'Service', text: 'Running' },
      { name: 'Round trip', text: '40 ms' },
      { name: 'gone', text: '3' },
      { name: 'Round trip', text: 'no value' },
    ])
    // Without the sensor's channels the record reads as it always did.
    const plain = readFacts({ trigger: { type: 'limit', channel: 'rtt', value: 812 } })
    expect(plain.trigger).toContainEqual({ label: 'Channel', value: 'rtt' })
    expect(plain.trigger).toContainEqual({ label: 'Value', value: '812' })
  })
})
