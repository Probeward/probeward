import { describe, expect, it } from 'vitest'
import { choosable, defaultPicks, type Preview } from './discovery'

const sensor = (key: string, selected = true) =>
  ({ discovery_key: key, kind: 'tcp', name: key, selected }) as NonNullable<
    Preview['additions']
  >[number]

describe('choosable', () => {
  const p = {
    state: 'new',
    deviceId: null,
    deviceName: null,
    additions: [sensor('ping'), sensor('tcp:22')],
    optional: [sensor('guest:102', false)],
    unchanged: [sensor('tcp:80')],
  } as unknown as Preview

  it('lists the additions ticked, then the optional ones unticked, never what is there', () => {
    expect(choosable(p).map((c) => [c.key, c.ticked])).toEqual([
      ['ping', true],
      ['tcp:22', true],
      ['guest:102', false],
    ])
  })

  it('ticks only the additions by default', () => {
    expect([...defaultPicks(p)]).toEqual(['ping', 'tcp:22'])
    expect(choosable(null)).toEqual([])
  })
})
