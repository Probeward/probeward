import { describe, expect, it } from 'vitest'
import { healthLevel } from './sensorView'
import {
  anomalyMark,
  countSensor,
  emptyCounts,
  handlingOf,
  mergeCounts,
  sensorLevel,
  worstLevel,
  LEVEL_RANK,
} from './status'
import { status } from './testData'

describe('sensorLevel', () => {
  it('maps health when the data is fresh', () => {
    expect(sensorLevel(status({ health: 'up' }))).toBe('up')
    expect(sensorLevel(status({ health: 'warning' }))).toBe('warning')
    expect(sensorLevel(status({ health: 'down' }))).toBe('down')
  })
  it('is unknown for a sensor that has never been read', () => {
    expect(sensorLevel(null)).toBe('unknown')
    expect(sensorLevel(status({ health: null, freshness: 'unknown' }))).toBe('unknown')
  })
  it('keeps freshness apart from health', () => {
    // The last good value was up, but the last poll failed: a collection failure, not Down.
    expect(sensorLevel(status({ health: 'up', freshness: 'collection_failure' }))).toBe('failure')
    // A stale up reading is unknown, not up.
    expect(sensorLevel(status({ health: 'up', freshness: 'unknown' }))).toBe('unknown')
  })
  it('lets a measured Down outrank a failed collection', () => {
    expect(sensorLevel(status({ health: 'down', freshness: 'collection_failure' }))).toBe('down')
  })
  it('orders worst first', () => {
    expect(LEVEL_RANK.down).toBeGreaterThan(LEVEL_RANK.failure)
    expect(LEVEL_RANK.failure).toBeGreaterThan(LEVEL_RANK.warning)
    expect(LEVEL_RANK.warning).toBeGreaterThan(LEVEL_RANK.unknown)
    expect(LEVEL_RANK.unknown).toBeGreaterThan(LEVEL_RANK.up)
  })
})

describe('roll-up counts', () => {
  it('counts levels and handling separately', () => {
    const c = emptyCounts()
    countSensor(c, status({ health: 'up' }))
    countSensor(c, status({ health: 'down', acknowledged: true }))
    countSensor(c, status({ health: 'down', suppressed: true }))
    countSensor(c, status({ health: 'warning', simulated: true }))
    countSensor(c, null)
    expect(c).toMatchObject({
      up: 1,
      down: 2,
      warning: 1,
      unknown: 1,
      total: 5,
      acknowledged: 1,
      suppressed: 1,
      simulated: 1,
    })
  })
  it('counts a sensor below a paused node as paused', () => {
    const c = emptyCounts()
    countSensor(c, status(), true)
    expect(c.paused).toBe(1)
    expect(c.up).toBe(1)
  })
  it('merges children into a parent', () => {
    const a = emptyCounts()
    const b = emptyCounts()
    countSensor(a, status({ health: 'down' }))
    countSensor(b, status({ health: 'warning' }))
    countSensor(b, status({ health: 'up' }))
    mergeCounts(a, b)
    expect(a).toMatchObject({ down: 1, warning: 1, up: 1, total: 3 })
  })
  it('reports the worst level present', () => {
    const c = emptyCounts()
    expect(worstLevel(c)).toBeNull()
    countSensor(c, status({ health: 'up' }))
    expect(worstLevel(c)).toBe('up')
    countSensor(c, null)
    expect(worstLevel(c)).toBe('unknown')
    countSensor(c, status({ health: 'warning' }))
    expect(worstLevel(c)).toBe('warning')
    countSensor(c, status({ freshness: 'collection_failure' }))
    expect(worstLevel(c)).toBe('failure')
    countSensor(c, status({ health: 'down' }))
    expect(worstLevel(c)).toBe('down')
  })
})

describe('handlingOf', () => {
  it('lists the flags that apply, simulated first', () => {
    expect(handlingOf(status({ acknowledged: true, simulated: true, suppressed: true }))).toEqual([
      'simulated',
      'suppressed',
      'acknowledged',
    ])
  })
  it('adds paused when an ancestor is paused', () => {
    expect(handlingOf(status(), true)).toEqual(['paused'])
    expect(handlingOf(null, true)).toEqual(['paused'])
    expect(handlingOf(null)).toEqual([])
  })
})

describe('anomalies in the status', () => {
  const anomalies = [{ channel: 'in_bps', breach: 'above' as const, since: '2026-12-01T10:00:00Z' }]

  it('gives a sensor that is up with an anomaly its own level, and one without up', () => {
    expect(sensorLevel(status({ health: 'up', anomalies }))).toBe('anomaly')
    expect(sensorLevel(status({ health: 'up', anomalies: [] }))).toBe('up')
    expect(sensorLevel(status({ health: 'up' }))).toBe('up')
  })

  it('leaves a worse level as it is', () => {
    expect(sensorLevel(status({ health: 'down', anomalies }))).toBe('down')
    expect(sensorLevel(status({ health: 'warning', anomalies }))).toBe('warning')
    expect(sensorLevel(status({ health: 'up', freshness: 'collection_failure', anomalies }))).toBe(
      'failure',
    )
  })

  it('marks a warning that is only an anomaly as orange, and adds the marker to the rest', () => {
    expect(anomalyMark(status({ health: 'up', anomalies }))).toBe('orange')
    expect(anomalyMark(status({ health: 'warning', anomalies }))).toBe('marker')
    expect(anomalyMark(status({ health: 'down', anomalies }))).toBe('marker')
    expect(anomalyMark(status({ health: 'up' }))).toBeNull()
    expect(anomalyMark(null)).toBeNull()
  })

  it('shows health as Warning for an anomaly, while the measured health stays Up', () => {
    const s = status({ health: 'up', anomalies })
    expect(healthLevel(s)).toBe('warning')
    expect(s.health).toBe('up')
  })

  it('rolls up apart from warnings, below a limit warning and above unknown', () => {
    const c = emptyCounts()
    countSensor(c, status({ health: 'up', anomalies }))
    countSensor(c, status({ health: 'up' }))
    expect(c.anomaly).toBe(1)
    expect(c.warning).toBe(0)
    expect(worstLevel(c)).toBe('anomaly')
    countSensor(c, status({ freshness: 'unknown' }))
    expect(worstLevel(c)).toBe('anomaly')
    countSensor(c, status({ health: 'warning' }))
    expect(worstLevel(c)).toBe('warning')
    expect(LEVEL_RANK.warning).toBeGreaterThan(LEVEL_RANK.anomaly)
    expect(LEVEL_RANK.anomaly).toBeGreaterThan(LEVEL_RANK.unknown)
  })
})
