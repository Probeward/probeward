import { describe, expect, it } from 'vitest'
import { backoff, BACKOFF_MAX_MS, INITIAL, needsFullRefetch, step, type LiveState } from './live'

describe('connection state machine', () => {
  it('connects on start', () => {
    const s = step(INITIAL, 'start')
    expect(s.state.conn).toBe('connecting')
    expect(s.effects).toEqual(['connect'])
  })

  it('goes live on open and refetches, since data loaded while connecting may be stale', () => {
    const s = step(step(INITIAL, 'start').state, 'open')
    expect(s.state).toEqual({ conn: 'live', attempts: 0, everConnected: true })
    expect(s.effects).toEqual(['refetch'])
  })

  it('reconnects with a growing delay after errors', () => {
    let st: LiveState = step(step(INITIAL, 'start').state, 'open').state
    const delays: number[] = []
    for (let i = 0; i < 4; i++) {
      const s = step(st, 'error')
      expect(s.state.conn).toBe('reconnecting')
      expect(s.effects).toEqual(['connect'])
      delays.push(s.delayMs)
      st = s.state
    }
    expect(delays).toEqual([1000, 2000, 4000, 8000])
  })

  it('caps the delay', () => {
    expect(backoff(1)).toBe(1000)
    expect(backoff(50)).toBe(BACKOFF_MAX_MS)
  })

  it('refetches everything after a reconnect, because events were missed', () => {
    const live = step(step(INITIAL, 'start').state, 'open').state
    const lost = step(live, 'error').state
    const back = step(lost, 'open')
    expect(back.state.conn).toBe('live')
    expect(back.state.attempts).toBe(0)
    expect(back.effects).toEqual(['refetch'])
  })

  it('does not refetch again when an already-live connection opens', () => {
    const live = step(step(INITIAL, 'start').state, 'open').state
    expect(step(live, 'open').effects).toEqual([])
  })

  it('stops cleanly', () => {
    const live = step(step(INITIAL, 'start').state, 'open').state
    expect(step(live, 'stop').state).toEqual(INITIAL)
  })
})

describe('needsFullRefetch', () => {
  it('is true for resync, for a reconnect and for a change of access', () => {
    expect(needsFullRefetch({ type: 'resync', missed: 12 })).toBe(true)
    expect(needsFullRefetch({ type: 'reconnected' })).toBe(true)
    expect(needsFullRefetch({ type: 'access_changed', user_id: 'u1' })).toBe(true)
  })
  it('is false for ordinary events', () => {
    expect(needsFullRefetch({ type: 'settings_changed' })).toBe(false)
    expect(needsFullRefetch({ type: 'tree_changed', revision: 3 })).toBe(false)
  })
})
