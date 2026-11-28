import { describe, expect, it } from 'vitest'
import { connectionView } from './probes'

describe('connectionView', () => {
  it('shows nothing for the local probe', () => {
    expect(connectionView('local')).toBeNull()
  })

  it('shows a lost probe as unknown, never down', () => {
    expect(connectionView('disconnected')).toEqual({ level: 'unknown', label: 'Not reporting' })
    expect(connectionView('not_paired')?.level).toBe('unknown')
  })

  it('marks refusal and revocation as a failure', () => {
    expect(connectionView('refused')?.level).toBe('failure')
    expect(connectionView('revoked')?.label).toBe('Revoked')
    expect(connectionView('connected')?.level).toBe('up')
  })
})
