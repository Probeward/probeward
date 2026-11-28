import { describe, expect, it } from 'vitest'
import { DETAIL_LABEL, entryGroup, entryLabel, KIND_LABEL } from './timeline'

describe('entryLabel', () => {
  it('names the schedule and maintenance events, not just their broad kind', () => {
    const cases: [string, string, string][] = [
      ['state_change', 'maintenance_started', 'Maintenance started'],
      ['state_change', 'maintenance_ended', 'Maintenance ended'],
      ['state_change', 'recovered_in_maintenance', 'Recovered in maintenance'],
      ['state_change', 'probe_loss_held', 'Loss held (maintenance)'],
      ['state_change', 'schedule_closed', 'Outside schedule'],
      ['state_change', 'schedule_opened', 'Schedule opened'],
      ['delivery', 'notification_held', 'Notification delayed'],
      ['delivery', 'delayed_notification_sent', 'Notification released'],
    ]
    for (const [kind, type, label] of cases) {
      expect(entryLabel({ kind, detail: { type, simulated: false } })).toBe(label)
    }
  })

  it('falls back to the kind for other entries', () => {
    expect(entryLabel({ kind: 'state_change', detail: { type: 'state_changed' } })).toBe(
      'State change',
    )
    expect(entryLabel({ kind: 'delivery', detail: null })).toBe('Delivery')
    expect(entryLabel({ kind: 'control_action' })).toBe('Control')
  })

  it('shows an unknown kind as it is', () => {
    expect(entryLabel({ kind: 'something_new', detail: { type: 42 } })).toBe('something_new')
  })

  it('has a label for every specific event and never reuses a kind label', () => {
    const kinds = new Set(Object.values(KIND_LABEL))
    for (const label of Object.values(DETAIL_LABEL)) {
      expect(kinds.has(label)).toBe(false)
    }
  })
})

describe('entryGroup', () => {
  it('groups the new entries for their icons', () => {
    expect(entryGroup({ kind: 'state_change', detail: { type: 'maintenance_started' } })).toBe(
      'maintenance',
    )
    expect(entryGroup({ kind: 'state_change', detail: { type: 'schedule_closed' } })).toBe(
      'schedule',
    )
    expect(entryGroup({ kind: 'delivery', detail: { type: 'notification_held' } })).toBe('held')
    expect(entryGroup({ kind: 'delivery', detail: { type: 'delayed_notification_sent' } })).toBe(
      'released',
    )
    expect(entryGroup({ kind: 'suppression', detail: { type: 'suppressed' } })).toBe('suppression')
  })
})
