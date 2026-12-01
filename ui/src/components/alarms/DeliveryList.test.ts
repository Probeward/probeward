import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import type { Delivery } from '@/api/types'
import DeliveryList from './DeliveryList.vue'

const delivery = (over: Partial<Delivery>): Delivery => ({
  attempts: 1,
  created_at: '2026-12-01T12:00:00Z',
  delivered_at: '2026-12-01T12:00:06Z',
  destination_id: 'd1',
  destination_name: 'On-call email',
  event_id: '01a2314f-b276-7057-8000-000000000004',
  event_type: 'opened',
  incident_id: 'i1',
  last_attempt_at: '2026-12-01T12:00:06Z',
  last_error: null,
  next_attempt_at: null,
  status: 'delivered',
  ...over,
})

describe('DeliveryList', () => {
  it('says why a delivery has no message of its own', () => {
    const w = mount(DeliveryList, {
      props: {
        deliveries: [
          delivery({ group_id: 'g1', group_size: 12 }),
          delivery({ event_id: '02a2314f-b276-7057-8000-000000000004', destination_name: 'Hook' }),
        ],
      },
    })
    const rows = w.findAll('[data-testid="delivery-row"]')
    expect(rows[0]!.find('[data-testid="delivery-group"]').text()).toBe('Sent in a group of 12')
    expect(rows[1]!.find('[data-testid="delivery-group"]').exists()).toBe(false)
  })
})
