import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import type { ApiToken } from '@/api/types'
import ApiTokensTable from './ApiTokensTable.vue'

const token = (over: Partial<ApiToken>): ApiToken => ({
  id: '00000000-0000-0000-0000-000000000001',
  name: 'backup check',
  role: 'operator',
  hint: 'pwt_Ab3dEf…',
  owner_id: '00000000-0000-0000-0000-0000000000aa',
  owner: 'olga',
  created_at: '2026-11-01T10:00:00Z',
  expires_at: null,
  last_used_at: null,
  last_used_ip: null,
  revoked_at: null,
  status: 'active',
  scope: { kind: 'all' },
  ...over,
})

describe('ApiTokensTable', () => {
  it('shows a hint, never a secret, and offers revoke only for an active token', () => {
    const w = mount(ApiTokensTable, {
      props: {
        tokens: [
          token({}),
          token({ id: '2', name: 'old', status: 'revoked', revoked_at: '2026-11-02T10:00:00Z' }),
          token({ id: '3', name: 'lapsed', status: 'expired', expires_at: '2026-11-02T10:00:00Z' }),
        ],
      },
    })
    const rows = w.findAll('[data-testid="token-row"]')
    expect(rows).toHaveLength(3)
    expect(rows[0]!.text()).toContain('pwt_Ab3dEf…')
    expect(rows[0]!.text()).toContain('Active')
    expect(rows[0]!.text()).toContain('never')
    expect(rows[1]!.text()).toContain('Revoked')
    expect(rows[2]!.text()).toContain('Expired')
    expect(w.findAll('[data-testid="token-revoke"]')).toHaveLength(1)
  })

  it('asks to revoke the token that was chosen, and shows the owner only when asked to', async () => {
    const t = token({})
    const w = mount(ApiTokensTable, { props: { tokens: [t] } })
    expect(w.text()).not.toContain('Owner')
    await w.get('[data-testid="token-revoke"]').trigger('click')
    expect(w.emitted('revoke')?.[0]).toEqual([t])
    const admin = mount(ApiTokensTable, { props: { tokens: [t], showOwner: true } })
    expect(admin.text()).toContain('Owner')
    expect(admin.text()).toContain('olga')
  })
})
