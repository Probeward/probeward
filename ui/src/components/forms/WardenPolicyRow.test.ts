import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { api } from '@/api/client'
import type { EffectiveSettings } from '@/api/types'
import { ROLE_ACTIONS } from '@/lib/access'
import { useSessionStore } from '@/stores/session'
import { useTreeStore } from '@/stores/tree'
import WardenPolicyRow from './WardenPolicyRow.vue'

const group = { type: 'group' as const, id: 'g1' }
const fromGroup = { from: 'node' as const, node: group, node_name: 'Servers' }

function mountRow(admin: boolean, warden: EffectiveSettings['warden']) {
  setActivePinia(createPinia())
  useSessionStore().globalActions = admin ? ['administer'] : []
  useTreeStore().built = {
    roots: [],
    byKey: new Map([
      ['device:d1', { data: { actions: ROLE_ACTIONS[admin ? 'admin' : 'operator'] } }],
    ]),
    revision: 1,
    dependencies: [],
  } as never
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/groups/:id', name: 'group', component: { template: '<div />' } }],
  })
  return mount(WardenPolicyRow, {
    props: {
      kind: 'device',
      id: 'd1',
      name: 'web-01',
      version: 4,
      settings: {},
      effective: { warden } as EffectiveSettings,
    },
    global: { plugins: [router] },
  })
}

afterEach(() => vi.restoreAllMocks())

describe('WardenPolicyRow', () => {
  it('shows the inherited policy with its source, read-only for someone who is not an administrator', () => {
    const w = mountRow(false, {
      source: fromGroup,
      value: { mode: 'report', harness: 'codex', start_delay_secs: 300 },
    })
    expect(w.get('[data-testid="effective-value"]').text()).toBe(
      'Report, Codex, starts after 5 m open',
    )
    expect(w.get('[data-testid="source"]').text()).toBe('inherited from group Servers')
    expect(w.find('[data-testid="override-warden"]').exists()).toBe(false)
  })

  it('says off when nothing sets a policy', () => {
    const w = mountRow(false, { source: { from: 'default' } })
    expect(w.get('[data-testid="effective-value"]').text()).toBe('Off')
  })

  it('lets an administrator set the policy on this node, with its playbook and harness', async () => {
    vi.spyOn(api, 'get').mockResolvedValue([
      { id: 'pb1', version: 1, created_at: '', updated_at: '', playbook: { name: 'Shop' } },
    ] as never)
    const patch = vi.spyOn(api, 'patch').mockResolvedValue({ version: 5 } as never)
    const w = mountRow(true, { source: { from: 'default' } })
    await w.get('[data-testid="override-warden"]').trigger('click')
    await flushPromises()
    await w.get('[data-testid="warden-mode"]').setValue('propose')
    await w.get('[data-testid="warden-playbook"]').setValue('pb1')
    await w.get('[data-testid="warden-harness"]').setValue('claude')
    // The delay starts at the default of five minutes.
    expect((w.get('[data-testid="warden-delay"]').element as HTMLInputElement).value).toBe('5')
    await w.get('[data-testid="warden-delay"]').setValue('15')
    await w.get('[data-testid="setting-warden"] form').trigger('submit')
    await flushPromises()
    expect(patch).toHaveBeenCalledWith(
      '/api/v1/nodes/{kind}/{id}/settings',
      {
        settings: {
          warden: { mode: 'propose', playbook: 'pb1', harness: 'claude', start_delay_secs: 900 },
        },
        version: 4,
      },
      { path: { kind: 'device', id: 'd1' } },
    )
  })

  it('edits the start delay of the policy in force, and 0 starts at once', async () => {
    vi.spyOn(api, 'get').mockResolvedValue([] as never)
    const patch = vi.spyOn(api, 'patch').mockResolvedValue({ version: 5 } as never)
    const w = mountRow(true, {
      source: fromGroup,
      value: { mode: 'report', start_delay_secs: 90 },
    })
    await w.get('[data-testid="override-warden"]').trigger('click')
    await flushPromises()
    expect((w.get('[data-testid="warden-delay"]').element as HTMLInputElement).value).toBe('1.5')
    await w.get('[data-testid="warden-delay"]').setValue('0')
    await w.get('[data-testid="setting-warden"] form').trigger('submit')
    await flushPromises()
    expect(patch).toHaveBeenCalledWith(
      '/api/v1/nodes/{kind}/{id}/settings',
      { settings: { warden: { mode: 'report', start_delay_secs: 0 } }, version: 4 },
      { path: { kind: 'device', id: 'd1' } },
    )
  })

  it('refuses a start delay outside 0 to a day without asking the server', async () => {
    vi.spyOn(api, 'get').mockResolvedValue([] as never)
    const patch = vi.spyOn(api, 'patch')
    const w = mountRow(true, { source: { from: 'default' } })
    await w.get('[data-testid="override-warden"]').trigger('click')
    await flushPromises()
    for (const bad of ['1441', '-1', '']) {
      await w.get('[data-testid="warden-delay"]').setValue(bad)
      await w.get('[data-testid="setting-warden"] form').trigger('submit')
      await flushPromises()
      expect(w.get('[data-testid="warden-delay-error"]').text()).toContain('between 0 and 1440')
    }
    expect(patch).not.toHaveBeenCalled()
  })

  it('clears the policy of this node to inherit again', async () => {
    const patch = vi.spyOn(api, 'patch').mockResolvedValue({ version: 5 } as never)
    const w = mountRow(true, { source: { from: 'default' } })
    await w.setProps({ settings: { warden: { mode: 'report', start_delay_secs: 300 } } })
    await w.get('[data-testid="reset-warden"]').trigger('click')
    await flushPromises()
    expect(patch).toHaveBeenCalledWith(
      '/api/v1/nodes/{kind}/{id}/settings',
      { settings: { warden: null }, version: 4 },
      { path: { kind: 'device', id: 'd1' } },
    )
  })
})
