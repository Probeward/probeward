import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { createRouter, createMemoryHistory } from 'vue-router'
import type { EffectiveSettings } from '@/api/types'
import { useCatalogStore } from '@/stores/catalog'
import { useSessionStore } from '@/stores/session'
import { useTreeStore } from '@/stores/tree'
import { ROLE_ACTIONS } from '@/lib/access'
import CredentialDialog from '@/components/dialogs/CredentialDialog.vue'
import SettingsEditor from './SettingsEditor.vue'

const group = { type: 'group' as const, id: 'g1' }
const fromGroup = { from: 'node' as const, node: group, node_name: 'Servers' }
const dflt = { from: 'default' as const }

function effective(interval: {
  source: typeof fromGroup | typeof dflt
  value: number
}): EffectiveSettings {
  return {
    interval_secs: interval,
    failure_count: { source: dflt, value: 3 },
    max_concurrent_polls: { source: dflt, value: 4 },
    settle_secs: { source: dflt, value: 0 },
    notify: { source: dflt, value: [] },
    repeat_interval_secs: { source: dflt, value: 1800 },
    snmp_credential: { source: dflt },
    ssh_credential: { source: dflt },
    windows_credential: { source: dflt },
    radius_credential: { source: dflt },
    vsphere_credential: { source: dflt },
    tls_client_credential: { source: dflt },
    aws_credential: { source: dflt },
    kubernetes_credential: { source: dflt },
    secret_credential: { source: dflt },
    login_credential: { source: dflt },
    monitoring_schedule: { source: dflt },
    warden: { source: dflt },
    timeout_clamped: false,
    timeout_ms: { source: dflt, value: 10_000 },
  }
}

function mountEditor(opts: {
  role: 'viewer' | 'operator' | 'admin'
  own?: object
  eff: EffectiveSettings
}) {
  setActivePinia(createPinia())
  const session = useSessionStore()
  session.state = 'authenticated'
  session.globalActions = opts.role === 'admin' ? ['administer'] : []
  session.user = {
    id: 'u',
    username: 'op',
    role: opts.role,
    disabled: false,
    break_glass: false,
    has_password: true,
    totp_enabled: false,
    created_at: '',
    updated_at: '',
    version: 1,
  }
  // What the user may do on the device comes from the tree, as the API sends it.
  const actions = ROLE_ACTIONS[opts.role]
  useTreeStore().built = {
    roots: [],
    byKey: new Map([['device:d1', { data: { actions } }]]),
    revision: 1,
    dependencies: [],
  } as never
  useCatalogStore().loaded = true
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [{ path: '/groups/:id', name: 'group', component: { template: '<div />' } }],
  })
  return mount(SettingsEditor, {
    props: {
      kind: 'device',
      id: 'd1',
      name: 'web-01',
      version: 4,
      settings: opts.own ?? {},
      effective: opts.eff,
    },
    global: { plugins: [router] },
  })
}

afterEach(() => vi.unstubAllGlobals())

describe('SettingsEditor', () => {
  it('shows an inherited value with its source, linked to the node it comes from', () => {
    const w = mountEditor({ role: 'operator', eff: effective({ source: fromGroup, value: 120 }) })
    const row = w.get('[data-testid="setting-interval_secs"]')
    expect(row.get('[data-testid="effective-value"]').text()).toBe('2 m')
    expect(row.get('[data-testid="source"]').text()).toBe('inherited from group Servers')
    expect(row.get('[data-testid="source"] a').attributes('href')).toBe('/groups/g1')
    expect(row.find('[data-testid="reset-interval_secs"]').exists()).toBe(false)
  })

  it('overrides a field at this level and sends only that field', async () => {
    const fetch = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            node: { type: 'device', id: 'd1' },
            version: 5,
            settings: { interval_secs: 30 },
            effective: effective({
              source: {
                from: 'node',
                node: { type: 'device', id: 'd1' },
                node_name: 'web-01',
              } as never,
              value: 30,
            }),
          }),
          { status: 200 },
        ),
    )
    vi.stubGlobal('fetch', fetch)
    const w = mountEditor({ role: 'operator', eff: effective({ source: fromGroup, value: 120 }) })
    await w.get('[data-testid="override-interval_secs"]').trigger('click')
    await w.get('[data-testid="setting-interval_secs"] input[type="number"]').setValue('30')
    await w.get('[data-testid="setting-interval_secs"] form').trigger('submit')
    await flushPromises()
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('/api/v1/nodes/device/d1/settings')
    expect(init.method).toBe('PATCH')
    expect(JSON.parse(init.body as string)).toEqual({ settings: { interval_secs: 30 }, version: 4 })
    expect(w.emitted('saved')).toHaveLength(1)
  })

  it('clears an override by sending null, which restores the inherited value', async () => {
    const own = { interval_secs: 30 }
    const fetch = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            node: { type: 'device', id: 'd1' },
            version: 5,
            settings: {},
            effective: effective({ source: fromGroup, value: 120 }),
          }),
          { status: 200 },
        ),
    )
    vi.stubGlobal('fetch', fetch)
    const w = mountEditor({
      role: 'operator',
      own,
      eff: effective({
        source: { from: 'node', node: { type: 'device', id: 'd1' }, node_name: 'web-01' } as never,
        value: 30,
      }),
    })
    expect(w.get('[data-testid="setting-interval_secs"] [data-testid="source"]').text()).toBe(
      'set here',
    )
    await w.get('[data-testid="reset-interval_secs"]').trigger('click')
    await flushPromises()
    const [, init] = fetch.mock.calls[0] as unknown as [string, RequestInit]
    expect(JSON.parse(init.body as string)).toEqual({
      settings: { interval_secs: null },
      version: 4,
    })
    const saved = w.emitted('saved')![0]![0] as { effective: EffectiveSettings }
    expect(saved.effective.interval_secs.value).toBe(120)
  })

  it('adds a credential of a fitting kind and chooses it without saving it', async () => {
    const created = { id: 'c9', name: 'Linux hosts', kind: 'ssh_password' }
    const fetch = vi.fn(async (_url: string, init?: RequestInit) =>
      init?.method === 'POST'
        ? new Response(JSON.stringify(created), { status: 201 })
        : new Response(JSON.stringify([created]), { status: 200 }),
    )
    vi.stubGlobal('fetch', fetch)
    const w = mountEditor({ role: 'admin', eff: effective({ source: dflt, value: 60 }) })
    await w.get('[data-testid="override-ssh_credential"]').trigger('click')
    await w.get('[data-testid="new-credential"]').trigger('click')
    const dialog = w.getComponent(CredentialDialog)
    expect(dialog.props('kinds')).toEqual(['ssh_password', 'ssh_key'])
    dialog.vm.$emit('saved', created)
    useCatalogStore().credentials = [created as never]
    dialog.vm.$emit('close')
    await flushPromises()
    expect(w.findComponent(CredentialDialog).exists()).toBe(false)
    const select = w.get('[data-testid="setting-ssh_credential"] select')
    expect((select.element as HTMLSelectElement).value).toBe('c9')
    expect(fetch).not.toHaveBeenCalled()
  })

  it('rejects a value out of range before sending anything', async () => {
    const fetch = vi.fn()
    vi.stubGlobal('fetch', fetch)
    const w = mountEditor({ role: 'operator', eff: effective({ source: dflt, value: 60 }) })
    await w.get('[data-testid="override-interval_secs"]').trigger('click')
    await w.get('[data-testid="setting-interval_secs"] input[type="number"]').setValue('1')
    await w.get('[data-testid="setting-interval_secs"] form').trigger('submit')
    await flushPromises()
    expect(fetch).not.toHaveBeenCalled()
    expect(w.get('[data-testid="setting-interval_secs"]').text()).toMatch(/whole number from 5/)
  })

  it('shows a viewer the values but no way to change them', () => {
    const w = mountEditor({ role: 'viewer', eff: effective({ source: fromGroup, value: 120 }) })
    expect(w.get('[data-testid="effective-value"]').text()).toBe('2 m')
    expect(w.find('[data-testid="override-interval_secs"]').exists()).toBe(false)
  })

  it('shows the server field error next to the field', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(
        async () =>
          new Response(
            JSON.stringify({
              error: {
                code: 'validation_failed',
                message: 'settings.interval_secs: must be at most 86400',
                fields: [{ field: 'settings.interval_secs', message: 'must be at most 86400' }],
              },
            }),
            { status: 400 },
          ),
      ),
    )
    const w = mountEditor({ role: 'operator', eff: effective({ source: dflt, value: 60 }) })
    await w.get('[data-testid="override-interval_secs"]').trigger('click')
    await w.get('[data-testid="setting-interval_secs"] input[type="number"]').setValue('86400')
    await w.get('[data-testid="setting-interval_secs"] form').trigger('submit')
    await flushPromises()
    expect(w.get('[data-testid="setting-interval_secs"]').text()).toMatch(/must be at most 86400/)
  })
})
