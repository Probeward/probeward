import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { api } from '@/api/client'
import type { Credential } from '@/api/types'
import { formatDateTime } from '@/lib/format'
import CredentialsPanel from './CredentialsPanel.vue'

const credential = (over: Partial<Credential> = {}): Credential => ({
  id: 'c1',
  name: 'Core switches SNMP',
  kind: 'snmp_v2c',
  source: 'vault',
  reference: null,
  resolved_at: null,
  in_use: 0,
  created_at: '2026-12-01T10:00:00Z',
  updated_at: '2026-12-01T10:00:00Z',
  warden_release: false,
  ...over,
})

const openbao = (over: Partial<Credential> = {}) =>
  credential({
    id: 'c2',
    name: 'Linux hosts',
    kind: 'ssh_password',
    source: 'openbao',
    reference: {
      kind: 'ssh_password',
      store: 'openbao',
      mount: 'secret',
      path: 'probeward/linux-hosts',
      fields: { username: 'username', password: 'password' },
    },
    ...over,
  })

function mountPanel(list: Credential[]) {
  vi.spyOn(api, 'get').mockImplementation((async (path: string) =>
    path === '/api/v1/credentials' ? list : { usage: [] }) as never)
  const pinia = createPinia()
  setActivePinia(pinia)
  return mount(CredentialsPanel, { global: { plugins: [pinia] }, attachTo: document.body })
}

afterEach(() => {
  vi.restoreAllMocks()
  document.body.innerHTML = ''
})

describe('CredentialsPanel', () => {
  it('shows where an OpenBao credential is read from and when the core last read it', async () => {
    const at = '2026-12-09T08:30:00Z'
    const w = mountPanel([
      credential(),
      openbao(),
      openbao({ id: 'c3', name: 'Read', resolved_at: at }),
    ])
    await flushPromises()
    const refs = w.findAll('[data-testid="credential-reference"]')
    expect(refs).toHaveLength(2)
    expect(refs[0]!.text()).toContain('OpenBao: secret/probeward/linux-hosts')
    expect(refs[0]!.text()).toContain('not read by the core yet')
    expect(refs[1]!.text()).toContain(`read ${formatDateTime(at)}`)
    w.unmount()
  })
})
