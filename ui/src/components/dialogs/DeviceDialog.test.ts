import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { createMemoryHistory, createRouter } from 'vue-router'
import DeviceDialog from './DeviceDialog.vue'
import { WMI_NOTICE_LINK, WMI_NOTICE_TEXT } from '@/lib/wmiNotice'

afterEach(() => {
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

function device(transport: 'winrm' | 'wmi') {
  return {
    device: {
      id: 'd1',
      name: 'dc-01',
      address: '192.0.2.50',
      hostname: null,
      probe_id: 'p1',
      version: 3,
      windows_transport: transport,
    },
  }
}

async function open(transport: 'winrm' | 'wmi') {
  const fetch = vi.fn(async (url: string) =>
    url.includes('/api/v1/devices/')
      ? new Response(JSON.stringify(device(transport)), { status: 200 })
      : new Response(JSON.stringify([{ id: 'p1', name: 'Branch', platform: 'windows' }]), {
          status: 200,
        }),
  )
  vi.stubGlobal('fetch', fetch)
  setActivePinia(createPinia())
  mount(DeviceDialog, { props: { edit: { id: 'd1', version: 3 } }, attachTo: document.body })
  await flushPromises()
}

describe('DeviceDialog native WMI notice', () => {
  it('says native WMI is not yet verified against other machines, and links to the page', async () => {
    await open('wmi')
    const note = document.body.querySelector('[data-testid="wmi-notice"]')
    expect(note).not.toBeNull()
    expect(note?.textContent).toContain('Not yet verified.')
    expect(note?.textContent).toContain(WMI_NOTICE_TEXT)
    expect(note?.textContent).toContain('WinRM is the recommended transport')
    expect(note?.querySelector('a')?.getAttribute('href')).toBe(WMI_NOTICE_LINK)
  })

  it('shows nothing when the device uses WinRM', async () => {
    await open('winrm')
    expect(document.body.querySelector('[data-testid="wmi-notice"]')).toBeNull()
  })
})

describe('DeviceDialog for a new device', () => {
  const credentials = [
    { id: 'c-snmp', name: 'Switches', kind: 'snmp_v2c' },
    { id: 'c-win', name: 'Windows monitor', kind: 'windows' },
    { id: 'c-aws', name: 'Cloud', kind: 'aws' },
  ]

  async function openNew() {
    const calls: { method: string; url: string; body: unknown }[] = []
    const json = (v: unknown, status = 200) => new Response(JSON.stringify(v), { status })
    const fetch = vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET'
      calls.push({ method, url, body: init?.body ? JSON.parse(String(init.body)) : null })
      if (method === 'POST' && url.endsWith('/api/v1/devices'))
        return json({ id: 'd9', name: 'web-01', version: 1 }, 201)
      if (method === 'POST' && url.endsWith('/api/v1/discovery/jobs'))
        return json({ id: 'job-1' }, 201)
      if (url.includes('/api/v1/credentials')) return json(credentials)
      if (/\/api\/v1\/(probes|sensor-kinds|destinations|schedules|channel-names)/.test(url))
        return json([])
      return json({ code: 'not_found', message: 'not here' }, 404)
    })
    vi.stubGlobal('fetch', fetch)
    setActivePinia(createPinia())
    const router = createRouter({
      history: createMemoryHistory(),
      routes: [
        { path: '/', component: { template: '<div />' } },
        { path: '/discovery/jobs/:id', name: 'discovery-job', component: { template: '<div />' } },
      ],
    })
    await router.push('/')
    mount(DeviceDialog, {
      props: { parent: { type: 'group', id: 'g1' } },
      attachTo: document.body,
      global: { plugins: [router] },
    })
    await flushPromises()
    return { calls, router }
  }

  function type(selector: string, value: string) {
    const el = document.body.querySelector<HTMLInputElement>(selector)
    if (!el) throw new Error(`no ${selector}`)
    el.value = value
    el.dispatchEvent(new Event('input'))
  }

  function choose(key: string, value: string) {
    const el = document.body.querySelector<HTMLSelectElement>(`[data-testid="device-cred-${key}"]`)
    if (!el) throw new Error(`no picker for ${key}`)
    el.value = value
    el.dispatchEvent(new Event('change'))
  }

  async function fillDevice() {
    type('input[placeholder="web-01"]', 'web-01')
    type('input[placeholder="192.0.2.10"]', '192.0.2.10')
    await flushPromises()
  }

  it('offers a picker only for the credential settings that have a credential to choose', async () => {
    await openNew()
    const pickers = [...document.body.querySelectorAll('[data-testid^="device-cred-"]')].map((e) =>
      e.getAttribute('data-testid'),
    )
    expect(pickers).toEqual([
      'device-cred-snmp_credential',
      'device-cred-windows_credential',
      'device-cred-aws_credential',
    ])
  })

  it('adds the device with the chosen credentials and leaves the others inherited', async () => {
    const { calls } = await openNew()
    await fillDevice()
    choose('windows_credential', 'c-win')
    await flushPromises()
    document.body.querySelector<HTMLFormElement>('#device-form')?.requestSubmit()
    await flushPromises()
    const post = calls.find((c) => c.method === 'POST' && c.url.endsWith('/api/v1/devices'))
    expect(post?.body).toMatchObject({
      name: 'web-01',
      address: '192.0.2.10',
      parent: { type: 'group', id: 'g1' },
      settings: { windows_credential: 'c-win' },
    })
    expect(Object.keys((post?.body as { settings: object }).settings)).toEqual([
      'windows_credential',
    ])
    expect(calls.some((c) => c.url.endsWith('/api/v1/discovery/jobs'))).toBe(false)
  })

  it('adds and discovers: one job for the address with the discovery credentials, then opens it', async () => {
    const { calls, router } = await openNew()
    await fillDevice()
    choose('snmp_credential', 'c-snmp')
    choose('aws_credential', 'c-aws')
    await flushPromises()
    document.body.querySelector<HTMLButtonElement>('[data-testid="device-discover"]')?.click()
    await flushPromises()
    const job = calls.find((c) => c.method === 'POST' && c.url.endsWith('/api/v1/discovery/jobs'))
    expect(job?.body).toMatchObject({
      target_group_id: 'g1',
      ranges: ['192.0.2.10'],
      credential_ids: ['c-snmp'],
    })
    const device = calls.findIndex((c) => c.method === 'POST' && c.url.endsWith('/api/v1/devices'))
    expect(device).toBeGreaterThanOrEqual(0)
    expect(device).toBeLessThan(calls.indexOf(job!))
    expect(router.currentRoute.value.fullPath).toBe('/discovery/jobs/job-1')
  })
})
