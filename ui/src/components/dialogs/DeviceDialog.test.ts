import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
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
