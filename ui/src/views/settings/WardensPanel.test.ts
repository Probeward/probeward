import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { api } from '@/api/client'
import type { ProbeInfo, Warden } from '@/api/types'
import WardensPanel from './WardensPanel.vue'

const TOKEN = 'pww_ExampleExampleExampleExampleExampleExample0'

const warden = (over: Partial<Warden> = {}): Warden => ({
  id: 'w1',
  probe_id: 'p1',
  probe_name: 'Local probe',
  name: 'Warden on Local probe',
  enabled: true,
  token_prefix: 'pww_Exam',
  created_at: '2026-12-01T10:00:00Z',
  harnesses: ['claude', 'codex'],
  version: '0.3.0',
  hostname: 'probe-1',
  last_seen_at: new Date().toISOString(),
  ...over,
})

const probes = [
  { id: 'p1', name: 'Local probe' },
  { id: 'p2', name: 'Branch office' },
] as ProbeInfo[]

/** The state the server holds, so a reload after a change sees it. */
function server(initial: Warden[], enabled = true) {
  const state = { wardens: initial, enabled }
  vi.spyOn(api, 'get').mockImplementation((async (path: string) => {
    if (path === '/api/v1/wardens') return state.wardens
    if (path === '/api/v1/probes') return probes
    return { enabled: state.enabled }
  }) as never)
  return state
}

function mountPanel() {
  const pinia = createPinia()
  setActivePinia(pinia)
  return mount(WardensPanel, { global: { plugins: [pinia] }, attachTo: document.body })
}

afterEach(() => {
  vi.restoreAllMocks()
  document.body.innerHTML = ''
})

describe('WardensPanel', () => {
  it('lists each Warden with its probe, state, version and harnesses', async () => {
    server([warden()])
    const w = mountPanel()
    await flushPromises()
    const row = w.get('[data-testid="warden-w1"]')
    expect(row.text()).toContain('Warden on Local probe')
    expect(row.text()).toContain('probe Local probe')
    expect(row.text()).toContain('0.3.0')
    expect(row.text()).toContain('Claude Code, Codex')
    w.unmount()
  })

  it('shows the token of a new Warden once, with a warning and a copy button', async () => {
    const state = server([])
    const post = vi.spyOn(api, 'post').mockImplementation((async () => {
      state.wardens = [warden()]
      return { warden: warden(), token: TOKEN }
    }) as never)
    const writeText = vi.fn(async () => undefined)
    vi.stubGlobal('navigator', { clipboard: { writeText } })
    const w = mountPanel()
    await flushPromises()

    await w.get('[data-testid="add-warden"]').trigger('click')
    await w.get('[data-testid="warden-form"]').trigger('submit')
    await flushPromises()
    expect(post).toHaveBeenCalledWith('/api/v1/wardens', { probe_id: 'p1' })

    const shown = document.body.querySelector('[data-testid="warden-token"]')
    expect(shown?.textContent).toBe(TOKEN)
    expect(document.body.querySelector('[data-testid="token-warning"]')?.textContent).toContain(
      'will not be shown again',
    )
    ;(document.body.querySelector('[data-testid="copy-token"]') as HTMLElement).click()
    await flushPromises()
    expect(writeText).toHaveBeenCalledWith(TOKEN)

    // Once the dialog is closed the token is gone from the page, and the list never held it.
    const done = [...document.body.querySelectorAll('button')].find(
      (b) => b.textContent?.trim() === 'Done',
    )!
    done.click()
    await flushPromises()
    expect(document.body.textContent).not.toContain(TOKEN)
    expect(w.text()).not.toContain(TOKEN)
    vi.unstubAllGlobals()
    w.unmount()
  })

  it('shows the new token of a rotation once, after confirming', async () => {
    server([warden()])
    const post = vi
      .spyOn(api, 'post')
      .mockResolvedValue({ warden: warden(), token: TOKEN } as never)
    const w = mountPanel()
    await flushPromises()
    const rotate = w.findAll('button').find((b) => b.text() === 'Rotate token')!
    await rotate.trigger('click')
    // The confirmation dialog is the app's one; answer it as the user would.
    const { useConfirmStore } = await import('@/stores/confirm')
    useConfirmStore().answer(true)
    await flushPromises()
    expect(post).toHaveBeenCalledWith('/api/v1/wardens/{id}/token', undefined, {
      path: { id: 'w1' },
    })
    expect(document.body.querySelector('[data-testid="warden-token"]')?.textContent).toBe(TOKEN)
    w.unmount()
  })

  it('switches every Warden off only after the administrator confirms', async () => {
    server([warden()])
    const put = vi
      .spyOn(api, 'put')
      .mockResolvedValue({ enabled: false, sessions_cancelled: 2 } as never)
    const w = mountPanel()
    await flushPromises()
    const { useConfirmStore } = await import('@/stores/confirm')
    const confirm = useConfirmStore()
    const sw = w.get('[data-testid="warden-switch"] button[role="switch"]')
    await sw.trigger('click')
    await flushPromises()
    expect(confirm.request?.title).toContain('Switch off every Warden')
    expect(put).not.toHaveBeenCalled()
    confirm.answer(true)
    await flushPromises()
    expect(put).toHaveBeenCalledWith('/api/v1/settings/warden', { enabled: false })
    expect(w.get('[data-testid="warden-switch"]').text()).toContain('Off.')
    w.unmount()
  })
})
