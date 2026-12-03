import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '@/api/client'
import type { MaintenanceSession, MaintenanceSessionDetail } from '@/api/types'
import { useLiveStore } from '@/stores/live'
import { useSessionStore } from '@/stores/session'
import MaintenanceSessions from './MaintenanceSessions.vue'

const HOSTILE = '# Findings\n<img src=x onerror="window.pwned = 1"><b>bold</b> <script>1</script>'

function session(over: Partial<MaintenanceSession> = {}): MaintenanceSession {
  return {
    id: 's1',
    incident_id: 'i1',
    sensor_id: 'sensor1',
    device_id: 'd1',
    probe_id: 'p1',
    warden_id: 'w1',
    state: 'awaiting_approval',
    mode: 'propose',
    harness: 'claude',
    playbook_id: 'pb1',
    playbook: {
      name: 'Shop',
      body: '',
      hosts: [{ role: 'app', device: 'd2' }],
      log_paths: [],
      actions: [
        {
          id: 'restart-app',
          title: 'Restart the application',
          role: 'app',
          kind: 'restart_unit',
          unit: 'shop.service',
        },
      ],
    },
    hosts: [{ role: 'app', device: 'd2', name: 'app-1', address: '192.0.2.20', ssh_port: 22 }],
    step: 'investigate',
    created_at: '2026-12-01T10:00:00Z',
    claimed_at: '2026-12-01T10:00:05Z',
    deadline_at: '2026-12-01T10:30:00Z',
    proposed_at: '2026-12-01T10:05:00Z',
    finished_at: null,
    outcome: 'proposed',
    report: HOSTILE,
    proposal: { action: 'restart-app', reason: 'The worker is hung: <b>restart it</b>' },
    reason: null,
    releases: [{ step: 'investigate', at: '2026-12-01T10:00:06Z', credential_ids: ['c1'] }],
    redactions: 0,
    ...over,
  }
}

function detail(over: Partial<MaintenanceSession> = {}): MaintenanceSessionDetail {
  return {
    session: session(over),
    events: [
      {
        seq: 1,
        at: '2026-12-01T10:01:00Z',
        kind: 'diagnostic',
        summary: 'service_status shop.service <i>x</i>',
        role: 'app',
        detail: 'Active: failed <img src=x onerror="window.pwned = 2">',
      },
    ],
  }
}

function mountSessions(admin: boolean, d: MaintenanceSessionDetail = detail()) {
  const pinia = createPinia()
  setActivePinia(pinia)
  useSessionStore().globalActions = admin ? ['administer'] : []
  vi.spyOn(api, 'get').mockImplementation((async (path: string) =>
    path === '/api/v1/maintenance-sessions'
      ? { items: [d.session], next_cursor: null }
      : d) as never)
  return mount(MaintenanceSessions, {
    props: { incidentId: 'i1' },
    global: { plugins: [pinia] },
    attachTo: document.body,
  })
}

beforeEach(() => {
  delete (window as unknown as Record<string, unknown>).pwned
})
afterEach(() => {
  vi.restoreAllMocks()
  document.body.innerHTML = ''
})

describe('MaintenanceSessions', () => {
  it('shows the report and the trail as text, never as markup', async () => {
    const w = mountSessions(true)
    await flushPromises()
    const report = w.get('[data-testid="report-text"]')
    expect(report.text()).toContain('<img src=x onerror="window.pwned = 1">')
    expect(report.text()).toContain('<script>1</script>')
    expect(w.find('img').exists()).toBe(false)
    expect(w.find('b').exists()).toBe(false)
    expect(w.find('script').exists()).toBe(false)
    expect(w.get('[data-testid="proposal-reason"]').text()).toContain('<b>restart it</b>')
    const event = w.get('[data-testid="trail-event"]')
    expect(event.text()).toContain('<i>x</i>')
    expect(event.get('pre').text()).toContain('<img src=x')
    expect((window as unknown as Record<string, unknown>).pwned).toBeUndefined()
    w.unmount()
  })

  it('lists the state, mode, harness and outcome of a session', async () => {
    const w = mountSessions(true)
    await flushPromises()
    expect(w.get('[data-testid="session-state"]').text()).toContain('Waiting for approval')
    expect(w.get('[data-testid="session-mode"]').text()).toBe('Mode: Propose, Claude Code')
    expect(w.get('[data-testid="session-outcome"]').text()).toBe('Action proposed')
    expect(w.get('[data-testid="proposal"]').text()).toContain('restart shop.service')
    w.unmount()
  })

  it('approves through the approve endpoint and shows the session it returns', async () => {
    const w = mountSessions(true)
    await flushPromises()
    const post = vi
      .spyOn(api, 'post')
      .mockResolvedValue(detail({ state: 'approved', decided_by_name: 'Ada' }) as never)
    await w.get('[data-testid="approve"]').trigger('click')
    await flushPromises()
    expect(post).toHaveBeenCalledWith('/api/v1/maintenance-sessions/{id}/approve', undefined, {
      path: { id: 's1' },
    })
    expect(w.get('[data-testid="session-state"]').text()).toContain('Approved')
    expect(w.find('[data-testid="approve"]').exists()).toBe(false)
    w.unmount()
  })

  it('rejects through the reject endpoint', async () => {
    const w = mountSessions(true)
    await flushPromises()
    const post = vi
      .spyOn(api, 'post')
      .mockResolvedValue(
        detail({ state: 'rejected', finished_at: '2026-12-01T10:10:00Z' }) as never,
      )
    await w.get('[data-testid="reject"]').trigger('click')
    await flushPromises()
    expect(post).toHaveBeenCalledWith(
      '/api/v1/maintenance-sessions/{id}/reject',
      {},
      { path: { id: 's1' } },
    )
    expect(w.get('[data-testid="session-state"]').text()).toContain('Rejected')
    w.unmount()
  })

  it('offers no decision to someone who is not an administrator', async () => {
    const w = mountSessions(false)
    await flushPromises()
    expect(w.find('[data-testid="approve"]').exists()).toBe(false)
    expect(w.find('[data-testid="reject"]').exists()).toBe(false)
    expect(w.find('[data-testid="cancel-session"]').exists()).toBe(false)
    expect(w.get('[data-testid="proposal"]').text()).toContain('An administrator decides')
    w.unmount()
  })

  it('offers Cancel only while the session has not ended', async () => {
    const running = mountSessions(true, detail({ state: 'running', proposal: null }))
    await flushPromises()
    expect(running.find('[data-testid="cancel-session"]').exists()).toBe(true)
    running.unmount()
    const done = mountSessions(true, detail({ state: 'finished', proposal: null }))
    await flushPromises()
    expect(done.find('[data-testid="cancel-session"]').exists()).toBe(false)
    done.unmount()
  })

  it('reloads when the server says one of this incident’s sessions changed', async () => {
    vi.useFakeTimers()
    try {
      const w = mountSessions(true)
      await flushPromises()
      const get = vi.mocked(api.get)
      const before = get.mock.calls.length
      const live = useLiveStore()
      live.emit({
        type: 'maintenance_session_changed',
        session_id: 's9',
        incident_id: 'another',
        sensor_id: 'sensor1',
        state: 'running',
      })
      await vi.advanceTimersByTimeAsync(400)
      expect(get.mock.calls.length).toBe(before)
      live.emit({
        type: 'maintenance_session_changed',
        session_id: 's1',
        incident_id: 'i1',
        sensor_id: 'sensor1',
        state: 'finished',
      })
      await vi.advanceTimersByTimeAsync(400)
      expect(get.mock.calls.length).toBeGreaterThan(before)
      w.unmount()
    } finally {
      vi.useRealTimers()
    }
  })

  it('renders nothing for an incident without sessions', async () => {
    const pinia = createPinia()
    setActivePinia(pinia)
    vi.spyOn(api, 'get').mockResolvedValue({ items: [], next_cursor: null } as never)
    const w = mount(MaintenanceSessions, {
      props: { incidentId: 'i1' },
      global: { plugins: [pinia] },
    })
    await flushPromises()
    expect(w.find('[data-testid="maintenance-sessions"]').exists()).toBe(false)
    w.unmount()
  })
})
