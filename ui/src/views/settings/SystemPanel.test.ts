import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { api } from '@/api/client'
import type { SystemStatus } from '@/api/types'
import SystemPanel from './SystemPanel.vue'

type Telemetry = SystemStatus['telemetry']

const status = (telemetry: Telemetry): SystemStatus => ({
  version: '0.1.0',
  started_at: '2026-11-01T10:00:00Z',
  uptime_secs: 3600,
  database_ok: true,
  runtime: { attached: false, healthy: false, detail: 'none' },
  probes: 1,
  devices: 2,
  sensors: 3,
  open_incidents: 0,
  disk: null,
  heartbeat_missing: false,
  heartbeat_warning_dismissed: false,
  event_subscribers: 0,
  audit_misses: 0,
  telemetry,
})

async function line(telemetry: Telemetry): Promise<string> {
  // `api.get` is generic over the path; the panel only asks for the status.
  vi.spyOn(api, 'get').mockResolvedValue(status(telemetry) as never)
  const w = mount(SystemPanel)
  await flushPromises()
  return w.get('[data-testid="telemetry-line"]').text()
}

describe('SystemPanel telemetry line', () => {
  beforeEach(() => setActivePinia(createPinia()))

  it('says off, and nothing more, when export is not configured', async () => {
    const text = await line({
      enabled: false,
      state: 'off',
      signals: [],
      dropped: 0,
    })
    expect(text).toBe('Off.')
  })

  it('names the host and the signals and says when the last export went', async () => {
    const text = await line({
      enabled: true,
      state: 'ok',
      endpoint: 'otel.example:4318',
      signals: ['traces', 'metrics', 'logs'],
      last_export_at: new Date(Date.now() - 5000).toISOString(),
      dropped: 0,
    })
    expect(text).toContain('On, to otel.example:4318, traces/metrics/logs.')
    expect(text).toContain('Last export')
    expect(text).not.toContain('dropped')
  })

  it('says since when it is failing, why, and how much was dropped', async () => {
    const text = await line({
      enabled: true,
      state: 'failing',
      endpoint: 'otel.example:4318',
      signals: ['metrics'],
      failing_since: '2026-11-01T10:30:00Z',
      failure: 'HTTP 500',
      dropped: 1234,
    })
    expect(text).toContain('Failing since')
    expect(text).toContain('(HTTP 500)')
    expect(text).toContain('1,234 dropped')
  })
})
