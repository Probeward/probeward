import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import type { Destination } from '@/api/types'
import DestinationDialog from './DestinationDialog.vue'

afterEach(() => {
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

function field(label: string): HTMLInputElement | HTMLTextAreaElement | null {
  const l = [...document.body.querySelectorAll('label')].find((x) =>
    x.textContent?.trim().startsWith(label),
  )
  const el = l && document.getElementById(l.htmlFor)
  return el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement ? el : null
}

async function type(label: string, value: string) {
  const el = field(label)
  if (!el) throw new Error(`no field labelled ${label}`)
  el.value = value
  el.dispatchEvent(new Event('input'))
  await flushPromises()
}

const existing = (kind: Destination['kind'], config: object): Destination =>
  ({
    id: 'd1',
    name: 'On-call',
    kind,
    config,
    credential_id: null,
    enabled: true,
    created_at: '',
    updated_at: '',
    version: 3,
  }) as Destination

function stubFetch() {
  const fetch = vi.fn(async (url: string, init?: RequestInit) =>
    init?.method === 'PATCH'
      ? new Response(JSON.stringify({ id: 'd1', name: 'On-call', version: 4 }), { status: 200 })
      : url.includes('/api/v1/destinations/')
        ? new Response(JSON.stringify({ id: 'd1', version: 3 }), { status: 200 })
        : new Response('[]', { status: 200 }),
  )
  vi.stubGlobal('fetch', fetch)
  setActivePinia(createPinia())
  return fetch
}

describe('DestinationDialog grouping', () => {
  it('shows the stored threshold and saves an edited one with the other settings', async () => {
    const fetch = stubFetch()
    mount(DestinationDialog, {
      props: { existing: existing('email', { to: ['ops@example.org'], group_above: 12 }) },
      attachTo: document.body,
    })
    await flushPromises()
    expect(field('Group above')?.value).toBe('12')
    await type('Group above', '0')
    document.getElementById('destination-form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    const patch = fetch.mock.calls.find(([, init]) => init?.method === 'PATCH')
    expect(patch).toBeTruthy()
    expect(JSON.parse((patch![1] as RequestInit).body as string).config).toEqual({
      to: ['ops@example.org'],
      group_above: 0,
    })
  })

  it('offers the default of five when none is stored', async () => {
    stubFetch()
    mount(DestinationDialog, {
      props: { existing: existing('email', { to: ['ops@example.org'] }) },
      attachTo: document.body,
    })
    await flushPromises()
    expect(field('Group above')?.value).toBe('5')
  })

  it('keeps the stored Teams workflow URL and saves the threshold of a Teams channel', async () => {
    const fetch = stubFetch()
    mount(DestinationDialog, {
      props: { existing: existing('teams', { group_above: 3 }) },
      attachTo: document.body,
    })
    await flushPromises()
    expect(field('Group above')?.value).toBe('3')
    expect(document.body.textContent).toContain('Replace the stored workflow url')
    expect(field('Workflow URL')).toBeNull()
    document.getElementById('destination-form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    const patch = fetch.mock.calls.find(([, init]) => init?.method === 'PATCH')
    const body = JSON.parse((patch![1] as RequestInit).body as string)
    expect(body.config).toEqual({ group_above: 3 })
    expect(body).not.toHaveProperty('credential_id')
    const posted = fetch.mock.calls.filter(([, init]) => init?.method === 'POST')
    expect(posted.map(([url]) => String(url))).not.toContainEqual(
      expect.stringContaining('/api/v1/credentials'),
    )
  })

  it('has no such field for a webhook, which is never grouped', async () => {
    stubFetch()
    mount(DestinationDialog, {
      props: { existing: existing('webhook', {}) },
      attachTo: document.body,
    })
    await flushPromises()
    expect(field('Group above')).toBeNull()
  })
})

describe('DestinationDialog for Slack', () => {
  it('offers the grouping threshold and a webhook URL kept in the vault', async () => {
    const fetch = stubFetch()
    mount(DestinationDialog, {
      props: { existing: existing('slack', { group_above: 3 }) },
      attachTo: document.body,
    })
    await flushPromises()
    expect(field('Group above')?.value).toBe('3')
    expect(field('Chat ID')).toBeNull()
    expect(document.body.textContent).toContain('Replace the stored slack webhook url')
    // Unless asked to, the stored URL is kept: no new credential, no credential change.
    expect(field('Slack webhook URL')).toBeNull()
    document.getElementById('destination-form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    const patch = fetch.mock.calls.find(([, init]) => init?.method === 'PATCH')
    const body = JSON.parse((patch![1] as RequestInit).body as string)
    expect(body.config).toEqual({ group_above: 3 })
    expect(body).not.toHaveProperty('credential_id')
    const stored = fetch.mock.calls.filter(
      ([url, init]) => String(url).includes('/api/v1/credentials') && init?.method === 'POST',
    )
    expect(stored).toHaveLength(0)
  })
})
