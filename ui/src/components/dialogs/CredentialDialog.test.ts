import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import CredentialDialog from './CredentialDialog.vue'

afterEach(() => {
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

/** The dialog renders into a portal on `body`, so its fields are found there. */
function input(label: string): HTMLInputElement | HTMLTextAreaElement {
  const l = [...document.body.querySelectorAll('label')].find((x) =>
    x.textContent?.trim().startsWith(label),
  )
  const el = l && document.getElementById(l.htmlFor)
  if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement))
    throw new Error(`no field labelled ${label}`)
  return el
}

async function type(label: string, value: string) {
  const el = input(label)
  el.value = value
  el.dispatchEvent(new Event('input'))
  await flushPromises()
}

describe('CredentialDialog', () => {
  it('sends a Windows credential with blank optional fields left out', async () => {
    const fetch = vi.fn(async (url: string) =>
      url.endsWith('/api/v1/credentials') && fetch.mock.calls.length === 1
        ? new Response(
            JSON.stringify({
              id: 'c1',
              name: 'Windows servers',
              kind: 'windows',
              in_use: 0,
              created_at: '',
              updated_at: '',
            }),
            { status: 201 },
          )
        : new Response('[]', { status: 200 }),
    )
    vi.stubGlobal('fetch', fetch)
    setActivePinia(createPinia())
    const w = mount(CredentialDialog, { props: { kinds: ['windows'] }, attachTo: document.body })
    await flushPromises()
    await type('Name', 'Windows servers')
    await type('User name', 'monitor')
    await type('Password', 'pw')
    await type('Domain', '  ')
    await type('Kerberos realm', 'EXAMPLE.ORG')
    await type('Allowed address ranges', '192.0.2.0/24,\n 198.51.100.0/25')
    document.getElementById('credential-form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('/api/v1/credentials')
    expect(JSON.parse(init.body as string)).toEqual({
      name: 'Windows servers',
      credential: {
        kind: 'windows',
        username: 'monitor',
        password: 'pw',
        domain: null,
        realm: 'EXAMPLE.ORG',
        kdc: null,
        auth: 'negotiate',
        tls_accept_self_signed: false,
      },
      allowed_ranges: ['192.0.2.0/24', '198.51.100.0/25'],
    })
    expect(w.emitted('saved')).toHaveLength(1)
    w.unmount()
  })

  it('sends the service account with no user name or password, and hides those fields', async () => {
    const fetch = vi.fn(async (url: string) =>
      url.endsWith('/api/v1/credentials') && fetch.mock.calls.length === 1
        ? new Response(
            JSON.stringify({
              id: 'c2',
              name: 'Probe account',
              kind: 'windows',
              in_use: 0,
              created_at: '',
              updated_at: '',
            }),
            { status: 201 },
          )
        : new Response('[]', { status: 200 }),
    )
    vi.stubGlobal('fetch', fetch)
    setActivePinia(createPinia())
    const w = mount(CredentialDialog, { props: { kinds: ['windows'] }, attachTo: document.body })
    await flushPromises()
    await type('Name', 'Probe account')
    await type('User name', 'left over')
    const auth = [...document.body.querySelectorAll('select')].find((s) =>
      [...s.options].some((o) => o.value === 'service_account'),
    )!
    auth.value = 'service_account'
    auth.dispatchEvent(new Event('change'))
    await flushPromises()
    expect(() => input('User name')).toThrow()
    expect(() => input('Password')).toThrow()
    expect(document.body.querySelector('[data-testid="service-account-hint"]')).not.toBeNull()
    document.getElementById('credential-form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    const [, init] = fetch.mock.calls[0] as unknown as [string, RequestInit]
    expect(JSON.parse(init.body as string)).toEqual({
      name: 'Probe account',
      credential: { kind: 'windows', auth: 'service_account', username: '', password: '' },
      allowed_ranges: null,
    })
    w.unmount()
  })

  it('sends a RADIUS credential with the shared secret, the user name and the password', async () => {
    const fetch = vi.fn(async (url: string) =>
      url.endsWith('/api/v1/credentials') && fetch.mock.calls.length === 1
        ? new Response(
            JSON.stringify({
              id: 'c3',
              name: 'RADIUS login',
              kind: 'radius',
              in_use: 0,
              created_at: '',
              updated_at: '',
            }),
            { status: 201 },
          )
        : new Response('[]', { status: 200 }),
    )
    vi.stubGlobal('fetch', fetch)
    setActivePinia(createPinia())
    const w = mount(CredentialDialog, { props: { kinds: ['radius'] }, attachTo: document.body })
    await flushPromises()
    await type('Name', 'RADIUS login')
    await type('Shared secret', 'the-secret')
    await type('User name', 'alice')
    await type('Password', 'alice-pw')
    document.getElementById('credential-form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('/api/v1/credentials')
    expect(JSON.parse(init.body as string)).toEqual({
      name: 'RADIUS login',
      credential: {
        kind: 'radius',
        shared_secret: 'the-secret',
        username: 'alice',
        password: 'alice-pw',
      },
      allowed_ranges: null,
    })
    expect(w.emitted('saved')).toHaveLength(1)
    w.unmount()
  })
})
