import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import type { Credential } from '@/api/types'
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

function byTestId<T extends HTMLElement>(id: string): T {
  const el = document.body.querySelector(`[data-testid="${id}"]`)
  if (!el) throw new Error(`no element ${id}`)
  return el as T
}

async function setValue(id: string, value: string) {
  const el = byTestId<HTMLInputElement | HTMLSelectElement>(id)
  el.value = value
  el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? 'change' : 'input'))
  await flushPromises()
}

/** Answers the first request with `saved` and every later one (the list reload) with none. */
function stubFetch(saved: Partial<Credential>) {
  const fetch = vi.fn(async () =>
    fetch.mock.calls.length === 1
      ? new Response(
          JSON.stringify({
            in_use: 0,
            created_at: '',
            updated_at: '',
            warden_release: false,
            ...saved,
          }),
          { status: 200 },
        )
      : new Response('[]', { status: 200 }),
  )
  vi.stubGlobal('fetch', fetch)
  return fetch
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
    expect(document.body.querySelector('input[type="password"]')).toBeNull()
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

  it('sends a reference to OpenBao, not a value, when the value is read from there', async () => {
    const fetch = stubFetch({
      id: 'c4',
      name: 'Linux hosts',
      kind: 'ssh_password',
      source: 'openbao',
    })
    setActivePinia(createPinia())
    const w = mount(CredentialDialog, {
      props: { kinds: ['ssh_password', 'snmp_v3'] },
      attachTo: document.body,
    })
    await flushPromises()
    await setValue('credential-source', 'openbao')
    await setValue('credential-kind', 'ssh_password')
    expect(byTestId('write-only-note').textContent).toContain('reads it itself')
    expect(document.body.querySelector('input[type="password"]')).toBeNull()
    await type('Name', 'Linux hosts')
    await setValue('reference-mount', 'secret')
    await setValue('reference-path', 'probeward/linux-hosts')
    expect(byTestId<HTMLInputElement>('reference-key-username').value).toBe('username')
    await setValue('reference-key-password', 'ssh_password')
    document.getElementById('credential-form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('/api/v1/credentials')
    expect(JSON.parse(init.body as string)).toEqual({
      name: 'Linux hosts',
      reference: {
        kind: 'ssh_password',
        store: 'openbao',
        mount: 'secret',
        path: 'probeward/linux-hosts',
        fields: { username: 'username', password: 'ssh_password' },
      },
      allowed_ranges: null,
      warden_release: false,
    })
    expect(w.emitted('saved')).toHaveLength(1)
    w.unmount()
  })

  it('sends the SNMPv3 level and protocols as settings, and only the keys the level uses', async () => {
    const fetch = stubFetch({ id: 'c5', name: 'Switches', kind: 'snmp_v3', source: 'openbao' })
    setActivePinia(createPinia())
    const w = mount(CredentialDialog, { props: { kinds: ['snmp_v3'] }, attachTo: document.body })
    await flushPromises()
    await setValue('credential-source', 'openbao')
    await type('Name', 'Switches')
    await setValue('reference-mount', 'kv')
    await setValue('reference-path', 'snmp/switches')
    await setValue('reference-setting-level', 'auth_no_priv')
    expect(() => byTestId('reference-key-priv_password')).toThrow()
    document.getElementById('credential-form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    const [, init] = fetch.mock.calls[0] as unknown as [string, RequestInit]
    expect(JSON.parse(init.body as string).reference).toEqual({
      kind: 'snmp_v3',
      store: 'openbao',
      mount: 'kv',
      path: 'snmp/switches',
      fields: { username: 'username', auth_password: 'auth_password' },
      settings: { level: 'auth_no_priv', auth_protocol: 'sha256' },
    })
    w.unmount()
  })

  it('opens an OpenBao credential with its reference filled in, and shows field errors', async () => {
    const existing: Credential = {
      id: 'c6',
      name: 'Windows servers',
      kind: 'windows',
      source: 'openbao',
      reference: {
        kind: 'windows',
        store: 'openbao',
        mount: 'secret',
        path: 'windows/servers',
        fields: { username: 'user', password: 'pass' },
        settings: { auth: 'kerberos', realm: 'EXAMPLE.ORG' } as never,
      },
      resolved_at: null,
      in_use: 1,
      created_at: '',
      updated_at: '',
      warden_release: false,
    }
    const fetch = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            error: {
              code: 'validation_failed',
              message: 'The request is invalid',
              fields: [{ field: 'reference.path', message: 'must not be empty' }],
            },
          }),
          { status: 400 },
        ),
    )
    vi.stubGlobal('fetch', fetch)
    setActivePinia(createPinia())
    const w = mount(CredentialDialog, { props: { existing }, attachTo: document.body })
    await flushPromises()
    expect(byTestId<HTMLSelectElement>('credential-source').value).toBe('openbao')
    expect(byTestId<HTMLInputElement>('reference-mount').value).toBe('secret')
    expect(byTestId<HTMLInputElement>('reference-path').value).toBe('windows/servers')
    expect(byTestId<HTMLInputElement>('reference-key-username').value).toBe('user')
    expect(byTestId<HTMLInputElement>('reference-key-password').value).toBe('pass')
    expect(byTestId<HTMLSelectElement>('reference-setting-auth').value).toBe('kerberos')
    expect(byTestId<HTMLInputElement>('reference-setting-realm').value).toBe('EXAMPLE.ORG')
    await setValue('reference-path', '')
    document.getElementById('credential-form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    const [url, init] = fetch.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('/api/v1/credentials/c6')
    const body = JSON.parse(init.body as string)
    expect(body.credential).toBeUndefined()
    expect(body.reference).toEqual({
      kind: 'windows',
      store: 'openbao',
      mount: 'secret',
      path: '',
      fields: { username: 'user', password: 'pass' },
      settings: { auth: 'kerberos', realm: 'EXAMPLE.ORG', tls_accept_self_signed: false },
    })
    expect(byTestId('reference-path').getAttribute('aria-invalid')).toBe('true')
    expect(document.body.textContent).toContain('must not be empty')
    expect(w.emitted('saved')).toBeUndefined()
    w.unmount()
  })
})
