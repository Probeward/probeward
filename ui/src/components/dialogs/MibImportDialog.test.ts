import { flushPromises, mount } from '@vue/test-utils'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import MibImportDialog from './MibImportDialog.vue'

afterEach(() => {
  vi.unstubAllGlobals()
  document.body.innerHTML = ''
})

const catalogue = {
  modules: [
    {
      name: 'EXAMPLE-MIB',
      builtin: false,
      imports: ['SNMPv2-SMI'],
      missing_imports: ['VENDOR-TC-MIB'],
      scalars: 1,
      tables: 1,
      unresolved: [{ line: 12, message: 'unknown type <b>Thing</b>' }],
      diagnostics: [],
    },
  ],
  scalars: [
    {
      module: 'EXAMPLE-MIB',
      name: 'exTemperature',
      oid: '1.3.6.1.4.1.99999.1.1',
      class: 'gauge',
      description: '<img src=x onerror=alert(1)> intake',
      unit: '°C',
      scale: 0.1,
      states: [],
    },
  ],
  tables: [
    {
      module: 'EXAMPLE-MIB',
      name: 'exProbeTable',
      row: 'exProbeEntry',
      oid: '1.3.6.1.4.1.99999.1.10',
      description: 'The probes.',
      index: ['exProbeIndex'],
      columns: [
        {
          name: 'exProbeName',
          oid: '1.3.6.1.4.1.99999.1.10.1.2',
          class: 'text',
          description: '',
          unit: null,
          scale: 1,
          states: [],
        },
        {
          name: 'exProbeCount',
          oid: '1.3.6.1.4.1.99999.1.10.1.3',
          class: 'counter',
          description: '',
          unit: null,
          scale: 1,
          states: [],
        },
      ],
      name_column: 'exProbeName',
    },
  ],
  truncated: false,
  builtin_modules: ['IF-MIB'],
}

function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status })
}

async function opened(fetch: ReturnType<typeof vi.fn>) {
  vi.stubGlobal('fetch', fetch)
  setActivePinia(createPinia())
  const w = mount(MibImportDialog, {
    props: { deviceId: 'd1', deviceName: 'switch-01' },
    attachTo: document.body,
  })
  await flushPromises()
  return w
}

const q = (id: string) => document.body.querySelector<HTMLElement>(`[data-testid="${id}"]`)

describe('MibImportDialog', () => {
  it('reads the pasted text, then drafts the chosen scalar and table row', async () => {
    const calls: { url: string; body: unknown }[] = []
    const fetch = vi.fn(async (url: string, init?: RequestInit) => {
      if (init?.method === 'POST') calls.push({ url, body: JSON.parse(String(init.body)) })
      if (url.endsWith('/mib/inspect')) return json(catalogue)
      if (url.endsWith('/mib/drafts'))
        return json({
          drafts: [
            { kind: 'snmp_custom_oid', name: 'exTemperature', params: { oid: '1.2' }, notes: [] },
          ],
          errors: [{ index: 1, message: 'no row matches' }],
        })
      return json([])
    })
    await opened(fetch)

    const paste = q('mib-paste') as HTMLTextAreaElement
    paste.value = 'EXAMPLE-MIB DEFINITIONS ::= BEGIN END'
    paste.dispatchEvent(new Event('input'))
    await flushPromises()
    q('mib-read')!.click()
    await flushPromises()

    expect(calls[0]!.url).toContain('/api/v1/devices/d1/mib/inspect')
    expect(calls[0]!.body).toEqual({
      files: [{ name: 'pasted text', text: 'EXAMPLE-MIB DEFINITIONS ::= BEGIN END' }],
      builtin: [],
    })

    const pick = q('mib-pick')!
    expect(pick.textContent).toContain(
      'add the module that defines it; objects that depend on it are left out',
    )
    // MIB text is shown as text, never as markup.
    expect(pick.querySelector('img')).toBeNull()
    expect(pick.textContent).toContain('<img src=x onerror=alert(1)> intake')
    expect(pick.textContent).toContain('0.1 x raw, °C')

    const box = q('mib-scalar-exTemperature')!.querySelector('input')!
    box.click()
    await flushPromises()
    expect(q('mib-count')!.textContent).toContain('1 selected')

    q('mib-table-toggle-exProbeTable')!.click()
    await flushPromises()
    expect(q('mib-table-exProbeTable')!.textContent).toContain('raw counter')
    ;(q('mib-col-exProbeTable-exProbeCount') as HTMLInputElement).click()
    await flushPromises()
    // A table with columns and no row blocks the review.
    expect(q('mib-pick-problem')).not.toBeNull()
    expect((q('mib-review-button') as HTMLButtonElement).disabled).toBe(true)

    q('mib-row-by-name-exProbeTable')!.click()
    const name = q('mib-row-name-exProbeTable') as HTMLInputElement
    name.value = 'eth0'
    name.dispatchEvent(new Event('input'))
    await flushPromises()
    expect(q('mib-pick-problem')).toBeNull()

    q('mib-review-button')!.click()
    await flushPromises()
    expect(calls[1]!.url).toContain('/mib/drafts')
    expect(calls[1]!.body).toMatchObject({
      selections: [
        { type: 'scalar', name: 'exTemperature', module: 'EXAMPLE-MIB' },
        {
          type: 'table',
          table: 'exProbeTable',
          columns: ['exProbeCount'],
          row: { by: 'name', name: 'eth0', name_column: 'exProbeName' },
        },
      ],
    })
    expect(q('mib-draft-name-0')).not.toBeNull()
    expect(q('mib-draft-errors')!.textContent).toContain('exProbeTable, row "eth0"')
    expect(q('mib-draft-errors')!.textContent).toContain('no row matches')
  })

  it('shows the file and line the server names when a text cannot be read', async () => {
    const fetch = vi.fn(async () =>
      json(
        {
          error: {
            code: 'validation',
            message: 'invalid request',
            fields: [{ field: 'files[0].text', message: 'bad.mib line 4: unexpected token' }],
          },
        },
        400,
      ),
    )
    await opened(fetch)
    const paste = q('mib-paste') as HTMLTextAreaElement
    paste.value = 'garbage'
    paste.dispatchEvent(new Event('input'))
    await flushPromises()
    q('mib-read')!.click()
    await flushPromises()
    expect(q('mib-read-errors')!.textContent).toContain('bad.mib line 4: unexpected token')
    expect(q('mib-pick')).toBeNull()
  })
})
