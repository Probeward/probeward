import { flushPromises, mount } from '@vue/test-utils'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { api, ApiError } from '@/api/client'
import PlaybookDialog from './PlaybookDialog.vue'

afterEach(() => {
  vi.restoreAllMocks()
  document.body.innerHTML = ''
})

function field(label: string): HTMLInputElement | HTMLTextAreaElement {
  const l = [...document.body.querySelectorAll('label')].find((x) =>
    x.textContent?.trim().startsWith(label),
  )
  const el = l && document.getElementById(l.htmlFor)
  if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement))
    throw new Error(`no field labelled ${label}`)
  return el
}

async function type(el: HTMLInputElement | HTMLTextAreaElement, value: string) {
  el.value = value
  el.dispatchEvent(new Event('input'))
  await flushPromises()
}

describe('PlaybookDialog', () => {
  it('sends the playbook as the API expects it', async () => {
    setActivePinia(createPinia())
    const post = vi.spyOn(api, 'post').mockResolvedValue({
      id: 'pb1',
      version: 1,
      created_at: '',
      updated_at: '',
      playbook: { name: 'Shop' },
    } as never)
    const w = mount(PlaybookDialog, { attachTo: document.body })
    await flushPromises()
    await type(field('Name'), 'Shop')
    await type(field('Log paths'), '/var/log/nginx')
    ;(document.body.querySelector('[data-testid="add-action"]') as HTMLElement).click()
    await flushPromises()
    const row = document.body.querySelector('[data-testid="action-row"]')!
    const inputs = row.querySelectorAll('input[type="text"], input:not([type])')
    await type(inputs[0] as HTMLInputElement, 'restart-app')
    await type(inputs[1] as HTMLInputElement, 'Restart the application')
    await type(inputs[2] as HTMLInputElement, 'shop.service')
    document.getElementById('playbook-form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    expect(post).toHaveBeenCalledWith('/api/v1/playbooks', {
      name: 'Shop',
      body: '',
      hosts: [],
      log_paths: ['/var/log/nginx'],
      actions: [
        {
          id: 'restart-app',
          title: 'Restart the application',
          role: 'incident',
          kind: 'restart_unit',
          unit: 'shop.service',
          auto: false,
        },
      ],
    })
    expect(w.emitted('saved')).toHaveLength(1)
    w.unmount()
  })

  it('shows the server’s validation messages and keeps the form open', async () => {
    setActivePinia(createPinia())
    vi.spyOn(api, 'post').mockRejectedValue(
      new ApiError(400, {
        code: 'validation',
        message: 'invalid',
        fields: [
          { field: 'playbook', message: 'the action `x` names the unknown role `db`' },
          { field: 'playbook.hosts[0].device', message: 'refers to a device that does not exist' },
        ],
      }),
    )
    const w = mount(PlaybookDialog, { attachTo: document.body })
    await flushPromises()
    await type(field('Name'), 'Shop')
    document.getElementById('playbook-form')!.dispatchEvent(new Event('submit'))
    await flushPromises()
    const shown = [...document.body.querySelectorAll('[data-testid="field-message"]')].map(
      (e) => e.textContent,
    )
    expect(shown.join('\n')).toContain('unknown role `db`')
    expect(shown.join('\n')).toContain('refers to a device that does not exist')
    expect(w.emitted('saved')).toBeUndefined()
    w.unmount()
  })
})
