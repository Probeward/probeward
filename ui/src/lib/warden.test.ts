import { describe, expect, it } from 'vitest'
import type { Playbook } from '@/api/types'
import {
  blankPlaybookForm,
  describeAction,
  formFromPlaybook,
  isTerminal,
  playbookFromForm,
  policyText,
  delayText,
  rolesOf,
} from './warden'

const playbook: Playbook = {
  name: 'Shop',
  body: 'web, app, db',
  hosts: [
    { role: 'web', device: 'd1' },
    { role: 'app', device: 'd2' },
  ],
  log_paths: ['/var/log/nginx', '/var/log/shop/app.log'],
  actions: [
    {
      id: 'restart-app',
      title: 'Restart',
      role: 'app',
      kind: 'restart_unit',
      unit: 'shop.service',
      auto: true,
    },
    {
      id: 'flush',
      title: 'Flush',
      role: 'incident',
      kind: 'command',
      command: '/usr/local/bin/flush',
    },
  ],
}

describe('the playbook form', () => {
  it('round-trips a playbook, writing `auto` for every action', () => {
    const back = playbookFromForm(formFromPlaybook(playbook))
    expect(back.actions).toEqual([
      {
        id: 'restart-app',
        title: 'Restart',
        role: 'app',
        kind: 'restart_unit',
        unit: 'shop.service',
        auto: true,
      },
      {
        id: 'flush',
        title: 'Flush',
        role: 'incident',
        kind: 'command',
        command: '/usr/local/bin/flush',
        auto: false,
      },
    ])
    expect({ ...back, actions: [] }).toEqual({ ...playbook, actions: [] })
  })

  it('trims the text fields and drops empty log path lines', () => {
    const f = blankPlaybookForm()
    f.name = '  Shop '
    f.logPaths = ' /var/log/nginx \n\n/var/log/app '
    f.actions.push({
      id: ' a ',
      title: ' T ',
      role: 'incident',
      kind: 'command',
      target: ' x ',
      auto: false,
    })
    const p = playbookFromForm(f)
    expect(p.name).toBe('Shop')
    expect(p.log_paths).toEqual(['/var/log/nginx', '/var/log/app'])
    expect(p.actions?.[0]).toMatchObject({ id: 'a', title: 'T', command: 'x' })
  })

  it('offers the incident role and then the playbook’s own roles', () => {
    expect(rolesOf(formFromPlaybook(playbook))).toEqual(['incident', 'web', 'app'])
  })
})

describe('describing a policy and an action', () => {
  it('says what a missing playbook means', () => {
    const name = () => 'Shop'
    expect(policyText(null, name)).toBe('Off')
    expect(policyText({ mode: 'off', start_delay_secs: 300 }, name)).toBe('Off')
    expect(
      policyText({ mode: 'propose', playbook: 'p', harness: 'codex', start_delay_secs: 0 }, name),
    ).toBe('Propose, playbook Shop, Codex, starts at once')
    expect(policyText({ mode: 'fix', start_delay_secs: 300 }, name)).toContain(
      'no playbook, so it only reports',
    )
  })

  it('says how long an incident must be open before a session starts', () => {
    const name = () => 'Shop'
    expect(policyText({ mode: 'report', start_delay_secs: 300 }, name)).toBe(
      'Report, first harness the Warden has, starts after 5 m open',
    )
    expect(delayText(0)).toBe('starts at once')
    expect(delayText(90)).toBe('starts after 1 m 30 s open')
    expect(delayText(86400)).toBe('starts after 1 d open')
  })

  it('writes an action as the command a person would approve', () => {
    expect(
      describeAction({
        id: 'a',
        title: 'A',
        role: 'app',
        kind: 'reload_unit',
        unit: 'nginx.service',
      }),
    ).toBe('reload nginx.service')
    expect(
      describeAction({ id: 'a', title: 'A', role: 'app', kind: 'command', command: '/bin/true' }),
    ).toBe('/bin/true')
  })

  it('knows which states are over', () => {
    expect(isTerminal('finished')).toBe(true)
    expect(isTerminal('rejected')).toBe(true)
    expect(isTerminal('awaiting_approval')).toBe(false)
    expect(isTerminal('executing')).toBe(false)
  })
})
