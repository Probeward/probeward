import { mkdirSync } from 'node:fs'
import { join } from 'node:path'
import type { Page } from '@playwright/test'
import { ADMIN_PASSWORD, ADMIN_USER, psql, readState, UI_DIR } from './harness'
import { expect, login, test } from './fixtures'
import { CSRF, treeOf } from './runtime'
import { setTheme, shoot } from './shots'

// The Topology page. The e2e rig has no SNMP agents that answer LLDP and forwarding tables, so the
// reading itself is covered by the Rust tests against scripted agents (store, sensors, API). Here
// the page is checked on the real runtime in two ways: a real scan of devices that have no SNMP
// credential, which ends with every device listed as not read, and a stored scan written into the
// database the way the runtime writes one, which the page shows, accepts from and photographs.
// The devices are made here, on documentation addresses nothing answers on, in a paused group that
// goes at the end, so the later specs see the tree as they left it.
const OUT = join(UI_DIR, 'e2e', 'screenshots', 'docs')
const GROUP = 'Topology lab'

test.describe.configure({ mode: 'serial' })
test.use({ viewport: { width: 1440, height: 1380 } })

interface Lab {
  probe: string
  group: string
  devices: Record<string, string>
  checks: Record<string, string>
}
const lab: Lab = { probe: '', group: '', devices: {}, checks: {} }

async function post<T>(page: Page, path: string, data: unknown): Promise<T> {
  const r = await page.request.post(path, { headers: CSRF, data })
  expect(r.ok(), `${path}: ${await r.text()}`).toBe(true)
  return (await r.json()) as T
}

test.beforeAll(async ({ browser, baseURL }) => {
  mkdirSync(OUT, { recursive: true })
  const page = await browser.newPage({ baseURL })
  await page.goto('/')
  await page.waitForURL(/\/(setup|login)$/)
  if (new URL(page.url()).pathname === '/setup') {
    await page.getByLabel('Username').fill(ADMIN_USER)
    await page.getByLabel(/^Password/).fill(ADMIN_PASSWORD)
    await page.getByLabel('Repeat the password').fill(ADMIN_PASSWORD)
    await page.getByRole('button', { name: 'Create administrator' }).click()
    await expect(page).toHaveURL(/\/discovery$/)
  } else {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
  }
  lab.probe = (await treeOf(page.request)).probes[0]!.id
  const group = await post<{ id: string; version: number }>(page, '/api/v1/groups', {
    parent: { type: 'probe', id: lab.probe },
    name: GROUP,
  })
  lab.group = group.id
  const addresses: [string, string, boolean][] = [
    ['core-sw', '192.0.2.1', true],
    ['dist-sw', '192.0.2.2', true],
    ['access-sw', '192.0.2.3', true],
    ['camera', '192.0.2.4', true],
    ['unmanaged-sw', '192.0.2.5', false],
    ['printer', '192.0.2.6', true],
    ['spare-ap', '192.0.2.7', true],
  ]
  for (const [name, address, master] of addresses) {
    const d = await post<{ id: string; version: number }>(page, '/api/v1/devices', {
      parent: { type: 'group', id: lab.group },
      name,
      address,
    })
    lab.devices[name] = d.id
    if (!master) continue
    const s = await post<{ id: string }>(page, '/api/v1/sensors', {
      device_id: d.id,
      kind: 'ping',
      name: 'Ping',
    })
    lab.checks[name] = s.id
    const m = await page.request.put(`/api/v1/devices/${d.id}/master-check`, {
      headers: CSRF,
      data: { version: d.version, sensor_id: s.id },
    })
    expect(m.ok()).toBe(true)
  }
  // Paused, so nothing in the lab polls or pages while the specs run.
  const paused = await page.request.post(`/api/v1/nodes/group/${lab.group}/pause`, {
    headers: CSRF,
    data: { version: group.version, reason: 'Topology lab for the specs' },
  })
  expect(paused.ok(), await paused.text()).toBe(true)
  // A dependency set by hand: the core waits for the camera. Accepting the camera's parent as
  // well as the others would close a circle, which the page must say.
  await post(page, '/api/v1/dependencies', {
    dependent: { type: 'device', id: lab.devices['core-sw'] },
    health_check: lab.checks['camera'],
  })
  await page.close()
})

test.afterAll(async ({ browser, baseURL }) => {
  const page = await browser.newPage({ baseURL })
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const group = (await treeOf(page.request)).groups.find((g) => g.id === lab.group)
  if (group) {
    const del = await page.request.delete(
      `/api/v1/nodes/group/${group.id}?version=${group.version}`,
      { headers: CSRF },
    )
    expect(del.ok()).toBe(true)
  }
  await page.close()
})

function proposal(
  name: string,
  address: string,
  parent: string | null,
  extra: Record<string, unknown> = {},
) {
  return {
    device_id: lab.devices[name],
    device_name: name,
    address,
    read: name.endsWith('-sw'),
    parent_id: parent ? lab.devices[parent] : null,
    parent_name: parent,
    protocol: null,
    parent_port: null,
    child_port: null,
    devices_on_port: null,
    note: null,
    confidence: null,
    reason: null,
    ...extra,
  }
}

/** Writes a finished scan of the lab group the way the runtime stores one. */
function storeScan() {
  const result = {
    root_device_id: lab.devices['core-sw'],
    root_basis: 'chosen',
    root_note: 'The root was chosen by you.',
    notes: [
      'access-sw: dot1dTpFdbPort was cut at 20000 rows, so some devices may be missing from it.',
    ],
    proposals: [
      proposal('core-sw', '192.0.2.1', null, {
        reason: 'This is the root: nothing sits above it.',
      }),
      proposal('dist-sw', '192.0.2.2', 'core-sw', {
        protocol: 'lldp',
        parent_port: 'Te1/1',
        child_port: 'Te0/1',
        devices_on_port: 1,
        confidence: 'high',
      }),
      proposal('access-sw', '192.0.2.3', 'dist-sw', {
        protocol: 'mac_table',
        parent_port: 'Gi1/0/12',
        child_port: 'Gi0/48',
        devices_on_port: 1,
        confidence: 'medium',
      }),
      proposal('camera', '192.0.2.4', 'access-sw', {
        protocol: 'mac_table',
        parent_port: 'Fa0/9',
        devices_on_port: 2,
        confidence: 'low',
        note: '2 devices are seen on port Fa0/9 of access-sw and none of them is a neighbour of it: there may be a switch in between that could not be read, so they are all attached here.',
      }),
      proposal('printer', '192.0.2.6', 'unmanaged-sw', {
        protocol: 'cdp',
        parent_port: 'Fa0/2',
        child_port: 'eth0',
        devices_on_port: 1,
        confidence: 'high',
      }),
      proposal('unmanaged-sw', '192.0.2.5', null, {
        reason: 'It was not seen in the neighbour or MAC address data of any device that was read.',
      }),
      proposal('spare-ap', '192.0.2.7', null, {
        reason:
          'No parent could be proposed: it was seen only on port Gi1/0/1 of access-sw, which is the port towards the root, so it is not below it.',
      }),
    ],
    not_read: [
      {
        device_id: lab.devices['camera'],
        device_name: 'camera',
        address: '192.0.2.4',
        reason: 'no SNMP credential',
      },
      {
        device_id: lab.devices['printer'],
        device_name: 'printer',
        address: '192.0.2.6',
        reason: 'no SNMP credential',
      },
    ],
  }
  psql(
    readState().servers.runtime.databaseUrl,
    `insert into topology_scans (id, probe_id, group_id, root_device_id, status, created_at, started_at,
        finished_at, devices_total, devices_read, result)
     values (gen_random_uuid(), '${lab.probe}', '${lab.group}', '${lab.devices['core-sw']}', 'finished',
        now(), now(), now(), 5, 5, $j$${JSON.stringify(result)}$j$::jsonb)`,
  )
}

async function openLab(page: Page) {
  await page.goto('/topology')
  await page.getByTestId('topology-scope').selectOption({ label: GROUP })
}

const row = (page: Page, name: string) =>
  page.locator(`[data-testid="proposal-row"][data-device="${name}"]`)

test('a scan of devices with no SNMP credential lists each as not read', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  await page.goto('/discovery')
  await page.getByRole('link', { name: 'Topology' }).click()
  await expect(page).toHaveURL(/\/topology$/)
  await page.getByTestId('topology-scope').selectOption({ label: GROUP })
  await expect(page.getByTestId('scan-progress')).toHaveCount(0)
  await page.getByTestId('topology-root').selectOption({ label: 'core-sw (192.0.2.1)' })
  await page.getByTestId('read-topology').click()
  await expect(page.getByTestId('scan-progress')).toHaveAttribute('data-status', 'finished')
  const notRead = page.getByTestId('not-read')
  await expect(notRead).toContainText('Not read (7)')
  await expect(notRead).toContainText('Not read: no SNMP credential.')
  // Nothing could be read, so nothing is placed, and each device says why.
  await expect(page.getByTestId('no-parent')).toContainText('was not seen in the neighbour or MAC')
  await expect(page.getByTestId('no-parent')).toContainText('This is the root')
  await expect(page.getByTestId('proposal-row')).toHaveCount(0)
})

for (const theme of ['light', 'dark'] as const) {
  test(`a stored scan shows proposals, evidence and the dependency now (${theme})`, async ({
    page,
  }) => {
    if (theme === 'light') storeScan()
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await setTheme(page, theme)
    await openLab(page)
    // The newest scan of the scope is shown again after a reload: the page keeps no state.
    await expect(page.getByTestId('root-note')).toContainText('chosen by you')
    await expect(page.getByTestId('scan-notes')).toContainText('cut at 20000 rows')
    await expect(page.getByTestId('proposal-row')).toHaveCount(4)

    const dist = row(page, 'dist-sw')
    await expect(dist).toContainText('core-sw')
    await expect(dist).toContainText('LLDP')
    await expect(dist).toContainText('port Te1/1 on core-sw, its port Te0/1')
    await expect(dist).toContainText('High')
    await expect(dist.getByTestId('current-dependency')).toContainText('None')

    const camera = row(page, 'camera')
    await expect(camera).toContainText('MAC table')
    await expect(camera).toContainText('Low')
    await expect(camera).toContainText('there may be a switch in between')
    await expect(camera.getByTestId('current-dependency')).toContainText('None')

    // Its parent has no master check, so there is nothing to accept.
    const printer = row(page, 'printer')
    await expect(printer).toContainText('unmanaged-sw has no master check')
    await expect(printer.getByTestId('accept-row')).toHaveCount(0)

    await expect(page.getByTestId('no-parent')).toContainText('spare-ap')
    await expect(page.getByTestId('no-parent')).toContainText('port towards the root')
    await expect(page.getByTestId('not-read')).toContainText('Not read (2)')
    await shoot(page, join(OUT, `topology-${theme}.png`))
  })
}

test('accepting one proposal, then the rest, writes dependencies and names what was refused', async ({
  page,
}) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  await openLab(page)
  const dist = row(page, 'dist-sw')
  await dist.getByTestId('accept-row').click()
  await expect(page.getByText('Dependency added.')).toBeVisible()
  await expect(dist.getByTestId('current-dependency')).toContainText('Already this parent')
  await expect(dist.getByTestId('accept-row')).toHaveCount(0)
  const d = await page.request.get(`/api/v1/devices/${lab.devices['dist-sw']}`)
  const deps = ((await d.json()) as { dependencies: { kind: string; health_check: string }[] })
    .dependencies
  expect(deps.filter((x) => x.kind === 'device').map((x) => x.health_check)).toEqual([
    lab.checks['core-sw'],
  ])

  // Everything that is left: the camera's dependency would close a circle with the one the core
  // already has on it, and the page says that in words.
  await page.getByTestId('select-all').click()
  await page.getByTestId('accept-selected').click()
  const result = page.getByTestId('accept-result')
  await expect(result).toContainText('1 added')
  await expect(result).toContainText('1 refused')
  await expect(result).toContainText('camera')
  await expect(result).toContainText('dependency cycle')
  await expect(row(page, 'access-sw').getByTestId('current-dependency')).toContainText(
    'Already this parent',
  )
  await expect(row(page, 'camera').getByTestId('current-dependency')).toContainText('None')

  // On the record.
  const audit = await page.request.get('/api/v1/audit?limit=20')
  expect(
    ((await audit.json()) as { items: { action: string }[] }).items.some(
      (e) => e.action === 'topology.accept',
    ),
  ).toBe(true)
})
