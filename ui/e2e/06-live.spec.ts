import { ADMIN_PASSWORD, ADMIN_USER, psql, readState } from './harness'
import { expect, login, test } from './fixtures'

test.describe.configure({ mode: 'serial' })

interface TreeResponse {
  groups: { id: string; name: string; version: number }[]
  devices: { id: string; name: string }[]
  sensors: { id: string; name: string; device_id: string }[]
}

test.describe('live updates', () => {
  test('a status change in the database reaches an open tree without a reload', async ({
    page,
  }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/tree?view=list')
    await expect(page.getByTestId('live-indicator')).toHaveAttribute('data-state', 'live')
    await page
      .getByRole('button', { name: 'Expand web-01' })
      .click()
      .catch(() => undefined)
    const ping = page.getByRole('treeitem', { name: 'Ping' }).first()
    await expect(ping).toContainText('No reading')

    // Mark the page, so a reload would be noticed.
    await page.evaluate(() => ((window as unknown as { __stays: number }).__stays = 1))

    const tree = (await (await page.request.get('/api/v1/tree')).json()) as TreeResponse
    const web = tree.devices.find((d) => d.name === 'web-01')!
    const sensor = tree.sensors.find((s) => s.device_id === web.id && s.name === 'Ping')!
    // The runtime is not attached, so nothing else writes a status: put one in the database.
    psql(
      readState().databaseUrl,
      `insert into sensor_status (sensor_id, health, freshness, last_values, last_good_at, last_poll_at, updated_at)
       values ('${sensor.id}', 'down', 'fresh', '[{"key":"rtt_avg_ms","value":1200.5},{"key":"loss_pct","value":80}]', now(), now(), now())`,
    )
    // A configuration change is published on the event stream; the open tree reloads and shows it.
    const group = tree.groups[0]!
    const renamed = await page.request.patch(`/api/v1/groups/${group.id}`, {
      headers: { 'X-Probeward-CSRF': '1' },
      data: { name: group.name, position: 0, version: group.version },
    })
    expect(renamed.ok()).toBe(true)

    await expect(ping).toContainText('Down')
    await expect(ping).toContainText('1.2 s')
    // The count in the header and the roll-up above it moved with it.
    await expect(page.getByTestId('filter-down')).toContainText('1')
    expect(await page.evaluate(() => (window as unknown as { __stays?: number }).__stays)).toBe(1)
  })

  test('an event stream that cannot connect is shown, and recovery is shown too', async ({
    page,
  }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.route('**/api/v1/events', (route) => route.abort('aborted'))
    await page.goto('/tree')
    await expect(page.getByTestId('live-indicator')).toHaveAttribute('data-state', 'reconnecting')
    await expect(page.getByTestId('live-indicator')).toContainText('Reconnecting')
    await page.unroute('**/api/v1/events')
    await expect(page.getByTestId('live-indicator')).toHaveAttribute('data-state', 'live', {
      timeout: 20_000,
    })
  })
})
