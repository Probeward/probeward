import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'

test.describe.configure({ mode: 'serial' })

test.describe('every page loads without console errors or policy violations', () => {
  test.beforeEach(async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
  })

  test('the main pages, by following the navigation', async ({ page }) => {
    for (const [link, heading] of [
      ['Alarms', 'Alarms'],
      ['Timeline', 'Timeline'],
      ['Discovery', 'Discovery'],
      ['Settings', 'Settings'],
      ['Tree', undefined],
    ] as const) {
      await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: link }).click()
      if (heading)
        await expect(page.getByRole('heading', { name: heading, exact: true })).toBeVisible()
    }
    // The overview is what someone who never chose a view sees.
    await expect(page.getByTestId('sunburst')).toBeVisible()
  })

  test('the settings pages', async ({ page }) => {
    for (const [path, text] of [
      ['/settings/credentials', 'write-only'],
      ['/settings/destinations', 'Where Probeward tells you'],
      ['/settings/global', 'Heartbeat'],
      ['/settings/users', 'A global role applies to the whole tree'],
      ['/settings/sso', 'OpenID Connect provider'],
      ['/settings/audit', 'Every configuration change'],
      ['/settings/system', 'This server'],
      ['/account', 'Two-factor login'],
    ] as const) {
      await page.goto(path)
      await expect(page.getByText(text).first()).toBeVisible()
    }
    await page.goto('/settings/system')
    await expect(page.getByTestId('version')).not.toBeEmpty()
  })

  test('the audit log shows what these tests did', async ({ page }) => {
    await page.goto('/settings/audit')
    await expect(page.getByTestId('audit-row').first()).toBeVisible()
    await expect(page.getByTestId('audit-table')).toContainText('group.settings_update')
  })

  test('the timeline and alarms pages say so when there is nothing to show', async ({ page }) => {
    await page.goto('/alarms')
    await expect(page.getByTestId('no-alarms')).toContainText('No open alarms')
    await page.goto('/timeline')
    await expect(
      page.getByTestId('timeline-list').or(page.getByTestId('timeline-empty')),
    ).toBeVisible()
  })

  test('unknown routes and unknown ids give a clear message', async ({ page }) => {
    await page.goto('/nowhere/at/all')
    await expect(page.getByRole('heading', { name: 'This page does not exist' })).toBeVisible()
    await page.goto('/sensors/00000000-0000-0000-0000-000000000000')
    await expect(page.getByText('Sensor not found')).toBeVisible()
  })
})

test.describe('the discovery wizard', () => {
  test('walks through three steps and starts a job that waits for the runtime', async ({
    page,
  }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/discovery')
    await expect(page.getByTestId('wizard')).toBeVisible()
    // Nothing entered yet: the step cannot advance.
    await expect(page.getByTestId('next')).toBeDisabled()
    await expect(page.getByTestId('ranges')).toBeVisible()
    await page.getByTestId('ranges').fill('192.0.2.0/30')
    await page.getByTestId('next').click()

    await expect(page.getByText('Read-only SNMP')).toBeVisible()
    await page.getByLabel('Read-only SNMP').check()
    await page.getByTestId('next').click()

    await expect(page.getByLabel('Notification destination')).toBeVisible()
    await page
      .getByLabel('Notification destination')
      .selectOption({ label: 'On-call webhook (webhook)' })
    await page.getByTestId('start-discovery').click()

    await expect(page).toHaveURL(/\/discovery\/[0-9a-f-]+$/)
    await expect(page.getByTestId('job-progress')).toHaveAttribute('data-status', 'queued')
    await expect(page.getByTestId('job-progress')).toContainText('runtime is not running')
  })

  test('with nobody to notify the wizard warns before starting', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/discovery')
    await page.getByTestId('ranges').fill('192.0.2.0/30')
    await page.getByTestId('next').click()
    await page.getByTestId('next').click()
    await expect(page.getByTestId('no-destination-note')).toContainText('no one is told')
  })
})

test.describe('roles', () => {
  test('a viewer can look but not change, and a forbidden call is handled', async ({
    page,
    browser,
    baseURL,
  }) => {
    // Create the viewer through the API as the administrator.
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    const made = await page.request.post('/api/v1/users', {
      headers: { 'X-Probeward-CSRF': '1' },
      data: { username: 'viewer1', password: 'a viewer password 123', role: 'viewer' },
    })
    expect(made.ok()).toBe(true)

    const context = await browser.newContext({ baseURL })
    const v = await context.newPage()
    await login(v, 'viewer1', 'a viewer password 123')
    await v.goto('/tree?view=list')
    await expect(v.getByRole('button', { name: 'Add device' })).toHaveCount(0)
    await v.getByRole('button', { name: 'Actions for web-01' }).click()
    await expect(v.getByTestId('action-open')).toBeVisible()
    await expect(v.getByTestId('action-delete')).toHaveCount(0)
    await v.keyboard.press('Escape')

    await v.goto('/settings/credentials')
    await expect(v.getByTestId('add-credential')).toHaveCount(0)
    await expect(v.getByText('Only administrators can add')).toBeVisible()
    // The user pages are for administrators: the viewer is sent back, not shown an error screen.
    await v.goto('/settings/users')
    await expect(v).toHaveURL(/\/tree(\?view=\w+)?$/)

    // A forbidden call made anyway comes back as a plain message.
    const forbidden = await v.request.get('/api/v1/audit')
    expect(forbidden.status()).toBe(403)
    await context.close()
  })
})
