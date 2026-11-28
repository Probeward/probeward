import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'

// The theme choice survives a reload, and the pages that do the most (tree, sensor graphs,
// incident detail, discovery, system) run under the real Content Security Policy without a
// single violation. The fixture fails any test that logs one.

test('the theme persists over a reload, under a strict CSP', async ({ page }) => {
  await login(page, ADMIN_USER, ADMIN_PASSWORD)
  const r = await page.goto('/tree')
  const csp = r!.headers()['content-security-policy'] ?? ''
  expect(csp).toContain("default-src 'self'")
  expect(csp).not.toContain('unsafe-eval')

  const html = page.locator('html')
  const dark = await html.evaluate((e) => e.classList.contains('dark'))
  const toggle = dark ? 'Switch to the light theme' : 'Switch to the dark theme'
  await page.getByRole('button', { name: toggle }).click()
  await expect(html).toHaveClass(dark ? /^(?!.*\bdark\b)/ : /\bdark\b/)
  await page.reload()
  await expect(html).toHaveClass(dark ? /^(?!.*\bdark\b)/ : /\bdark\b/)

  // Visit the heavier pages; the fixture checks for CSP violations and console errors.
  const tree = (await (await page.request.get('/api/v1/tree')).json()) as {
    sensors: { id: string; status: { open_incident_id: string | null } | null }[]
  }
  await page.goto(`/sensors/${tree.sensors[0]!.id}`)
  await expect(page.getByTestId('status-block')).toBeVisible()
  await page.goto('/alarms')
  await page.goto('/discovery')
  await page.goto('/settings/system')
  await expect(page.getByTestId('engine')).toBeVisible()
  await page.goto('/timeline')
  await expect(page.getByTestId('timeline-list')).toBeVisible()

  // Back to how it was, so later screenshots start from the default.
  await page
    .getByRole('button', { name: dark ? 'Switch to the dark theme' : 'Switch to the light theme' })
    .click()
})
