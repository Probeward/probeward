import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'

test.describe('first run and login', () => {
  test('a new server sends everyone to the setup page, and setup leads to Discovery', async ({
    page,
  }) => {
    await page.goto('/tree')
    await expect(page).toHaveURL(/\/setup$/)
    await expect(page.getByRole('heading', { name: 'Set up Probeward' })).toBeVisible()

    await page.getByLabel('Username').fill(ADMIN_USER)
    await page.getByLabel(/^Password/).fill(ADMIN_PASSWORD)
    await page.getByLabel('Repeat the password').fill('something else entirely')
    await page.getByRole('button', { name: 'Create administrator' }).click()
    await expect(page.getByText('The passwords do not match.')).toBeVisible()

    await page.getByLabel('Repeat the password').fill(ADMIN_PASSWORD)
    await page.getByRole('button', { name: 'Create administrator' }).click()
    // The pilot measures time to a first alert: setup hands over to discovery.
    await expect(page).toHaveURL(/\/discovery$/)
    await expect(page.getByRole('heading', { name: 'Discovery', exact: true })).toBeVisible()
    await expect(page.getByTestId('user-menu')).toContainText(ADMIN_USER)
  })

  test('setup is not offered again', async ({ page }) => {
    await page.goto('/setup')
    await expect(page).toHaveURL(/\/login$/)
  })

  test('an empty tree tells a new administrator what to do next', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/tree')
    await expect(page.getByTestId('tree-empty')).toContainText('Nothing is being monitored yet')
    await expect(page.getByRole('link', { name: 'Start a discovery' })).toBeVisible()
  })

  test('a wrong password is refused with a message, and the right one logs in', async ({
    page,
    problems,
  }) => {
    await page.goto('/login')
    await page.getByLabel('Username').fill(ADMIN_USER)
    await page.getByLabel('Password').fill('not the password')
    await page.getByRole('button', { name: 'Log in' }).click()
    await expect(page.getByRole('alert')).toBeVisible()
    await expect(page).toHaveURL(/\/login$/)
    // The browser logs the refused request itself; that 401 is what this test provokes.
    problems.list.length = 0

    await page.getByLabel('Password').fill(ADMIN_PASSWORD)
    await page.getByRole('button', { name: 'Log in' }).click()
    await expect(page).toHaveURL(/\/tree(\?view=\w+)?$/)
  })

  test('a deep link survives the login redirect', async ({ page }) => {
    await page.goto('/timeline')
    await expect(page).toHaveURL(/\/login\?next=\/timeline$/)
    await page.getByLabel('Username').fill(ADMIN_USER)
    await page.getByLabel('Password').fill(ADMIN_PASSWORD)
    await page.getByRole('button', { name: 'Log in' }).click()
    await expect(page).toHaveURL(/\/timeline$/)
  })

  test('logging out ends the session', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.getByTestId('user-menu').click()
    await page.getByTestId('logout').click()
    await expect(page).toHaveURL(/\/login/)
    await page.goto('/tree')
    await expect(page).toHaveURL(/\/login/)
  })

  test('the shell warns until a heartbeat destination is set', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await expect(page.getByTestId('heartbeat-warning')).toContainText('No heartbeat destination')
  })
})
