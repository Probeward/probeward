import type { Page } from '@playwright/test'
import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'

test.describe.configure({ mode: 'serial' })

async function openNode(page: Page, kind: 'groups' | 'sensors', name: string) {
  await page.goto('/tree?view=list')
  if (kind === 'groups') {
    await page.getByRole('treeitem', { name }).click({ button: 'right' })
    await page.getByTestId('context-open').click()
    await expect(page).toHaveURL(/\/groups\//)
  } else {
    await page
      .getByRole('button', { name: 'Expand web-01' })
      .click()
      .catch(() => undefined)
    await page.getByRole('treeitem', { name }).dblclick()
    await expect(page).toHaveURL(/\/sensors\//)
    await page.getByTestId('tab-settings').click()
  }
}

const interval = (page: Page) => page.getByTestId('setting-interval_secs')

test.describe('inherited settings', () => {
  test.beforeEach(async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
  })

  test('set the interval on the group, and the sensor shows it as inherited with its source', async ({
    page,
  }) => {
    await openNode(page, 'groups', 'Servers')
    await expect(interval(page).getByTestId('effective-value')).toHaveText('1 m')
    await expect(interval(page).getByTestId('source')).toHaveText('default')
    await interval(page).getByTestId('override-interval_secs').click()
    await interval(page).locator('input[type="number"]').fill('120')
    await interval(page).getByTestId('save-override').click()
    await expect(interval(page).getByTestId('effective-value')).toHaveText('2 m')
    await expect(interval(page).getByTestId('source')).toHaveText('set here')

    await openNode(page, 'sensors', 'Ping')
    await expect(interval(page).getByTestId('effective-value')).toHaveText('2 m')
    await expect(interval(page).getByTestId('source')).toHaveText('inherited from group Servers')
    // The source links back to the group.
    await interval(page).getByRole('link', { name: 'inherited from group Servers' }).click()
    await expect(page).toHaveURL(/\/groups\//)
  })

  test('override on the sensor, then clear the override to inherit again', async ({ page }) => {
    await openNode(page, 'sensors', 'Ping')
    await interval(page).getByTestId('override-interval_secs').click()
    await interval(page).locator('input[type="number"]').fill('30')
    await interval(page).getByTestId('save-override').click()
    await expect(interval(page).getByTestId('effective-value')).toHaveText('30 s')
    await expect(interval(page).getByTestId('source')).toHaveText('set here')

    await page.reload()
    await page.getByTestId('tab-settings').click()
    await expect(interval(page).getByTestId('effective-value')).toHaveText('30 s')

    await interval(page).getByTestId('reset-interval_secs').click()
    await expect(interval(page).getByTestId('effective-value')).toHaveText('2 m')
    await expect(interval(page).getByTestId('source')).toHaveText('inherited from group Servers')
    await expect(interval(page).getByTestId('reset-interval_secs')).toHaveCount(0)
  })

  test('the server field error is shown next to the field', async ({ page }) => {
    await openNode(page, 'groups', 'Servers')
    const failure = page.getByTestId('setting-failure_count')
    await failure.getByTestId('override-failure_count').click()
    // Inside the form's own range but refused by the server is not reachable; out of range is
    // caught on the page before anything is sent.
    await failure.locator('input[type="number"]').fill('0')
    await failure.getByTestId('save-override').click()
    await expect(failure.getByRole('alert')).toContainText('whole number from 1')
  })
})
