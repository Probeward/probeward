import type { Page } from '@playwright/test'
import { expect, test } from './fixtures'
import { NAMES, totp } from './runtime'

// Two-factor login end to end for the operator created in 13-roles: enrol, sign out, sign in
// with a code, then with a recovery code, which works exactly once.

async function signOut(page: Page) {
  await page.getByRole('button', { name: `${NAMES.operator} operator` }).click()
  await page.getByTestId('logout').click()
  await expect(page).toHaveURL(/\/login$/)
}

async function password(page: Page) {
  await page.goto('/login')
  await page.getByLabel('Username').fill(NAMES.operator)
  await page.getByLabel('Password').fill(NAMES.password)
  await page.getByRole('button', { name: 'Log in' }).click()
}

test('enrol, sign in with a code, then with a recovery code that works once', async ({ page }) => {
  await password(page)
  await page.waitForURL((u) => !u.pathname.startsWith('/login'))
  await page.goto('/account#two-factor')
  await page.getByLabel('Confirm with your password').fill(NAMES.password)
  await page.getByRole('button', { name: 'Set up two-factor login' }).click()
  await expect(page.getByTestId('totp-qr')).toBeVisible()
  const secret = (await page
    .getByText('Cannot scan it?')
    .locator('span.font-mono')
    .textContent())!.replace(/\s/g, '')
  expect(secret).toMatch(/^[A-Z2-7]+=*$/)
  await page.getByLabel('Code', { exact: true }).fill(totp(secret))
  await page.getByRole('button', { name: 'Turn on' }).click()
  const list = page.getByTestId('recovery-codes')
  await expect(list).toBeVisible()
  const codes = await list.locator('li').allTextContents()
  expect(codes.length).toBeGreaterThan(4)
  await page.getByRole('button', { name: 'I have saved them' }).click()
  await expect(page.getByText('Two-factor login is on for your account.')).toBeVisible()

  // A password alone no longer signs in.
  await signOut(page)
  await password(page)
  await expect(page.getByLabel('Authenticator code')).toBeVisible()
  // The code used to turn it on was spent; the next step's code is within the allowed window.
  await page.getByLabel('Authenticator code').fill(totp(secret, 1))
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.waitForURL((u) => !u.pathname.startsWith('/login'))

  // A recovery code works once.
  await signOut(page)
  await password(page)
  await page.getByRole('button', { name: 'Use a recovery code' }).click()
  await page.getByLabel('Recovery code').fill(codes[0]!)
  await page.getByRole('button', { name: 'Continue' }).click()
  await page.waitForURL((u) => !u.pathname.startsWith('/login'))

  await signOut(page)
  await password(page)
  await page.getByRole('button', { name: 'Use a recovery code' }).click()
  await page.getByLabel('Recovery code').fill(codes[0]!)
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByRole('alert').filter({ hasText: /code/i })).toBeVisible()
  await expect(page).toHaveURL(/\/login$/)
})
