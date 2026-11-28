import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'

test.describe('theme', () => {
  test.use({ colorScheme: 'dark' })

  test('the switch changes the theme, and the choice survives a reload', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    const html = page.locator('html')
    await expect(html).toHaveClass(/dark/)

    await page.getByTestId('theme-toggle').click()
    await expect(html).not.toHaveClass(/dark/)
    await expect(page.getByTestId('theme-toggle')).toHaveAttribute('data-theme', 'light')
    expect(await page.evaluate(() => localStorage.getItem('probeward.theme'))).toBe('light')
    const lightBackground = await page.evaluate(
      () => getComputedStyle(document.body).backgroundColor,
    )

    await page.reload()
    await expect(html).not.toHaveClass(/dark/)
    expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).toBe(
      lightBackground,
    )

    await page.getByTestId('theme-toggle').click()
    await expect(html).toHaveClass(/dark/)
    await page.reload()
    await expect(html).toHaveClass(/dark/)
    expect(await page.evaluate(() => getComputedStyle(document.body).backgroundColor)).not.toBe(
      lightBackground,
    )
  })

  test('the stored theme is applied before the app loads, so there is no flash', async ({
    page,
    problems,
  }) => {
    // Hold back every script except the tiny theme file: whatever the page looks like now is
    // what a visitor sees before the app has started.
    await page.route('**/assets/*.js', (route) => route.abort('aborted'))
    for (const [stored, dark] of [
      ['light', false],
      ['dark', true],
    ] as const) {
      await page.addInitScript((value) => {
        try {
          localStorage.setItem('probeward.theme', value)
        } catch {
          /* ignore */
        }
      }, stored)
      await page.goto('/login')
      const hasDark = await page.evaluate(() => document.documentElement.classList.contains('dark'))
      expect(hasDark, `stored ${stored}`).toBe(dark)
      expect(await page.evaluate(() => document.documentElement.style.colorScheme)).toBe(stored)
    }
    // Holding the app back on purpose makes the browser complain; that is not a finding.
    problems.list.length = 0
  })

  test('the first visit follows the system setting', async ({ browser, baseURL, problems }) => {
    for (const scheme of ['light', 'dark'] as const) {
      const context = await browser.newContext({ colorScheme: scheme, baseURL })
      const page = await context.newPage()
      await page.route('**/assets/*.js', (route) => route.abort('aborted'))
      await page.goto('/login')
      expect(await page.evaluate(() => document.documentElement.classList.contains('dark'))).toBe(
        scheme === 'dark',
      )
      await context.close()
    }
    problems.list.length = 0
  })

  test('density can be switched and is remembered', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.getByTestId('density-toggle').click()
    await expect(page.locator('html')).toHaveAttribute('data-density', 'compact')
    await page.reload()
    await expect(page.locator('html')).toHaveAttribute('data-density', 'compact')
    await page.getByTestId('density-toggle').click()
    await expect(page.locator('html')).not.toHaveAttribute('data-density', 'compact')
  })
})
