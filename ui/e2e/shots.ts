/** Helpers for the specs that photograph the product (90 and 91). */
import type { Page } from '@playwright/test'
import { expect } from './fixtures'

/** Switches the interface theme the way the theme toggle stores it. */
export async function setTheme(page: Page, theme: 'dark' | 'light') {
  await page.evaluate((t) => localStorage.setItem('probeward.theme', t), theme)
  await page.reload()
  await expect(page.locator('html')).toHaveClass(theme === 'dark' ? /dark/ : /^((?!dark).)*$/)
}

/** A picture of the viewport; charts and transitions finish first, so it does not catch them half drawn. */
export async function shoot(page: Page, path: string) {
  await page.evaluate(() => document.fonts.ready)
  await page.screenshot({ path, animations: 'disabled' })
}
