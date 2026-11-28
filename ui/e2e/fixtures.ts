import { expect, test as base, type Page } from '@playwright/test'
import { readState } from './harness'

/**
 * Every test gets the running server's address, and a page that records console errors, page
 * errors and Content Security Policy violations. A test fails if any occurred.
 */
export interface Problems {
  list: string[]
}

export const test = base.extend<{ problems: Problems }>({
  // eslint-disable-next-line no-empty-pattern -- Playwright fixtures must destructure their inputs
  baseURL: async ({}, use, info) => {
    const s = readState()
    await use(
      info.project.name === 'runtime' ? s.servers.runtime.baseURL : s.servers.static.baseURL,
    )
  },
  problems: [
    async ({ page }, use) => {
      const list: string[] = []
      await page.addInitScript(() => {
        document.addEventListener('securitypolicyviolation', (e) => {
          console.error(`CSP violation: ${e.violatedDirective} blocked ${e.blockedURI}`)
        })
      })
      page.on('console', (m) => {
        if (m.type() === 'error' || m.type() === 'warning') list.push(`${m.type()}: ${m.text()}`)
      })
      page.on('pageerror', (e) => list.push(`pageerror: ${e.message}`))
      page.on('requestfailed', (r) => {
        // A navigation aborts the requests it interrupts; that is not a failure.
        if (r.failure()?.errorText === 'net::ERR_ABORTED') return
        list.push(`requestfailed: ${r.url()} ${r.failure()?.errorText}`)
      })
      await use({ list })
    },
    { auto: true },
  ],
})

test.afterEach(async ({ problems }, info) => {
  if (info.status === 'skipped') return
  expect(problems.list, 'console errors, page errors or CSP violations').toEqual([])
})

export { expect }

export async function login(page: Page, username: string, password: string): Promise<void> {
  await page.goto('/login')
  await page.getByLabel('Username').fill(username)
  await page.getByLabel('Password').fill(password)
  await page.getByRole('button', { name: 'Log in' }).click()
  await page.waitForURL((u) => !u.pathname.startsWith('/login'))
}
