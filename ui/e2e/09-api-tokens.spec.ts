import { request as pwRequest } from '@playwright/test'
import { ADMIN_PASSWORD, ADMIN_USER, readState } from './harness'
import { expect, login, test } from './fixtures'

test.describe.configure({ mode: 'serial' })

// API tokens: created on the account page, shown once, used by a script with nothing but a
// header, revoked in the UI, and listed for administrators. Runs against the server without the
// monitoring runtime: tokens do not need it.

let secret = ''

async function asScript(token: string) {
  return pwRequest.newContext({
    baseURL: readState().servers.static.baseURL,
    extraHTTPHeaders: { Authorization: `Bearer ${token}` },
  })
}

test.describe('API tokens', () => {
  test('create one, see it once, and use it from a script without CSRF or cookies', async ({
    page,
  }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/account')
    const card = page.getByTestId('tokens')
    await expect(card.getByTestId('no-tokens')).toBeVisible()

    await card.getByTestId('token-name').fill('backup check')
    await card.getByLabel('Role').selectOption('viewer')
    await card.getByTestId('token-create').click()
    const created = card.getByTestId('token-created')
    await expect(created).toContainText('Copy it now')
    secret = await created.getByTestId('token-secret').inputValue()
    expect(secret).toMatch(/^pwt_[A-Za-z0-9_-]{43}$/)
    // The example shows how to send it.
    await expect(created).toContainText('Authorization: Bearer')

    // Dismissed, it is gone from the page for good.
    await created.getByTestId('token-saved').click()
    await expect(card.getByTestId('token-created')).toHaveCount(0)
    await expect(page.locator('body')).not.toContainText(secret)
    await page.reload()
    await expect(page.locator('body')).not.toContainText(secret)
    const row = page.getByTestId('token-row').first()
    await expect(row).toContainText('backup check')
    await expect(row).toContainText('viewer')
    await expect(row).toContainText('Active')
    await expect(row).toContainText('never') // last used

    // A script: a header, no cookie, no CSRF header.
    const script = await asScript(secret)
    const tree = await script.get('/api/v1/tree')
    expect(tree.status()).toBe(200)
    expect(tree.headers()['set-cookie']).toBeUndefined()
    // A viewer token cannot change anything, and a token cannot make tokens. The request is
    // well formed, so the refusal is about the role and not about the body.
    const probe = ((await tree.json()) as { probes: { id: string }[] }).probes[0]!
    const denied = await script.post('/api/v1/groups', {
      data: { parent: { type: 'probe', id: probe.id }, name: 'nope' },
    })
    expect(denied.status()).toBe(403)
    const more = await script.post('/api/v1/tokens', { data: { name: 'x', role: 'viewer' } })
    expect(more.status()).toBe(403)
    expect((await more.json()).error.code).toBe('token_not_allowed')
    await script.dispose()

    // The list now shows it was used, from where.
    await page.reload()
    await expect(page.getByTestId('token-row').first()).toContainText('127.0.0.1')
  })

  test('an administrator is offered all three roles', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/account')
    await expect(page.getByTestId('tokens').getByLabel('Role').locator('option')).toHaveCount(3)
  })

  test('an operator is offered no role above their own', async ({ page, browser, baseURL }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    const made = await page.request.post('/api/v1/users', {
      headers: { 'X-Probeward-CSRF': '1' },
      data: { username: 'tokenolga', password: 'a long enough password 42', role: 'operator' },
    })
    expect(made.status()).toBe(201)
    const ctx = await browser.newContext({ baseURL })
    const other = await ctx.newPage()
    await login(other, 'tokenolga', 'a long enough password 42')
    await other.goto('/account')
    const roles = other.getByTestId('tokens').getByLabel('Role').locator('option')
    await expect(roles).toHaveCount(2)
    await expect(roles).not.toContainText(['Administrator: everything'])
    await ctx.close()
  })

  test('administrators see everyone’s tokens and revoke one; it stops at once', async ({
    page,
  }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/settings/users')
    const all = page.getByTestId('all-tokens')
    const row = all.getByTestId('token-row').filter({ hasText: 'backup check' })
    await expect(row).toContainText(ADMIN_USER)
    await row.getByTestId('token-revoke').click()
    const confirm = page.getByRole('dialog')
    await expect(confirm).toContainText('stop working at once')
    await confirm.getByRole('button', { name: 'Revoke token' }).click()
    await expect(row).toContainText('Revoked')
    await expect(row.getByTestId('token-revoke')).toHaveCount(0)

    const script = await asScript(secret)
    const r = await script.get('/api/v1/tree')
    expect(r.status()).toBe(401)
    expect((await r.json()).error.message).toContain('revoked')
    await script.dispose()

    // The audit log names what happened, and never the token.
    await page.goto('/settings/audit')
    const table = page.getByTestId('audit-table')
    await expect(table).toContainText('token.create')
    await expect(table).toContainText('token.revoke')
    await expect(table).not.toContainText(secret)
  })

  test('a user revokes their own token from the account page', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/account')
    const card = page.getByTestId('tokens')
    await card.getByTestId('token-name').fill('short lived')
    await card.getByLabel('Role').selectOption('admin')
    await card.getByTestId('token-create').click()
    const fresh = await card.getByTestId('token-secret').inputValue()
    await card.getByTestId('token-saved').click()
    const script = await asScript(fresh)
    expect((await script.get('/api/v1/audit')).status()).toBe(200)

    const row = card.getByTestId('token-row').filter({ hasText: 'short lived' })
    await row.getByTestId('token-revoke').click()
    await page.getByRole('dialog').getByRole('button', { name: 'Revoke token' }).click()
    await expect(row).toContainText('Revoked')
    expect((await script.get('/api/v1/audit')).status()).toBe(401)
    await script.dispose()
  })

  test('the token pages work in both themes', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    await page.goto('/account')
    const html = page.locator('html')
    for (let i = 0; i < 2; i++) {
      const dark = await html.evaluate((e) => e.classList.contains('dark'))
      await expect(page.getByTestId('token-table')).toBeVisible()
      await page
        .getByRole('button', {
          name: dark ? 'Switch to the light theme' : 'Switch to the dark theme',
        })
        .click()
      await expect(html).toHaveClass(dark ? /^(?!.*\bdark\b)/ : /\bdark\b/)
    }
  })
})
