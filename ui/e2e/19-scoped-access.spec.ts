import { ADMIN_PASSWORD, ADMIN_USER } from './harness'
import { expect, login, test } from './fixtures'
import { CSRF, NAMES, sensorNamed, treeOf } from './runtime'

// Roles on part of the tree: an administrator gives a user operator on one group, the Access
// panel explains it where it is given and where it is inherited, and the user sees and changes
// that branch and nothing else. Builds on 10-onboarding; removes its branch at the end so the
// screenshots after it show the tree they always did.
test.describe.configure({ mode: 'serial' })

const BRANCH = 'Branch office'
const HOST = 'branch-router'
const USER = 'bruno'

test.describe('roles on part of the tree', () => {
  let groupId = ''
  let deviceId = ''

  test('an administrator gives a user operator on one group and the Access panel says why', async ({
    page,
  }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    const probe = (await treeOf(page.request)).probes[0]!
    const g = await page.request.post('/api/v1/groups', {
      headers: CSRF,
      data: { parent: { type: 'probe', id: probe.id }, name: BRANCH },
    })
    expect(g.ok()).toBe(true)
    groupId = ((await g.json()) as { id: string }).id
    const d = await page.request.post('/api/v1/devices', {
      headers: CSRF,
      data: { parent: { type: 'group', id: groupId }, name: HOST, address: '192.0.2.10' },
    })
    expect(d.ok()).toBe(true)
    deviceId = ((await d.json()) as { id: string }).id

    // A user with no global role: grants alone decide what they see.
    await page.goto('/settings/users')
    await page.getByRole('button', { name: 'Add user' }).click()
    await page.getByLabel('Username').fill(USER)
    await page.getByLabel('Display name').fill('Bruno Branch')
    await page.getByLabel(/^Initial password/).fill(NAMES.password)
    await page.getByLabel('Role', { exact: true }).selectOption('none')
    await page.getByRole('button', { name: 'Create user' }).click()
    await expect(page.getByText(`Created user ${USER}.`)).toBeVisible()

    await page.goto(`/groups/${groupId}`)
    const panel = page.getByTestId('access-panel')
    await panel.getByTestId('add-grant').click()
    await panel.getByTestId('grant-user').selectOption({ label: `Bruno Branch (${USER})` })
    await panel.getByTestId('grant-role').selectOption('operator')
    await panel.getByRole('button', { name: 'Give access' }).click()
    await expect(page.getByText(`Gave operator on ${BRANCH}.`)).toBeVisible()
    const here = panel.getByTestId(`access-${USER}`)
    await expect(here.getByTestId('access-role')).toHaveText('Operator')
    await expect(here).toContainText('granted here')

    // On the device below, the same grant is inherited, and the explanation names its source.
    await page.goto(`/devices/${deviceId}`)
    const below = page.getByTestId('access-panel').getByTestId(`access-${USER}`)
    await expect(below).toContainText(`inherited from ${BRANCH}`)
    await below.getByTestId('explain-access').click()
    const why = below.getByTestId('access-explanation')
    await expect(why).toContainText('Operator on')
    await expect(why).toContainText('inherited by this node')
    await expect(why).toContainText('Given by an administrator.')
    await expect(why).toContainText('change configuration')
    await expect(why.getByRole('link', { name: BRANCH })).toHaveAttribute(
      'href',
      `/groups/${groupId}`,
    )
  })

  test('the restricted operator sees and changes the branch, and nothing else', async ({
    page,
  }) => {
    await login(page, USER, NAMES.password)
    await page.goto('/tree?view=list')
    await expect(page.getByRole('treeitem', { name: BRANCH })).toBeVisible()
    await expect(page.getByRole('treeitem', { name: NAMES.group, exact: true })).toHaveCount(0)
    const tree = await treeOf(page.request)
    expect(tree.groups.map((g) => g.name)).toEqual([BRANCH])
    expect(tree.devices.map((d) => d.name)).toEqual([HOST])

    // Operator in the branch: the controls and the configuration are offered.
    await page.goto(`/devices/${deviceId}`)
    await page.getByRole('button', { name: `Actions for ${HOST}` }).click()
    await expect(page.getByTestId('action-add_sensor')).toBeVisible()
    await expect(page.getByTestId('action-edit')).toBeVisible()
    await page.keyboard.press('Escape')
    // Operator is not admin: deciding who has access stays with the administrator.
    await expect(page.getByTestId('access-panel')).toHaveCount(0)

    // Global administration is out of reach, in the menu and by address.
    await expect(page.getByRole('link', { name: 'Settings', exact: true })).toHaveCount(0)
    await page.goto('/settings/users')
    await expect(page).toHaveURL(/\/tree(\?view=\w+)?$/)
  })

  test('an address outside the branch is not found, in the UI and at the API', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    const outside = await sensorNamed(page.request, NAMES.http)
    await page.context().clearCookies()

    await login(page, USER, NAMES.password)
    await page.goto(`/sensors/${outside.id}`)
    await expect(page.getByText('Sensor not found')).toBeVisible()
    // Not "forbidden": the answer does not tell that the sensor exists.
    const r = await page.request.get(`/api/v1/sensors/${outside.id}`)
    expect(r.status()).toBe(404)
    const scan = await page.request.post(`/api/v1/sensors/${outside.id}/scan-now`, {
      headers: CSRF,
    })
    expect(scan.status()).toBe(404)
  })

  test('the branch is removed again', async ({ page }) => {
    await login(page, ADMIN_USER, ADMIN_PASSWORD)
    const g = (await treeOf(page.request)).groups.find((x) => x.id === groupId)!
    const r = await page.request.delete(`/api/v1/nodes/group/${groupId}?version=${g.version}`, {
      headers: CSRF,
    })
    expect(r.ok()).toBe(true)
  })
})
