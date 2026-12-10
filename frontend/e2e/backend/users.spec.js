//
// Copyright (c) 2026 IndustryFusion Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//   http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//

// User management against the real Keycloak of the local environment's `auth` profile, with the user management
// client (backend/README.md): the tenant superuser `tenant-admin` creates a user, who sets their own password on
// Keycloak's account page, as XANA's sign-in screen tells them, and signs in to XANA with it; then the superuser
// changes, disables, enables, resets and deletes that user. Runs only when asked: XANA_E2E_SIGNIN=1, with the backend
// started with KEYCLOAK_USER_ADMIN_CLIENT_ID and KEYCLOAK_ACCOUNT_URL set to the account page as this browser reaches
// it. XANA_E2E_KEYCLOAK_URL is Keycloak as this machine reaches it (default http://localhost:8081), used to read the
// user's token directly. No password of the test user is written anywhere: each one lives in this run only.
import { expect, test } from '@playwright/test'

test.skip(!process.env.XANA_E2E_SIGNIN, 'Set XANA_E2E_SIGNIN=1 with a backend that has sign-in and user management on')
test.describe.configure({ mode: 'serial' })

const KEYCLOAK = (process.env.XANA_E2E_KEYCLOAK_URL || 'http://localhost:8081').replace(/\/$/, '')
const ACCOUNT_PAGE = `${KEYCLOAK}/realms/iff/account`
const HEADER = { 'X-XANA-Request': '1' }
const SUPERUSER = { username: 'tenant-admin', password: 'tenant-admin' }
const FACTORY_ADMIN = { username: 'operator', password: 'operator' }
const PENDING = "Your account is not fully set up: set your own password on the identity provider's account page first, then sign in here with it."
const WRONG = 'The username or password is not correct.'
const tag = Date.now().toString(36)
const NEW_USER = { username: `e2e-${tag}`, firstName: 'Anna', lastName: 'Berg', email: `e2e-${tag}@example.org` }
// Passwords of this run only, never printed.
const ownPassword = (n) => `Own-${tag}-${n}-${Math.random().toString(36).slice(2)}`

async function browserFor(browser, baseURL) {
  const context = await browser.newContext({ baseURL })
  return { context, page: await context.newPage() }
}

async function fillSignIn(page, who) {
  await page.getByLabel('Username').fill(who.username)
  await page.getByLabel('Password').fill(who.password)
  await page.getByRole('button', { name: 'Sign in' }).click()
}

async function signIn(page, who, path = '/system') {
  await page.goto(path)
  await fillSignIn(page, who)
  await expect(page.getByRole('button', { name: /account and factory details/ })).toBeVisible()
}

/** XANA's answer to a sign-in through its API, from a request context of its own. */
async function connect(playwright, baseURL, who) {
  const api = await playwright.request.newContext({ baseURL })
  try {
    const answer = await api.post('/api/auth/connect', { headers: HEADER, data: who })
    return { status: answer.status(), body: await answer.json() }
  } finally {
    await api.dispose()
  }
}

/** The claims of a token Keycloak gives the user directly, as the platform's services read them. */
async function claimsOf(playwright, who) {
  const api = await playwright.request.newContext()
  try {
    const answer = await api.post(`${KEYCLOAK}/realms/iff/protocol/openid-connect/token`, {
      form: { grant_type: 'password', client_id: 'scorpio', username: who.username, password: who.password },
    })
    expect(answer.status()).toBe(200)
    const token = (await answer.json()).access_token
    return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString())
  } finally {
    await api.dispose()
  }
}

/** On Keycloak's account page, opened from `link` in a new tab: signs in with the temporary password and sets `password`. */
async function setPasswordOnAccountPage(page, link, who, password) {
  const [tab] = await Promise.all([page.context().waitForEvent('page'), link.click()])
  await tab.waitForLoadState()
  await tab.locator('#username').fill(who.username)
  await tab.locator('#password').fill(who.password)
  await tab.locator('#kc-login').click()
  // Keycloak runs the required action: a new password, twice.
  await tab.locator('#password-new').fill(password)
  await tab.locator('#password-confirm').fill(password)
  await tab.locator('input[type="submit"], button[type="submit"]').first().click()
  await expect(tab).toHaveURL(/\/realms\/iff\/account/)
  await expect(tab.locator('#password-new')).toHaveCount(0)
  await tab.close()
}

const usersTable = (page) => page.getByRole('table', { name: 'Users with their state and role sets' })
const row = (page, username) => usersTable(page).getByRole('row', { name: new RegExp(`^${username}\\b`) })

test('a new user sets their own password on the account page, and the superuser manages them', async ({ browser, playwright }, info) => {
  test.setTimeout(180_000)
  const baseURL = info.project.use.baseURL
  const admin = await browserFor(browser, baseURL)
  const newcomer = await browserFor(browser, baseURL)
  let created = false
  try {
    // The superuser creates a Factory-Reader; the dialog hands over the temporary password and links to the page.
    await signIn(admin.page, SUPERUSER, '/users')
    await admin.page.getByRole('button', { name: 'New user…' }).click()
    const form = admin.page.getByRole('dialog', { name: 'New user' })
    await form.getByLabel(/^Username/).fill(NEW_USER.username)
    await form.getByLabel(/^First name/).fill(NEW_USER.firstName)
    await form.getByLabel(/^Last name/).fill(NEW_USER.lastName)
    await form.getByLabel(/^E-mail/).fill(NEW_USER.email)
    await form.getByRole('checkbox', { name: /^Factory-Reader/ }).check()
    await form.getByRole('button', { name: 'Create user' }).click()
    const done = admin.page.getByRole('dialog', { name: 'User created' })
    const temporary = (await done.getByTestId('temporary-password').textContent()).trim()
    created = true
    expect(temporary).toMatch(/^[A-Za-z0-9]{20}$/)
    await expect(done.getByText(`${NEW_USER.username} first sets their own password on`)).toBeVisible()
    await expect(done.getByRole('link', { name: "the identity provider's account page" })).toHaveAttribute('href', ACCOUNT_PAGE)
    await done.getByRole('button', { name: 'Close', exact: true }).click()
    await expect(row(admin.page, NEW_USER.username)).toContainText('Password change pending')

    // The new user's sign-in to XANA with the temporary password: set your own first, with the link. A wrong
    // password is only wrong.
    await newcomer.page.goto('/system')
    await fillSignIn(newcomer.page, { username: NEW_USER.username, password: 'not-the-password' })
    await expect(newcomer.page.getByRole('alert')).toHaveText('Username or password is not correct.')
    await expect(newcomer.page.getByRole('link', { name: /Set your password/ })).toHaveCount(0)
    await fillSignIn(newcomer.page, { username: NEW_USER.username, password: temporary })
    const alert = newcomer.page.getByRole('alert')
    await expect(alert).toContainText(PENDING)
    const link = alert.getByRole('link', { name: /Set your password/ })
    await expect(link).toHaveAttribute('href', ACCOUNT_PAGE)
    const refused = await connect(playwright, baseURL, { username: NEW_USER.username, password: temporary })
    expect(refused).toEqual({
      status: 401,
      body: { error: { kind: 'unauthorized', message: PENDING, details: { reason: 'password_change_pending', account_url: ACCOUNT_PAGE } } },
    })

    // The link: Keycloak asks for a new password; with it, the new user signs in to XANA on the same screen.
    const own = { username: NEW_USER.username, password: ownPassword(1) }
    await setPasswordOnAccountPage(newcomer.page, link, { username: NEW_USER.username, password: temporary }, own.password)
    await newcomer.page.getByLabel('Password').fill(own.password)
    await newcomer.page.getByRole('button', { name: 'Sign in' }).click()
    await expect(newcomer.page.getByRole('button', { name: /account and factory details/ })).toBeVisible()
    expect(await (await newcomer.context.request.get('/api/auth/status')).json()).toMatchObject({
      valid: true, user: { username: NEW_USER.username }, may_read_data: true, may_write_data: false, may_manage_users: false,
    })
    // Its token carries Factory-Reader on the platform's client and on the knowledge base's.
    let claims = await claimsOf(playwright, own)
    expect(claims.resource_access?.scorpio?.roles).toContain('Factory-Reader')
    expect(claims.resource_access?.fuseki?.roles).toContain('Factory-Reader')
    expect(claims.realm_access?.roles ?? []).not.toContain('kms-admin')

    // KMS deployer, too.
    await row(admin.page, NEW_USER.username).getByRole('button', { name: `Roles… (${NEW_USER.username})` }).click()
    const roles = admin.page.getByRole('dialog', { name: `Role sets of ${NEW_USER.username}` })
    await roles.getByRole('checkbox', { name: /^KMS deployer/ }).check()
    await roles.getByRole('button', { name: 'Save role sets' }).click()
    await expect(roles).toHaveCount(0)
    await expect(row(admin.page, NEW_USER.username).getByRole('listitem')).toHaveText(['Factory-Reader', 'KMS deployer'])
    claims = await claimsOf(playwright, own)
    expect(claims.realm_access?.roles).toContain('kms-admin')
    expect(claims.resource_access?.scorpio?.roles).toContain('Factory-Reader')

    // Disabled: the sign-in is refused like a wrong password; enabled again: it works.
    await row(admin.page, NEW_USER.username).getByRole('button', { name: `Disable (${NEW_USER.username})` }).click()
    await expect(row(admin.page, NEW_USER.username)).toContainText('Disabled')
    expect(await connect(playwright, baseURL, own)).toEqual({ status: 401, body: { error: { kind: 'unauthorized', message: WRONG } } })
    await row(admin.page, NEW_USER.username).getByRole('button', { name: `Enable (${NEW_USER.username})` }).click()
    await expect(row(admin.page, NEW_USER.username)).toContainText('Enabled')
    expect((await connect(playwright, baseURL, own)).status).toBe(200)

    // Reset: the old password is refused, the new temporary one points to the page, and the one set there works.
    await row(admin.page, NEW_USER.username).getByRole('button', { name: `Reset password… (${NEW_USER.username})` }).click()
    await admin.page.getByRole('dialog', { name: `Reset the password of ${NEW_USER.username}?` }).getByRole('button', { name: 'Reset password' }).click()
    const reset = admin.page.getByRole('dialog', { name: 'Password reset' })
    const again = (await reset.getByTestId('temporary-password').textContent()).trim()
    await expect(reset.getByRole('link', { name: "the identity provider's account page" })).toHaveAttribute('href', ACCOUNT_PAGE)
    await reset.getByRole('button', { name: 'Close', exact: true }).click()
    expect(await connect(playwright, baseURL, own)).toEqual({ status: 401, body: { error: { kind: 'unauthorized', message: WRONG } } })
    const fresh = await browserFor(browser, baseURL)
    try {
      await fresh.page.goto('/system')
      await fillSignIn(fresh.page, { username: NEW_USER.username, password: again })
      const resetLink = fresh.page.getByRole('alert').getByRole('link', { name: /Set your password/ })
      await expect(resetLink).toHaveAttribute('href', ACCOUNT_PAGE)
      const newer = { username: NEW_USER.username, password: ownPassword(2) }
      await setPasswordOnAccountPage(fresh.page, resetLink, { username: NEW_USER.username, password: again }, newer.password)
      await fresh.page.getByLabel('Password').fill(newer.password)
      await fresh.page.getByRole('button', { name: 'Sign in' }).click()
      await expect(fresh.page.getByRole('button', { name: /account and factory details/ })).toBeVisible()
    } finally {
      await fresh.context.close()
    }

    // Deleted after typing the username.
    await row(admin.page, NEW_USER.username).getByRole('button', { name: `Delete… (${NEW_USER.username})` }).click()
    const remove = admin.page.getByRole('dialog', { name: `Delete ${NEW_USER.username}?` })
    await remove.getByLabel(`Type the username ${NEW_USER.username} to confirm`).fill(NEW_USER.username)
    await remove.getByRole('button', { name: 'Delete' }).click()
    await expect(row(admin.page, NEW_USER.username)).toHaveCount(0)
    created = false
    expect((await connect(playwright, baseURL, own)).status).toBe(401)
  } finally {
    if (created) {
      // Leave no test user behind: delete it through the API as the superuser.
      const list = await (await admin.context.request.get(`/api/users?search=${NEW_USER.username}`)).json()
      for (const user of list.users ?? []) {
        if (user.username === NEW_USER.username) {
          await admin.context.request.delete(`/api/users/${user.id}`, { headers: HEADER, data: { confirm: user.username } })
        }
      }
    }
    await admin.context.close()
    await newcomer.context.close()
  }
})

test('a Factory-Admin without Tenant-Admin sees no Users entry and is refused by /api/users', async ({ page }) => {
  await signIn(page, FACTORY_ADMIN)
  await expect(page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name: 'Users' })).toHaveCount(0)
  for (const [method, path] of [['GET', '/api/users'], ['GET', '/api/users/actions'], ['POST', '/api/users']]) {
    const answer = await page.context().request.fetch(path, { method, headers: HEADER, data: method === 'POST' ? { ...NEW_USER, roleSets: [] } : undefined })
    // Signed in, but without the role: 403; 401 means no session.
    expect(answer.status(), `${method} ${path}`).toBe(403)
    expect((await answer.json()).error).toMatchObject({ kind: 'unauthorized', message: 'Only an operator with the realm role Tenant-Admin can manage users.' })
  }
  // The refusal doesn't end the session.
  expect((await page.context().request.get('/api/auth/status')).status()).toBe(200)
  await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible()
})
