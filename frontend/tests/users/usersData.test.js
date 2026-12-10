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
import { afterEach, vi } from 'vitest'
import { bindArea, users } from '../../src/data'
import * as backend from '../../src/data/sources/backend'
import { writeControls } from '../../src/data/sources/mock/controls'
import { NO_DATABASE, NO_RIGHT, PROVIDER_DOWN, READ_ONLY } from '../../src/data/sources/mock/usersArea'
import { resetMock, signInMock } from '../helpers'

/** The mock as a tenant superuser, signed in. */
function asSuperuser(controls = {}) {
  resetMock({ controls: { authEnabled: true, ...controls } })
  signInMock()
}

const byName = async (username) => (await users.listUsers({ search: username })).users.find((u) => u.username === username)
const sets = (user) => Object.fromEntries(user.roleSets.map((s) => [s.set, s.status]))

describe('mock users: who may', () => {
  test('a tenant superuser lists the users, the role sets and the paging', async () => {
    asSuperuser()
    const answer = await users.listUsers()
    expect(answer).toMatchObject({ configured: true, total: 30, more: true, first: 0, max: 25 })
    expect(answer.users).toHaveLength(25)
    expect(answer.roleSets.map((s) => s.name)).toEqual(['Factory-Admin', 'Factory-Reader', 'KMS deployer'])
    expect(answer.roleSets[2].roles).toEqual([{ role: 'kms-admin', client: null, label: 'realm role kms-admin' }])
    const next = await users.listUsers({ first: 25 })
    expect(next).toMatchObject({ more: false, first: 25 })
    expect(next.users).toHaveLength(5)
    expect((await users.listUsers({ max: 500 })).max).toBe(100)
  })

  test('search covers username, names and e-mail', async () => {
    asSuperuser()
    expect((await users.listUsers({ search: 'smith' })).users.map((u) => u.username)).toEqual(['john.smith', 'mary.smith'])
    expect((await users.listUsers({ search: 'Ines' })).users.map((u) => u.username)).toEqual(['installer'])
    expect((await users.listUsers({ search: 'lena.weber@example' })).total).toBe(1)
  })

  test('without Tenant-Admin every operation is refused as unauthorized, naming the role, and the refusal is recorded', async () => {
    asSuperuser({ users: { notTenantAdmin: true } })
    await expect(users.listUsers()).rejects.toMatchObject({ kind: 'unauthorized', message: NO_RIGHT })
    await expect(users.createUser({ username: 'x' })).rejects.toMatchObject({ kind: 'unauthorized', message: NO_RIGHT })
    await expect(users.listUserActions()).rejects.toMatchObject({ kind: 'unauthorized' })
    writeControls({ users: {} })
    const { actions } = await users.listUserActions()
    expect(actions[0]).toMatchObject({ action: 'create', outcome: 'refused', message: NO_RIGHT, operatorUsername: 'operator' })
  })

  test('without a session it is unauthorized', async () => {
    resetMock({ controls: { authEnabled: true } })
    await expect(users.listUsers()).rejects.toMatchObject({ kind: 'unauthorized' })
    await expect(users.disableUser('u-john.smith')).rejects.toMatchObject({ kind: 'unauthorized' })
    await expect(users.listUserActions()).rejects.toMatchObject({ kind: 'unauthorized' })
  })

  test('not configured: the list says why and every change is a conflict', async () => {
    asSuperuser({ users: { notConfigured: true } })
    expect(await users.listUsers()).toMatchObject({ configured: false, reason: 'the user management client is not set up.', users: [] })
    await expect(users.disableUser('u-john.smith')).rejects.toMatchObject({ kind: 'conflict' })
  })

  test('sign-in off: not configured, and the session does not name a superuser', async () => {
    resetMock({ controls: { authEnabled: false } })
    expect(await users.listUsers()).toMatchObject({ configured: false, reason: 'sign-in is off.' })
    await expect(users.createUser({})).rejects.toMatchObject({ kind: 'conflict' })
    const { areas } = await import('../../src/data')
    expect(await areas.session.getSession()).toMatchObject({ mayManageUsers: false, manageUsersRole: 'realm role Tenant-Admin' })
  })
})

describe('mock users: role sets', () => {
  test('held, partial with the missing roles, and none', async () => {
    asSuperuser()
    const mary = await byName('mary.smith')
    expect(mary.roleSets[0]).toEqual({ set: 'factory-admin', status: 'partial', missing: ['Factory-Admin on fuseki'] })
    expect(sets(await byName('john.smith'))).toEqual({ 'factory-admin': 'none', 'factory-reader': 'held', 'kms-deployer': 'none' })
  })

  test('a change sets exactly the chosen sets and keeps roles outside them', async () => {
    asSuperuser()
    const promoted = await users.setUserRoles('u-john.smith', ['factory-admin', 'kms-deployer'])
    expect(sets(promoted)).toEqual({ 'factory-admin': 'held', 'factory-reader': 'none', 'kms-deployer': 'held' })
    // Factory-Writer stays: Factory-Reader added, the partial Factory-Admin removed, the other role kept.
    const mary = await users.setUserRoles('u-mary.smith', ['factory-reader'])
    expect(sets(mary)).toEqual({ 'factory-admin': 'none', 'factory-reader': 'held', 'kms-deployer': 'none' })
    expect(sets(await users.setUserRoles('u-mary.smith', []))).toEqual({ 'factory-admin': 'none', 'factory-reader': 'none', 'kms-deployer': 'none' })
    expect((await byName('mary.smith')).enabled).toBe(true)
    const { actions } = await users.listUserActions()
    expect(actions[2]).toMatchObject({ action: 'roles', targetUsername: 'john.smith', setsBefore: ['factory-reader'], setsAfter: ['factory-admin', 'kms-deployer'], outcome: 'succeeded' })
  })

  test.each(['Factory-Writer', 'Tenant-Admin', 'realm-admin', 'scorpio/Factory-Admin'])('%s is refused as invalid, and nothing changes', async (name) => {
    asSuperuser()
    await expect(users.setUserRoles('u-john.smith', [name])).rejects.toMatchObject({ kind: 'invalid', message: `Unknown role set: ${name}.` })
    await expect(users.createUser({ username: 'x', firstName: 'X', lastName: 'Y', email: 'x@example.org', roleSets: [name] })).rejects.toMatchObject({ kind: 'invalid' })
    expect(sets(await byName('john.smith'))['factory-reader']).toBe('held')
    expect((await users.listUserActions()).actions[0]).toMatchObject({ outcome: 'refused' })
  })
})

describe('mock users: lifecycle', () => {
  test('create: enabled, with a password change pending, the sets, and a temporary password only in the answer', async () => {
    asSuperuser()
    const { user, temporaryPassword } = await users.createUser({ username: 'Anna', firstName: 'Anna', lastName: 'Berg', email: 'anna@example.org', roleSets: ['factory-reader'] })
    expect(temporaryPassword).toMatch(/^[A-Za-z0-9]{20}$/)
    expect(user).toMatchObject({ username: 'anna', enabled: true, passwordChangePending: true })
    expect(sets(user)['factory-reader']).toBe('held')
    expect((await byName('anna')).id).toBe(user.id)
    const record = await users.listUserActions()
    expect(record.actions[0]).toMatchObject({ action: 'create', targetId: user.id, targetUsername: 'Anna', setsAfter: ['factory-reader'], outcome: 'succeeded' })
    expect(JSON.stringify(record)).not.toContain(temporaryPassword)
    expect(JSON.stringify(await users.listUsers())).not.toContain(temporaryPassword)
  })

  test.each([
    ['username', 'The username is required.'], ['firstName', 'The first name is required.'],
    ['lastName', 'The last name is required.'], ['email', 'The e-mail is required.'],
  ])('create without the %s is invalid, naming it', async (field, message) => {
    asSuperuser()
    const input = { username: 'anna', firstName: 'Anna', lastName: 'Berg', email: 'anna@example.org', [field]: ' ' }
    await expect(users.createUser(input)).rejects.toMatchObject({ kind: 'invalid', message })
  })

  test('create: an invalid e-mail, a taken username or e-mail', async () => {
    asSuperuser()
    const base = { username: 'anna', firstName: 'Anna', lastName: 'Berg', email: 'anna@example.org' }
    await expect(users.createUser({ ...base, email: 'anna' })).rejects.toMatchObject({ kind: 'invalid', message: 'The e-mail is not a valid address.' })
    await expect(users.createUser({ ...base, username: 'john.smith' })).rejects.toMatchObject({ kind: 'conflict', message: 'The username or e-mail is taken.' })
    await expect(users.createUser({ ...base, email: 'JOHN.SMITH@example.org' })).rejects.toMatchObject({ kind: 'conflict' })
  })

  test('disable keeps the role sets, enable again, reset hands over a new password', async () => {
    asSuperuser()
    const disabled = await users.disableUser('u-john.smith')
    expect(disabled.enabled).toBe(false)
    expect(sets(disabled)['factory-reader']).toBe('held')
    expect((await users.enableUser('u-john.smith')).enabled).toBe(true)
    const { temporaryPassword } = await users.resetUserPassword('u-john.smith')
    expect(temporaryPassword).toHaveLength(20)
    expect((await byName('john.smith')).passwordChangePending).toBe(true)
    expect((await users.listUserActions()).actions.map((a) => a.action)).toEqual(['reset_password', 'enable', 'disable'])
  })

  test('delete only with the username confirmed', async () => {
    asSuperuser()
    await expect(users.deleteUser('u-john.smith', { confirm: 'mary.smith' })).rejects.toMatchObject({ kind: 'invalid' })
    await expect(users.deleteUser('u-john.smith')).rejects.toMatchObject({ kind: 'invalid' })
    expect(await byName('john.smith')).toBeDefined()
    await users.deleteUser('u-john.smith', { confirm: 'john.smith' })
    expect(await byName('john.smith')).toBeUndefined()
    await expect(users.disableUser('u-john.smith')).rejects.toMatchObject({ kind: 'not_found' })
  })

  test.each([
    ['disable oneself', () => users.disableUser('u-operator')],
    ['change another superuser', () => users.setUserRoles('u-installer', [])],
    ['reset a superuser', () => users.resetUserPassword('u-installer')],
    ['delete a superuser', () => users.deleteUser('u-installer', { confirm: 'installer' })],
  ])('tenant superusers are read-only: %s', async (_name, call) => {
    asSuperuser()
    await expect(call()).rejects.toMatchObject({ kind: 'conflict', message: READ_ONLY })
    expect((await users.listUserActions()).actions[0]).toMatchObject({ outcome: 'refused', message: READ_ONLY })
  })

  test('identity provider down: refused as unavailable, nothing changed, recorded as failed', async () => {
    asSuperuser()
    writeControls({ users: { providerDown: true } })
    await expect(users.setUserRoles('u-john.smith', ['factory-admin'])).rejects.toMatchObject({ kind: 'unavailable', message: PROVIDER_DOWN })
    await expect(users.deleteUser('u-john.smith', { confirm: 'john.smith' })).rejects.toMatchObject({ kind: 'unavailable' })
    await expect(users.createUser({ username: 'anna', firstName: 'A', lastName: 'B', email: 'a@example.org' })).rejects.toMatchObject({ kind: 'unavailable' })
    await expect(users.listUsers()).rejects.toMatchObject({ kind: 'unavailable' })
    expect((await users.listUserActions()).actions[0]).toMatchObject({ outcome: 'failed', message: PROVIDER_DOWN })
    writeControls({ users: {} })
    expect(sets(await byName('john.smith'))['factory-reader']).toBe('held')
  })

  test('without a memory database the record says why', async () => {
    asSuperuser({ users: { noRecord: true } })
    expect(await users.listUserActions()).toEqual({ actions: [], detail: NO_DATABASE })
  })

  test('the record keeps the latest 50, newest first', async () => {
    asSuperuser()
    for (let i = 0; i < 26; i++) {
      await users.disableUser('u-john.smith')
      await users.enableUser('u-john.smith')
    }
    const { actions } = await users.listUserActions()
    expect(actions).toHaveLength(50)
    expect(actions[0].action).toBe('enable')
    expect(actions.map((a) => a.at)).toEqual([...actions.map((a) => a.at)].sort().reverse())
  })
})

describe('backend users source', () => {
  afterEach(() => vi.unstubAllGlobals())

  function fake(answer = {}, status = 200) {
    const calls = []
    vi.stubGlobal('fetch', vi.fn(async (url, init) => {
      calls.push({ url, method: init.method, headers: init.headers, body: init.body && JSON.parse(init.body) })
      return new Response(status === 204 ? null : JSON.stringify(answer), { status })
    }))
    return calls
  }
  const area = bindArea('users', backend.users)

  test('list: search and paging as query parameters, the answer in interface terms', async () => {
    const calls = fake({ configured: true, reason: null, role_sets: [{ id: 'kms-deployer', name: 'KMS deployer', roles: [{ role: 'kms-admin', client: null }] }], users: [{ id: '1', username: 'a', first_name: 'A', last_name: 'B', email: 'a@x', enabled: false, password_change_pending: true, tenant_admin: true, role_sets: [{ set: 'kms-deployer', status: 'held' }] }], total: 1, more: false, first: 0, max: 25 })
    const answer = await area.listUsers({ search: 'smith', first: 25, max: 25 })
    expect(calls[0]).toMatchObject({ url: '/api/users?search=smith&first=25&max=25', method: 'GET' })
    expect(answer.users[0]).toEqual({
      id: '1', username: 'a', firstName: 'A', lastName: 'B', email: 'a@x', enabled: false, passwordChangePending: true, tenantAdmin: true,
      roleSets: [{ set: 'kms-deployer', status: 'held', missing: [] }],
    })
  })

  test('role sets keyed by set, with `state` and missing roles as they read or as roles', async () => {
    fake({ configured: true, roleSets: [{ id: 'factory-admin', name: 'Factory-Admin', roles: [{ client: 'fuseki', role: 'Factory-Admin' }] }], users: [{
      id: '1', username: 'm', roleSets: { 'factory-admin': { state: 'partial', missing: ['Factory-Admin on fuseki'] }, 'kms-deployer': { state: 'partial', missing: [{ role: 'kms-admin', client: null }] } },
    }] })
    const answer = await area.listUsers()
    expect(answer.roleSets[0].roles).toEqual([{ role: 'Factory-Admin', client: 'fuseki', label: 'Factory-Admin on fuseki' }])
    expect(answer.users[0].roleSets).toEqual([
      { set: 'factory-admin', status: 'partial', missing: ['Factory-Admin on fuseki'] },
      { set: 'kms-deployer', status: 'partial', missing: ['realm role kms-admin'] },
    ])
  })

  test('a sparse answer still has the interface shape', async () => {
    fake({ configured: false })
    expect(await area.listUsers()).toEqual({ configured: false, reason: null, roleSets: [], users: [], total: 0, more: false, first: 0, max: 0 })
    fake({ actions: [{ at: '2026-12-10T10:00:00Z', action: 'delete', outcome: 'failed' }] })
    expect((await area.listUserActions()).actions[0]).toMatchObject({ operatorUsername: null, targetUsername: null, setsBefore: null, message: null })
  })

  test('changes send the request header and the backend names', async () => {
    const calls = fake({ user: { id: '9', username: 'anna', role_sets: [] }, temporary_password: 'secret-once' })
    const created = await area.createUser({ username: 'anna', firstName: 'Anna', lastName: 'Berg', email: 'anna@example.org', roleSets: ['factory-reader'] })
    expect(created.temporaryPassword).toBe('secret-once')
    expect(calls[0]).toMatchObject({ url: '/api/users', method: 'POST', body: { username: 'anna', firstName: 'Anna', lastName: 'Berg', email: 'anna@example.org', roleSets: ['factory-reader'] } })
    expect(calls[0].headers['X-XANA-Request']).toBe('1')

    const more = fake({ id: 'a/b', username: 'x', role_sets: [] })
    await area.setUserRoles('a/b', ['kms-deployer'])
    await area.disableUser('a/b')
    await area.enableUser('a/b')
    expect(more.map((c) => [c.method, c.url, c.body])).toEqual([
      ['PUT', '/api/users/a%2Fb/roles', { roleSets: ['kms-deployer'] }],
      ['POST', '/api/users/a%2Fb/disable', undefined],
      ['POST', '/api/users/a%2Fb/enable', undefined],
    ])
    const reset = fake({ temporary_password: 'again' })
    expect(await area.resetUserPassword('7')).toEqual({ temporaryPassword: 'again' })
    expect(reset[0]).toMatchObject({ method: 'POST', url: '/api/users/7/reset-password' })
    const removed = fake(null, 204)
    expect(await area.deleteUser('7', { confirm: 'anna' })).toBeUndefined()
    expect(removed[0]).toMatchObject({ method: 'DELETE', url: '/api/users/7', body: { confirm: 'anna' } })
  })

  test('a refusal keeps the backend kind and message', async () => {
    fake({ error: { kind: 'conflict', message: 'The username or e-mail is taken.' } }, 409)
    await expect(area.createUser({ username: 'anna' })).rejects.toMatchObject({ area: 'users', kind: 'conflict', message: 'The username or e-mail is taken.' })
  })
})
