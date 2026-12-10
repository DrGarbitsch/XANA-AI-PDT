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

/**
 * Mock implementation of the `users` area, as the backend manages the realm's users for a tenant superuser: the
 * three role sets, users with their roles, a temporary password handed over once, and the record of every change
 * and refusal. The development controls (`users`) take the caller's Tenant-Admin away, turn user management off,
 * make the identity provider unreachable, or leave the record without a memory database.
 */
import { DataError } from '../../errors'
import { USERS_PAGE_SIZE } from '../../interface'
import { applyControls, currentControls } from './controls'

export const TENANT_ADMIN_ROLE = 'Tenant-Admin'
export const NO_RIGHT = `Only an operator with the realm role ${TENANT_ADMIN_ROLE} can manage users.`
export const NOT_SET_UP = 'the user management client is not set up.'
export const SIGN_IN_OFF = 'sign-in is off.'
export const READ_ONLY = 'Tenant superusers are managed by the installer.'
export const PROVIDER_DOWN = 'The identity provider could not be reached.'
export const NO_DATABASE = 'User management is only written to the log: there is no memory database.'
const MAX_PAGE = 100
const RECORD_SIZE = 50

const key = ({ role, client }) => (client ? `${client}/${role}` : role)
const label = ({ role, client }) => (client ? `${role} on ${client}` : `realm role ${role}`)

/** The role sets XANA assigns, and nothing else. */
const ref = (role, client = null) => ({ role, client, label: label({ role, client }) })
export const ROLE_SETS = [
  { id: 'factory-admin', name: 'Factory-Admin', roles: [ref('Factory-Admin', 'scorpio'), ref('Factory-Admin', 'fuseki')] },
  { id: 'factory-reader', name: 'Factory-Reader', roles: [ref('Factory-Reader', 'scorpio'), ref('Factory-Reader', 'fuseki')] },
  { id: 'kms-deployer', name: 'KMS deployer', roles: [ref('kms-admin')] },
]

const rolesOf = (...ids) => ids.flatMap((id) => ROLE_SETS.find((s) => s.id === id).roles.map(key))
const err = (kind, message) => new DataError('users', kind, message)
const settings = () => ({ ...(currentControls().users ?? {}) })

const person = (username, firstName, lastName, extra = {}) => ({
  id: `u-${username}`, username, firstName, lastName, email: `${username}@example.org`,
  enabled: true, passwordChangePending: false, tenantAdmin: false, roles: [], ...extra,
})

const FILLER = ['Ada', 'Ben', 'Cem', 'Dana', 'Eli', 'Femi', 'Gus', 'Hana', 'Ivo', 'Jana', 'Kai', 'Lia', 'Mo', 'Nina', 'Ole', 'Pia', 'Raj', 'Sara', 'Tim', 'Uli', 'Vera', 'Wim', 'Xia', 'Yan']

function seed() {
  return [
    person('operator', 'Alex', 'Operator', { tenantAdmin: true, roles: ['Tenant-Admin', ...rolesOf('factory-admin', 'kms-deployer')] }),
    person('installer', 'Ines', 'Installer', { tenantAdmin: true, roles: ['Tenant-Admin', ...rolesOf('factory-admin')] }),
    person('john.smith', 'John', 'Smith', { roles: rolesOf('factory-reader') }),
    person('mary.smith', 'Mary', 'Smith', { roles: ['scorpio/Factory-Admin', 'scorpio/Factory-Writer'] }),
    person('lena.weber', 'Lena', 'Weber', { enabled: false, roles: rolesOf('factory-reader') }),
    person('tom.berg', 'Tom', 'Berg', { passwordChangePending: true }),
    ...FILLER.map((name, i) => person(`worker-${String(i + 1).padStart(2, '0')}`, name, 'Worker', { roles: rolesOf('factory-reader') })),
  ]
}

let state = null

/** Back to the seed, for tests. */
export function resetUsers() {
  state = { users: seed(), actions: [], seq: 0 }
}

function data() {
  if (!state) resetUsers()
  return state
}

/** A user as the interface gives it: its role sets held, partial (naming the missing roles) or none. */
function view(u) {
  const roleSets = ROLE_SETS.map((s) => {
    const missing = s.roles.filter((r) => !u.roles.includes(key(r)))
    const status = missing.length === 0 ? 'held' : missing.length < s.roles.length ? 'partial' : 'none'
    return { set: s.id, status, missing: status === 'partial' ? missing.map(label) : [] }
  })
  const { roles: _roles, ...rest } = u
  return structuredClone({ ...rest, roleSets })
}

const setsHeld = (u) => view(u).roleSets.filter((s) => s.status === 'held').map((s) => s.set)

function temporaryPassword() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789'
  const bytes = new Uint32Array(20)
  globalThis.crypto.getRandomValues(bytes)
  return Array.from(bytes, (b) => alphabet[b % alphabet.length]).join('')
}

/**
 * Runs `change` for the caller as the backend's guards do, in their order, and records every change and refusal:
 * a session, the right, user management on, the identity provider, then the change itself.
 */
function guarded(caller, entry, change) {
  const { authEnabled } = currentControls()
  const who = caller()
  if (authEnabled && !who.signedIn) throw err('unauthorized', 'Sign in to manage users.')
  const before = entry.target ? setsHeld(entry.target) : null
  const note = (outcome, message = null, after = {}) => {
    const s = data()
    s.actions = [{
      at: new Date().toISOString(), operatorId: who.signedIn ? `u-${who.username}` : null, operatorUsername: who.signedIn ? who.username : null,
      targetId: entry.target?.id ?? null, targetUsername: entry.target?.username ?? entry.username ?? null, action: entry.action,
      setsBefore: before, setsAfter: after.sets ?? null, outcome, message,
    }, ...s.actions].slice(0, RECORD_SIZE)
  }
  if (!authEnabled) throw err('conflict', `User management is not configured: ${SIGN_IN_OFF}`)
  if (!who.tenantAdmin) { note('refused', NO_RIGHT); throw err('unauthorized', NO_RIGHT) }
  if (settings().notConfigured) throw err('conflict', `User management is not configured: ${NOT_SET_UP}`)
  try {
    return change(note)
  } catch (error) {
    if (error instanceof DataError) note(error.kind === 'unavailable' ? 'failed' : 'refused', error.message)
    throw error
  }
}

function provider() {
  if (settings().providerDown) throw err('unavailable', PROVIDER_DOWN)
}

function target(id) {
  const u = data().users.find((x) => x.id === id)
  if (!u) throw err('not_found', 'No such user.')
  return u
}

function changeable(u, who) {
  if (u.tenantAdmin || u.username === who.username) throw err('conflict', READ_ONLY)
}

function knownSets(ids) {
  const unknown = (ids ?? []).filter((id) => !ROLE_SETS.some((s) => s.id === id))
  if (unknown.length) throw err('invalid', `Unknown role set: ${unknown.join(', ')}.`)
  return [...new Set(ids ?? [])]
}

/** The user's roles with exactly the chosen sets: roles outside the sets are kept. */
function withSets(roles, ids) {
  const all = rolesOf(...ROLE_SETS.map((s) => s.id))
  return [...roles.filter((r) => !all.includes(r)), ...rolesOf(...ids)]
}

const FIELDS = [['username', 'username'], ['firstName', 'first name'], ['lastName', 'last name'], ['email', 'e-mail']]
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/

export function createUsersArea({ caller }) {
  const withControls = (fn) => async (...args) => {
    await applyControls('users')
    return fn(...args)
  }
  const who = () => caller()

  const listUsers = ({ search, first = 0, max = USERS_PAGE_SIZE } = {}) => {
    const { authEnabled } = currentControls()
    const off = (reason) => ({ configured: false, reason, roleSets: [], users: [], total: 0, more: false, first: 0, max: 0 })
    if (!authEnabled) return off(SIGN_IN_OFF)
    const me = who()
    if (!me.signedIn) throw err('unauthorized', 'Sign in to manage users.')
    if (!me.tenantAdmin) throw err('unauthorized', NO_RIGHT)
    if (settings().notConfigured) return off(NOT_SET_UP)
    provider()
    const text = String(search ?? '').trim().toLowerCase()
    const matching = data().users
      .filter((u) => !text || [u.username, u.firstName, u.lastName, u.email].some((v) => String(v ?? '').toLowerCase().includes(text)))
      .sort((a, b) => a.username.localeCompare(b.username))
    const size = Math.min(Math.max(1, Number(max) || USERS_PAGE_SIZE), MAX_PAGE)
    const start = Math.max(0, Number(first) || 0)
    const page = matching.slice(start, start + size)
    return {
      configured: true, reason: null, roleSets: structuredClone(ROLE_SETS), users: page.map(view),
      total: matching.length, more: start + size < matching.length, first: start, max: size,
    }
  }

  const createUser = (input = {}) => guarded(who, { action: 'create', username: input.username }, (note) => {
    const sets = knownSets(input.roleSets)
    for (const [field, label] of FIELDS) {
      if (!String(input[field] ?? '').trim()) throw err('invalid', `The ${label} is required.`)
    }
    if (!EMAIL.test(input.email.trim())) throw err('invalid', 'The e-mail is not a valid address.')
    provider()
    const username = input.username.trim().toLowerCase()
    const email = input.email.trim()
    if (data().users.some((u) => u.username === username || u.email.toLowerCase() === email.toLowerCase())) {
      throw err('conflict', 'The username or e-mail is taken.')
    }
    const s = data()
    const user = person(username, input.firstName.trim(), input.lastName.trim(), {
      id: `u-new-${++s.seq}`, email, passwordChangePending: true, roles: rolesOf(...sets),
    })
    s.users.push(user)
    note('succeeded', null, { sets })
    s.actions[0].targetId = user.id
    return { user: view(user), temporaryPassword: temporaryPassword() }
  })

  /** A change of one user other than a tenant superuser, through the identity provider. */
  const change = (action, id, apply) => {
    const me = who()
    let u = null
    try { u = target(id) } catch { /* recorded below */ }
    return guarded(who, { action, target: u }, (note) => {
      if (!u) throw err('not_found', 'No such user.')
      changeable(u, me)
      const result = apply(u)
      note('succeeded', null, { sets: setsHeld(u) })
      return result
    })
  }

  // Changes are made on a copy and kept only when the identity provider answers.
  const keep = (u, patch) => {
    provider()
    Object.assign(u, patch)
  }

  return {
    listUsers: withControls(listUsers),
    createUser: withControls(createUser),
    setUserRoles: withControls((id, roleSets) => change('roles', id, (u) => {
      const sets = knownSets(roleSets)
      keep(u, { roles: withSets(u.roles, sets) })
      return view(u)
    })),
    disableUser: withControls((id) => change('disable', id, (u) => { keep(u, { enabled: false }); return view(u) })),
    enableUser: withControls((id) => change('enable', id, (u) => { keep(u, { enabled: true }); return view(u) })),
    resetUserPassword: withControls((id) => change('reset_password', id, (u) => {
      keep(u, { passwordChangePending: true })
      return { temporaryPassword: temporaryPassword() }
    })),
    deleteUser: withControls((id, { confirm } = {}) => change('delete', id, (u) => {
      if (confirm !== u.username) throw err('invalid', `Type the username ${u.username} to delete this user.`)
      provider()
      data().users = data().users.filter((x) => x.id !== u.id)
      return undefined
    })),
    listUserActions: withControls(() => {
      const me = who()
      if (currentControls().authEnabled && !me.signedIn) throw err('unauthorized', 'Sign in to manage users.')
      if (!me.tenantAdmin) throw err('unauthorized', NO_RIGHT)
      if (settings().noRecord) return { actions: [], detail: NO_DATABASE }
      return { actions: structuredClone(data().actions), detail: null }
    }),
  }
}
