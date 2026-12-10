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
import { request, seg } from './http'

/**
 * User management through the backend's `/api/users` routes (for a tenant superuser; the backend checks).
 *
 * The backend's field names are read here and nowhere else: `request` turns snake_case keys of its answers into
 * camelCase, and the functions below give the interface's shapes (see `SHAPES.users` in interface.js). These routes
 * take their request bodies in camelCase (`firstName`, `roleSets`). Values, such as a role set's identifier, are
 * never changed.
 */

const AREA = 'users'
const list = (value) => (Array.isArray(value) ? value : [])

/** How a role reads: `Factory-Admin on scorpio`, or `realm role kms-admin`. */
const labelOf = ({ role, client }) => (client ? `${role} on ${client}` : `realm role ${role}`)

/** A role of a role set: a client role, or a realm role (`client` null), with how it reads. */
function roleRef(r = {}) {
  const ref = { role: r.role ?? r.name, client: r.client ?? r.clientId ?? null }
  return { ...ref, label: r.label ?? labelOf(ref) }
}

/** A user's role sets, as a list in the backend's order; the backend may key them by set. */
function userSets(sets) {
  const entries = Array.isArray(sets) ? sets.map((s) => [s.set ?? s.id, s]) : Object.entries(sets ?? {})
  return entries.map(([set, s]) => ({
    set,
    status: s.status ?? s.state,
    missing: list(s.missing).map((m) => (typeof m === 'string' ? m : roleRef(m).label)),
  }))
}

/** A user as listed: its role sets held, partial (with the missing roles) or none. */
export function userFromBackend(u = {}) {
  return {
    id: u.id,
    username: u.username,
    firstName: u.firstName ?? null,
    lastName: u.lastName ?? null,
    email: u.email ?? null,
    enabled: u.enabled !== false,
    passwordChangePending: Boolean(u.passwordChangePending),
    tenantAdmin: Boolean(u.tenantAdmin),
    roleSets: userSets(u.roleSets),
  }
}

export function usersFromBackend(answer = {}) {
  return {
    configured: Boolean(answer.configured),
    reason: answer.reason ?? null,
    roleSets: list(answer.roleSets).map((s) => ({ id: s.id, name: s.name ?? s.id, roles: list(s.roles).map(roleRef) })),
    users: list(answer.users).map(userFromBackend),
    total: answer.total ?? list(answer.users).length,
    more: Boolean(answer.more),
    first: answer.first ?? 0,
    max: answer.max ?? list(answer.users).length,
  }
}

export function actionFromBackend(a = {}) {
  return {
    at: a.at,
    operatorId: a.operatorId ?? null,
    operatorUsername: a.operatorUsername ?? null,
    targetId: a.targetId ?? null,
    targetUsername: a.targetUsername ?? null,
    action: a.action,
    setsBefore: a.setsBefore ?? null,
    setsAfter: a.setsAfter ?? null,
    outcome: a.outcome,
    message: a.message ?? null,
  }
}

export const users = {
  listUsers: async ({ search, first, max } = {}) =>
    usersFromBackend(await request(AREA, 'GET', '/api/users', { params: { search, first, max } })),
  createUser: async ({ username, firstName, lastName, email, roleSets = [] } = {}) => {
    const answer = await request(AREA, 'POST', '/api/users', {
      body: { username, firstName, lastName, email, roleSets },
    })
    return { user: userFromBackend(answer?.user), temporaryPassword: answer?.temporaryPassword }
  },
  setUserRoles: async (id, roleSets = []) =>
    userFromBackend(await request(AREA, 'PUT', `/api/users/${seg(id)}/roles`, { body: { roleSets } })),
  disableUser: async (id) => userFromBackend(await request(AREA, 'POST', `/api/users/${seg(id)}/disable`)),
  enableUser: async (id) => userFromBackend(await request(AREA, 'POST', `/api/users/${seg(id)}/enable`)),
  resetUserPassword: async (id) => {
    const answer = await request(AREA, 'POST', `/api/users/${seg(id)}/reset-password`)
    return { temporaryPassword: answer?.temporaryPassword }
  },
  // The username typed by the superuser, which the backend compares with the user's.
  deleteUser: async (id, { confirm } = {}) => {
    await request(AREA, 'DELETE', `/api/users/${seg(id)}`, { body: { confirm } })
  },
  listUserActions: async () => {
    const answer = await request(AREA, 'GET', '/api/users/actions')
    return { actions: list(answer?.actions).map(actionFromBackend), detail: answer?.detail ?? null }
  },
}
