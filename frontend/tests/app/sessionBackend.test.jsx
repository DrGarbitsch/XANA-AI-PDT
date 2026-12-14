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

import { render, screen, waitFor, act } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { useState } from 'react'
import { afterEach, beforeEach, vi } from 'vitest'
import { navigation } from '../../src/app/navigation'
import { SessionGate, useSession } from '../../src/app/session'
// The backend's own areas, on the same HTTP layer as the session gate's.
import { runs, system } from '../../src/data/sources/backend'

// The real session gate on the backend's session area, with only `fetch` replaced.
vi.mock('../../src/data', async (original) => {
  const { session } = await import('../../src/data/sources/backend/session')
  return { ...(await original()), session }
})

const status = (name = 'Op Erator') => ({
  valid: true,
  user: { username: 'op', name, email: '' },
  factory_id: null,
  company_id: null,
  token_expires_in_s: 200,
})

const NO_SESSION = { valid: false, user: null, factory_id: null, company_id: null, token_expires_in_s: null }

/** Answers like a backend, or as a proxy in front of a stopped one. */
function backend(answers) {
  vi.stubGlobal('fetch', vi.fn(async (url) => {
    const path = new URL(url, 'http://ui.test').pathname
    if (answers === 'stopped') return new Response('Bad gateway', { status: 502 })
    if (answers === 'refused') throw new TypeError('connection refused')
    return new Response(JSON.stringify(answers[path]), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }))
}

function App() {
  const { session, authEnabled, backendUnreachable } = useSession()
  return <p>App open, user {session?.user?.name ?? 'none'}, sign-in {authEnabled ? 'on' : 'off'}, backend {backendUnreachable ? 'unreachable' : 'answered'}</p>
}

const signInOn = { '/api/auth/config': { enabled: true, provider: 'Keycloak' }, '/api/auth/status': NO_SESSION }
const wait = (ms) => act(() => new Promise((r) => setTimeout(r, ms)))

afterEach(() => vi.unstubAllGlobals())

// The source remembers that the backend has answered, so this one flow runs in order.
test('a stopped backend opens the app, is found again, and then later failures do not sign anyone out', async () => {
  // At load, a proxy answers for a stopped backend: the app opens, as other areas still work.
  backend('stopped')
  const { unmount } = render(<SessionGate checkIntervalMs={30}><App /></SessionGate>)
  expect(await screen.findByText(/App open, user none, sign-in off, backend unreachable/)).toBeVisible()

  // It stays that way while the backend is away, without reporting sign-in as off for good.
  await wait(90)
  expect(screen.getByText(/backend unreachable/)).toBeVisible()

  // The backend returns with sign-in on: the sign-in screen appears, with no reload.
  backend(signInOn)
  expect(await screen.findByRole('button', { name: 'Sign in' })).toBeVisible()
  unmount()

  // Now signed in. A failed read of the configuration or the session keeps the app open.
  backend({ ...signInOn, '/api/auth/status': status() })
  const again = render(<SessionGate checkIntervalMs={30}><App /></SessionGate>)
  expect(await screen.findByText(/App open, user Op Erator, sign-in on, backend answered/)).toBeVisible()
  backend('stopped')
  const { session } = await import('../../src/data/sources/backend/session')
  await expect(session.getAuthConfig()).rejects.toMatchObject({ kind: 'unavailable' })
  await wait(120)
  expect(screen.getByText(/App open, user Op Erator/)).toBeVisible()
  expect(screen.queryByRole('button', { name: 'Sign in' })).not.toBeInTheDocument()

  backend('refused')
  await wait(120)
  expect(screen.getByText(/App open, user Op Erator/)).toBeVisible()

  // Another operator signs in on the shared session: the header's name follows.
  backend({ ...signInOn, '/api/auth/status': status('Second Operator') })
  await waitFor(() => expect(screen.getByText(/App open, user Second Operator/)).toBeVisible())

  // The session ends: the next check asks for sign-in.
  backend(signInOn)
  expect(await screen.findByRole('button', { name: 'Sign in' })).toBeVisible()
  again.unmount()
})

describe('a request refused for want of a session', () => {
  const END_SESSION = 'http://localhost:8081/realms/iff/protocol/openid-connect/logout?id_token_hint=t'
  const NO_SESSION_ANSWER = { error: { kind: 'unauthorized', message: 'Sign in first: this needs a valid session.' } }
  const json = (body, code = 200) => new Response(JSON.stringify(body), { status: code, headers: { 'Content-Type': 'application/json' } })

  /** A backend whose session the test ends; records every call. */
  function sessionBackend() {
    const state = { valid: true, calls: [] }
    vi.stubGlobal('fetch', vi.fn(async (url, init = {}) => {
      const path = new URL(url, 'http://ui.test').pathname
      state.calls.push({ method: init.method, path, header: init.headers?.['X-XANA-Request'], credentials: init.credentials })
      if (path === '/api/auth/config') return json({ enabled: true, provider: 'Keycloak' })
      if (path === '/api/auth/status') return json(state.valid ? status() : { ...NO_SESSION, ...state.ended })
      if (path === '/api/auth/logout') { state.valid = false; return json({ end_session_url: END_SESSION }) }
      if (path === '/api/ngsi/contexts') return json({ error: { kind: 'unauthorized', message: 'Needs Factory-Admin on client scorpio.' } }, 401)
      if (!state.valid && state.refusal) return json({ error: { ...NO_SESSION_ANSWER.error, details: state.refusal } }, 401)
      return state.valid ? json([]) : json(NO_SESSION_ANSWER, 401)
    }))
    return state
  }

  function Screen() {
    const { signOut } = useSession()
    const [result, setResult] = useState('')
    const run = (op) => op().then(() => setResult('loaded'), (e) => setResult(`refused: ${e.message}`))
    return (
      <div>
        <p>App open at {window.location.pathname}</p>
        <button type="button" onClick={() => run(() => runs.listActiveRuns())}>Load runs</button>
        <button type="button" onClick={() => run(() => system.allowContext('https://example.org/c.jsonld'))}>Allow context</button>
        <button type="button" onClick={signOut}>Sign out</button>
        <p>{result}</p>
      </div>
    )
  }

  // No periodic check: only the refused request can send the operator to sign-in.
  const open = () => render(<SessionGate checkIntervalMs={0}><Screen /></SessionGate>)
  const statusChecks = (state) => state.calls.filter((c) => c.path === '/api/auth/status').length

  let assign
  beforeEach(() => {
    window.history.pushState({}, '', '/alerts')
    window.sessionStorage.clear()
    assign = vi.spyOn(navigation, 'assign').mockImplementation(() => {})
  })
  afterEach(() => {
    window.history.pushState({}, '', '/')
    vi.restoreAllMocks()
  })

  test('a 401 shows the sign-in screen at once, and signing in goes to the backend\'s sign-in, returning to the same screen', async () => {
    const state = sessionBackend()
    const user = userEvent.setup()
    window.history.pushState({}, '', '/alerts?status=open#a')
    open()
    expect(await screen.findByText('App open at /alerts')).toBeVisible()

    state.valid = false // e.g. the backend restarted
    await user.click(screen.getByRole('button', { name: 'Load runs' }))
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeVisible()

    const before = state.calls.length
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(assign).toHaveBeenCalledWith('/api/auth/login?return_to=%2Falerts%3Fstatus%3Dopen%23a')
    expect(state.calls.length).toBe(before) // a navigation, no request
    expect(screen.getByRole('button', { name: 'Signing in…' })).toBeDisabled()
  })

  test('a 401 that refuses a role keeps the operator signed in, with the reason', async () => {
    const state = sessionBackend()
    const user = userEvent.setup()
    open()
    await screen.findByText('App open at /alerts')
    const before = statusChecks(state)
    await user.click(screen.getByRole('button', { name: 'Allow context' }))
    expect(await screen.findByText('refused: Needs Factory-Admin on client scorpio.')).toBeVisible()
    await waitFor(() => expect(statusChecks(state)).toBe(before + 1))
    await wait(30)
    expect(screen.queryByRole('button', { name: 'Sign in' })).not.toBeInTheDocument()
  })

  test('several refused requests at once check the session once', async () => {
    const state = sessionBackend()
    open()
    await screen.findByText('App open at /alerts')
    state.valid = false
    const before = statusChecks(state)
    await act(async () => { await Promise.allSettled([runs.listActiveRuns(), runs.listActiveRuns(), runs.listActiveRuns()]) })
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeVisible()
    expect(statusChecks(state) - before).toBe(1)
  })

  test('a session ended without activity says so on the sign-in screen, naming the time', async () => {
    const state = sessionBackend()
    const user = userEvent.setup()
    open()
    await screen.findByText('App open at /alerts')
    state.valid = false
    state.refusal = { reason: 'session_idle', after_s: 28800 }
    await user.click(screen.getByRole('button', { name: 'Load runs' }))
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeVisible()
    expect(screen.getByRole('status')).toHaveTextContent('Your session ended after 8 hours without activity. Sign in again.')
  })

  test('a session at its longest says so, also when only the status tells', async () => {
    const state = sessionBackend()
    render(<SessionGate checkIntervalMs={30}><Screen /></SessionGate>)
    await screen.findByText('App open at /alerts')
    state.valid = false
    state.ended = { ended: { reason: 'session_expired', after_s: 86400 } }
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeVisible()
    expect(screen.getByRole('status')).toHaveTextContent('Your session ended 24 hours after you signed in. Sign in again.')
  })

  test('signing out goes on to the identity provider\'s end-session page, after one sign-out with the cookie and the header', async () => {
    const state = sessionBackend()
    const user = userEvent.setup()
    open()
    await screen.findByText('App open at /alerts')
    await user.click(screen.getByRole('button', { name: 'Sign out' }))
    await waitFor(() => expect(assign).toHaveBeenCalledWith(END_SESSION))
    expect(state.calls.filter((c) => c.path === '/api/auth/logout')).toEqual([
      { method: 'POST', path: '/api/auth/logout', header: '1', credentials: 'same-origin' },
    ])
  })

  test('back from the end-session page, the sign-in screen says "You signed out.", once', async () => {
    const state = sessionBackend()
    const user = userEvent.setup()
    const first = open()
    await screen.findByText('App open at /alerts')
    await user.click(screen.getByRole('button', { name: 'Sign out' }))
    await waitFor(() => expect(assign).toHaveBeenCalled())
    first.unmount()

    // The identity provider returns to XANA's start: a new page load, without a session.
    window.history.pushState({}, '', '/')
    state.valid = false
    const back = open()
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeVisible()
    expect(screen.getByRole('status')).toHaveTextContent('You signed out.')
    back.unmount()

    open() // a reload
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeVisible()
    expect(screen.queryByRole('status')).not.toBeInTheDocument()
  })

  test('without an end-session page the sign-in screen shows at once and says so', async () => {
    const state = sessionBackend()
    vi.stubGlobal('fetch', vi.fn(async (url) => {
      const path = new URL(url, 'http://ui.test').pathname
      if (path === '/api/auth/logout') { state.valid = false; return json({ end_session_url: null }) }
      if (path === '/api/auth/config') return json({ enabled: true, provider: 'Keycloak' })
      if (path === '/api/auth/status') return json(state.valid ? status() : NO_SESSION)
      return json([])
    }))
    const user = userEvent.setup()
    open()
    await screen.findByText('App open at /alerts')
    await user.click(screen.getByRole('button', { name: 'Sign out' }))
    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeVisible()
    expect(screen.getByRole('status')).toHaveTextContent('You signed out.')
    expect(assign).not.toHaveBeenCalled()
  })

  test('a failed sign-in at the identity provider says why on the sign-in screen', async () => {
    const state = sessionBackend()
    state.valid = false
    window.history.pushState({}, '', '/?signin_error=denied')
    open()
    expect(await screen.findByRole('alert')).toHaveTextContent('The identity provider did not sign you in.')
    expect(window.location.search).toBe('')
  })
})
