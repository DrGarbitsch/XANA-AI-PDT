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

import { useState } from 'react'
import { sourceInfo } from '../data'
import { Button } from '../ui/components'
import { isWebAddress } from '../ui/links'
import { ProductMark, Wordmark } from './Brand'

const MESSAGES = {
  unauthorized: 'Username or password is not correct.',
  unavailable: 'The identity provider could not be reached. Try again in a moment.',
}
/** The identity provider refused the correct temporary password: the user sets their own on its account page. */
export const PASSWORD_CHANGE_PENDING = "Your account is not fully set up: set your own password on the identity provider's account page first, then sign in here with it."

/** "8 hours", "1 hour", "30 minutes", "45 seconds": a session limit as operators read it. */
function duration(seconds) {
  for (const [unit, size] of [['hour', 3600], ['minute', 60], ['second', 1]]) {
    if (seconds % size === 0) {
      const count = seconds / size
      return `${count} ${unit}${count === 1 ? '' : 's'}`
    }
  }
  return `${seconds} seconds`
}

/**
 * Why the operator has to sign in again, when the backend ended their session by one of its limits
 * (`{ reason: 'session_idle' | 'session_expired', afterS }`); null otherwise.
 */
export function sessionEndedNotice(ended) {
  const afterS = Number(ended?.afterS)
  if (!Number.isInteger(afterS) || afterS <= 0) return null
  if (ended.reason === 'session_idle') return `Your session ended after ${duration(afterS)} without activity. Sign in again.`
  if (ended.reason === 'session_expired') return `Your session ended ${duration(afterS)} after you signed in. Sign in again.`
  return null
}

/** What the sign-in screen says about a refused sign-in, and the account page to link to, if any. */
function refusalOf(err) {
  if (err?.kind === 'unauthorized' && err.details?.reason === 'password_change_pending') {
    return { text: PASSWORD_CHANGE_PENDING, accountUrl: isWebAddress(err.details.accountUrl) ? err.details.accountUrl : null }
  }
  return { text: MESSAGES[err?.kind] ?? MESSAGES.unavailable, accountUrl: null }
}

export default function SignInScreen({ provider, onSignIn, notice = null }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState(null)

  async function submit(e) {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await onSignIn({ username, password })
    } catch (err) {
      setError(refusalOf(err))
      setBusy(false)
    }
  }

  return (
    <main className="center-screen">
      <form className="signin card" onSubmit={submit} aria-labelledby="signin-title">
        <div className="signin__brand">
          <ProductMark size={48} />
          <div>
            <h1 id="signin-title" className="signin__title"><Wordmark height={22} /></h1>
            <p className="muted">Process Digital Twin</p>
          </div>
        </div>
        {provider && <p className="muted">Sign in with {provider}</p>}
        {notice && !error && <p className="signin__notice" role="status">{notice}</p>}
        <label className="field">
          <span className="field__label">Username</span>
          <input name="username" autoComplete="username" required value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label className="field">
          <span className="field__label">Password</span>
          <input name="password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        {error && (
          <p className="signin__error" role="alert">
            {error.text}
            {error.accountUrl && (
              <>
                {' '}
                <a href={error.accountUrl} target="_blank" rel="noopener noreferrer">Set your password (opens in a new tab)</a>
              </>
            )}
          </p>
        )}
        <Button type="submit" variant="primary" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</Button>
        {sourceInfo?.signInHint && <p className="muted signin__hint">{sourceInfo.signInHint}</p>}
      </form>
    </main>
  )
}
