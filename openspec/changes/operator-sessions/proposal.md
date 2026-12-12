# Proposal: One session per operator

Issue: (to be opened upstream)

## Why

The backend keeps one identity provider session per process (`gh-21-keycloak-sign-in`, decision 1A) and its API is
open (decision 2A). Whoever signed in last supplies the token for every caller: another browser, or any client that
can reach the backend, acts as that operator without credentials, and a second sign-in replaces the first for
everyone. That was accepted for single-operator installations. Tenant user management (the follow-up change
`tenant-user-management`) makes XANA a tool for several people with different roles at once, which a shared session
cannot support: a reader signing in would demote an administrator mid-work, and no request could be attributed to a
person. gh-21 named both gaps as open decisions; this change settles them with options 1B and 2B.

## What Changes

- **BREAKING** One session per operator instead of one per process. Signing in sets an HttpOnly, SameSite=Strict
  session cookie in that browser only; each session holds its own tokens and keeps them fresh. Signing in elsewhere no
  longer replaces anyone, and signing out ends only that operator's session.
- **BREAKING** With sign-in on, every route under `/api` and the run stream `/ws/run/{id}` require a valid session
  (401 otherwise), except the auth configuration, sign-in and session status. The webhooks under `/events` and the
  deployer's `/internal/kms` keep their own checks.
- Requests that change something carry a fixed request header that the UI sends; requests without it are refused.
- Every call a request makes to the platform carries the token of the operator who made it, and every role check
  (read, write, KMS) uses that operator's roles.
- **BREAKING** Background work - the machine-watch subscription, runs started by machine events and alerts, and the
  live-update subscription - uses only the service client (`KEYCLOAK_SERVICE_CLIENT_ID`). The fallback to "the"
  signed-in operator is removed. Without a service client, machine events and live updates are `not_configured` and
  say why.
- Runs an operator starts carry that operator's token for the rounds they start, as long as their session lasts.
- Sessions end after `SESSION_IDLE_TIMEOUT_S` without activity (default 8 hours) and `SESSION_MAX_LIFESPAN_S` after
  sign-in (default 24 hours), the platform realm's limits, which don't reach XANA's sessions by themselves: their
  refresh tokens are offline tokens, and the backend keeps them fresh in the background. The session status doesn't
  count as activity. The UI says why the operator has to sign in again.
- The chart takes the platform's service client `xana` by default when its Secret `keycloak-client-secret-xana` exists
  in the platform namespace (created by the DigitalTwin change `keycloak-xana-user-management`).
- The UI sends the cookie and header, and returns to the sign-in screen on any 401.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `backend/authentication`: sessions per operator in a cookie, sessions required on the API, the request header,
  tokens and role checks of the requesting operator, sign-out of one session, limits on sessions, limits on a
  session's life and their settings.
- `backend/machine-events`: the subscription and triggered runs use only the service identity.
- `backend/live-updates`: the shared subscription uses the service identity; the browser stream needs a session with a
  read role; sign-out no longer deletes the subscription.
- `backend/service-runtime`: machine events and live updates are `not_configured` without a service identity; the
  operator's access is the requesting operator's, and no longer covers the machine watch.
- `operator-ui/app-shell`: sign-in per browser, sign-out of this browser only, any 401 shows the sign-in screen, which
  says when a session ended by its limits.
- `deployment/kubernetes`: the platform's `xana` service client is taken by default when its Secret exists; the
  session limits are environment keys.

## Out of Scope

- Sessions that survive a backend restart (tokens stay in memory only; a restart means signing in again).
- More than one backend process (sessions live in one process's memory; horizontal scaling needs a shared store).
- A browser redirect flow (authorization code) instead of the password grant.
- Per-operator ownership or visibility of runs, incidents or conversations: all operators keep seeing all runs.
- Creating users and assigning roles: the follow-up change `tenant-user-management`.
- Creating the `xana` client in Keycloak: the DigitalTwin change `keycloak-xana-user-management`.

## Impact

- **architecture.md**: the "Sign-in" paragraph (one session per process, open API) and the machine events paragraph
  (service client "or else the signed-in operator") are replaced; the API table gains the session requirement; the
  live updates description names the service identity. The gh-21 open decisions 1 and 2 are settled (see design).
- **Backend**: sign-in and sign-out routes, a session store, a per-request operator used by the broker, history,
  ontology, health, KMS, explorer and run routes; the machine watch, live updates and triggered runs take only the
  service identity.
- **Frontend**: the HTTP and WebSocket layer (credentials, request header, 401 handling); sign-in and sign-out.
- **Helm**: default `keycloakServiceClientId` and the lookup of `keycloak-client-secret-xana`; README.
- **Local environment**: the development realm gains a second operator and gives `xana-events` `Factory-Reader` and
  `Subscriber` on `scorpio`, as the platform's `xana` holds them, so two sign-ins and live updates can be tested.
- **Clients of the API**: scripts calling `/api` with sign-in on need a session cookie and the request header.
