# Spec Delta

## MODIFIED Requirements

### Requirement: Sign-in
An operator SHALL be able to sign in with a username and password, which the backend exchanges for tokens at the identity provider. A successful sign-in SHALL start a session for that operator only, given to their browser as a session cookie, and SHALL NOT change any other operator's session.

#### Scenario: Valid credentials
- **WHEN** an operator signs in with valid credentials
- **THEN** the session is valid, the answer sets the session cookie, and the session shows the user, factory and company from the token

#### Scenario: Wrong credentials
- **WHEN** an operator signs in with wrong credentials
- **THEN** the request is refused as `unauthorized` with status 401, no session exists, and no cookie is set

#### Scenario: Provider unreachable
- **WHEN** the identity provider cannot be reached
- **THEN** the request is refused as `unavailable` with status 503

#### Scenario: Factory setting
- **WHEN** the token has no factory claim and a factory is configured
- **THEN** the session shows the configured factory

#### Scenario: A second operator signs in
- **WHEN** operator A is signed in, and operator B signs in from another browser
- **THEN** both sessions are valid, A's browser still shows A, and B's shows B

#### Scenario: Signing in again in the same browser
- **WHEN** a browser that holds a session signs in again, as the same or another operator
- **THEN** its earlier session ends, at the backend and at the provider, and only the new one is valid

### Requirement: Session stays fresh
The backend SHALL refresh each session's token 60 seconds before it expires. After 5 failed refreshes in a row, that session SHALL end; other sessions SHALL NOT be affected.

#### Scenario: Beyond the token's life
- **WHEN** the operator stays signed in for longer than a token lasts
- **THEN** the token is replaced and the session stays valid

#### Scenario: A passing failure
- **WHEN** a refresh fails, and a later try succeeds
- **THEN** the session stays valid

#### Scenario: Repeated failures
- **WHEN** 5 refreshes in a row of one session fail
- **THEN** that session is no longer valid and no token of it is used, while the sessions of other operators stay valid

### Requirement: Sign-out
An operator SHALL be able to sign out, which ends their own session at the backend and at the identity provider, and clears the session cookie. Other operators' sessions SHALL NOT be affected.

#### Scenario: Sign out
- **WHEN** the operator signs out
- **THEN** their session is no longer valid, the cookie is cleared, and the provider has been told to end it

#### Scenario: Provider unreachable at sign-out
- **WHEN** the provider cannot be reached during sign-out
- **THEN** the session still ends at the backend

#### Scenario: Others stay signed in
- **WHEN** operators A and B are signed in, and A signs out
- **THEN** B's session is still valid, and B's requests still carry B's token

#### Scenario: A cookie after sign-out
- **WHEN** a request presents the cookie of a session that was signed out
- **THEN** it is refused as `unauthorized` with status 401

### Requirement: Token for platform services
Requests to the context broker, the history store and the ontology store made for a request under `/api` SHALL carry the token of the operator who made that request. A run an operator starts or continues SHALL carry that operator's token for the round their request starts, while their session is valid, and no token after it ends. Without sign-in, they SHALL carry no token.

#### Scenario: Broker that requires a token
- **WHEN** an operator is signed in, and a run they started reads from a broker that requires a token
- **THEN** the broker accepts the requests

#### Scenario: Two operators
- **WHEN** operators A and B are signed in, and each reads an entity in the Data Explorer
- **THEN** A's request reaches the broker with A's token, and B's with B's

#### Scenario: Nobody signed in
- **WHEN** the session of the operator who started a round has ended, by sign-out, failed refreshes or a restart, and the round reads from a broker that requires a token
- **THEN** the round's further calls carry no token, and the run shows that the source is unavailable, as for any unavailable source

#### Scenario: Another operator continues a run
- **WHEN** operator B answers a clarification on a run operator A started
- **THEN** the round that B's answer starts carries B's token

### Requirement: Session after a restart
A session SHALL NOT survive a backend restart. Tokens and sessions SHALL be held only in memory.

#### Scenario: Restart
- **WHEN** the backend restarts while operators are signed in
- **THEN** their cookies are no longer accepted, requests are refused with 401, and each session is valid again only after that operator signs in again

### Requirement: Credentials stay secret
Passwords, tokens and session identifiers SHALL NOT appear in logs or API responses, other than the session cookie set by the sign-in answer.

#### Scenario: Full session
- **WHEN** an operator signs in, the token is refreshed and the operator signs out
- **THEN** no response body or log line contains the password, a token or the session identifier

### Requirement: Rights on the factory's data
The session status SHALL say whether the operator who asks may read the factory's data (Factory-Admin or Factory-Reader) and change it (Factory-Admin), from the roles on the platform's client and in the realm, as the context broker checks them, and SHALL name the roles that may. Without a valid session it SHALL say neither.

#### Scenario: Reader
- **WHEN** the operator has Factory-Reader on the platform's client or in the realm
- **THEN** the status says they may read and may not change the data

#### Scenario: Administrator
- **WHEN** the operator has Factory-Admin on the platform's client or in the realm
- **THEN** the status says they may read and change the data

#### Scenario: No platform role
- **WHEN** the operator has only other roles, Factory-Writer or a role on another client
- **THEN** the status says they may neither read nor change the data

#### Scenario: Each operator sees their own rights
- **WHEN** an administrator and a reader are signed in from two browsers, and each asks for the session status
- **THEN** the administrator's says read and change, and the reader's says read only

## ADDED Requirements

### Requirement: Session cookie
The session cookie SHALL be HttpOnly and SameSite=Strict, valid for the whole site path, hold only a random identifier of at least 128 bits, and be marked Secure when the UI is served over HTTPS. It SHALL carry no token, name or role.

#### Scenario: Cookie attributes
- **WHEN** an operator signs in through the UI over HTTPS
- **THEN** the cookie is HttpOnly, SameSite=Strict and Secure, and its value is not the token

#### Scenario: Plain HTTP
- **WHEN** an operator signs in through the UI over plain HTTP, as in the local environment
- **THEN** the cookie is HttpOnly and SameSite=Strict, without Secure, and sign-in works

### Requirement: The API requires a session
With sign-in on, every route under `/api` and the run stream `/ws/run/{id}` SHALL require a valid session, except the auth configuration, the sign-in and the session status. A request without one SHALL be refused as `unauthorized` with 401 before it does anything. The webhooks under `/events`, the deployer's routes under `/internal/kms` and `/healthz` SHALL keep their own checks.

#### Scenario: No cookie
- **WHEN** sign-in is on, and a request to any other route under `/api` has no session cookie
- **THEN** it is answered 401 `unauthorized`, and nothing is read from or written to the platform

#### Scenario: An expired session
- **WHEN** a request presents the cookie of a session that ended after failed refreshes
- **THEN** it is answered 401 `unauthorized`

#### Scenario: Streams
- **WHEN** a WebSocket to `/api/ngsi/ws` or `/ws/run/{id}` is opened without a valid session
- **THEN** it is refused, and no message is sent on it

#### Scenario: Open routes
- **WHEN** a client without a session asks for the auth configuration or the session status, or signs in
- **THEN** it is answered as before, and the status says no session is valid

#### Scenario: Webhooks
- **WHEN** a machine event arrives at `/events/ngsi` with the configured secret and no session cookie
- **THEN** it is accepted as before

#### Scenario: Sign-in off
- **WHEN** sign-in is off
- **THEN** every route works without a session, as before

### Requirement: The UI's request header on changes
With sign-in on, every request that is not GET, HEAD or OPTIONS, the sign-in included, SHALL carry the request header `X-XANA-Request: 1`. A request without it SHALL be refused as `forbidden` with 403 before it does anything.

#### Scenario: A form posted from another site
- **WHEN** a request that changes something arrives with a valid session cookie and without the header
- **THEN** it is refused with 403, and nothing changes

#### Scenario: The UI
- **WHEN** the UI changes something for a signed-in operator
- **THEN** the request carries the header and is accepted

### Requirement: Role checks of the requesting operator
Every role check of a request - reading and changing the factory's data, KMS deploy and import, and the session status - SHALL use the roles in the token of the operator who made the request, never another operator's.

#### Scenario: A reader while an administrator is signed in
- **WHEN** an administrator is signed in in one browser, and a reader in another tries to change an attribute
- **THEN** the reader's change is refused as `unauthorized`, naming the write role, and nothing reaches the broker

#### Scenario: KMS deploy
- **WHEN** an operator with `kms-admin` and one without are signed in, and the one without starts a deploy
- **THEN** it is refused, and no Job is created

### Requirement: Limits on sessions
The backend SHALL hold at most 200 sessions at once. When a sign-in would exceed this, the session used least recently SHALL end, at the backend and at the provider.

#### Scenario: Too many sessions
- **WHEN** 200 sessions exist, and another operator signs in
- **THEN** the sign-in succeeds, the least recently used session ends, and its next request is refused with 401
