# Design

## Context

See proposal.md for why. The current state that shapes the approach:

- **Who calls.** Until `operator-sessions`, the backend holds one Keycloak session for every caller, and its API is
  open (`gh-21-keycloak-sign-in`, decisions 1 and 2). A role check there only says that *somebody* with the role
  signed in. This change therefore builds on `operator-sessions`: each request is resolved to its own operator, and
  `/api` refuses a request without one when sign-in is on.
- **Where the roles are.** In the platform's Keycloak chart (DigitalTwin) `Factory-Admin`, `Factory-Writer` and
  `Factory-Reader` are client roles on `scorpio`, and `fuseki` has its own `Factory-Admin` and `Factory-Reader`; the
  realm-role list is empty. The installer's realm user holds `Factory-Admin` on both clients and
  `realm-management/manage-users`. `kms-admin`, which XANA checks for deploying KMS packages (`KMS_ADMIN_ROLE`), is not
  created by the chart. The DigitalTwin change `keycloak-xana-user-management` adds the realm roles `Tenant-Admin` and
  `kms-admin`, the `xana-user-admin` client and its Secret, on new platforms through the realm import and on running
  ones through a post-upgrade Job (the realm import skips an existing realm).
- **How XANA reads roles.** `auth.py` takes the broker's roles from the platform's client and the realm
  (`READ_ROLES`, `WRITE_ROLE`); `kms.py` takes `kms_admin_role` from either.
- **The record pattern.** `backend/app/ngsi/deletions.py` (#166): a log line written at once, a row stored in the
  background, the latest 50 listed, a reason when there is no record.

## Goals / Non-Goals

**Goals:**
- One tenant superuser per realm manages the realm's human users and the three role sets, without Keycloak access.
- The backend is the only enforcement point that matters; the UI only guides.
- The service account's rights are the smallest set that does the job, and it never acts for anyone but a
  `Tenant-Admin`.

**Non-Goals:**
- Fine-grained Keycloak admin permissions (per-group or per-role) — not needed with one tenant per realm.
- Mirroring Keycloak's admin events into XANA.
- A health check for user management (see decision 8).

## Decisions

### 1. The tenant is the realm

The platform sets `ifric_factory_id` and `ifric_company_id` as hard-coded claims on the `scorpio` client from Helm
values, so a realm already is one factory. A `Tenant-Admin` manages every human user of the realm.

Alternatives: Keycloak groups or Organizations per tenant, with per-user factory claims and group-scoped checks — a
mapper change in the platform chart and much more checking; not needed for the release.

### 2. The superuser is the realm role `Tenant-Admin`, checked on the request's own operator

`TENANT_ADMIN_ROLE` (default `Tenant-Admin`) is checked **only as a realm role**, in the token of the request's own
operator session (`operator-sessions`), before anything is sent to Keycloak. A client role of that name does not
count, so that whoever may assign roles on `scorpio` can't make a superuser by accident. The role carries no data
right; a superuser who also needs the data gets *Factory-Admin* from the installer.

The installer's realm user gets it from the DigitalTwin chart; XANA never assigns it and treats every holder as
read-only (decision 6), so the "last superuser locks themselves out" case can't arise in XANA.

Alternatives: a client role on `scorpio` (mixes identity administration into the broker's client); a composite that
includes `Factory-Admin` (couples user management to data rights); letting superusers create superusers (needs a
last-superuser guard and widens the blast radius of one compromised superuser).

### 3. A dedicated service-account client, `xana-user-admin`

The backend gets a token with the client-credentials grant for `KEYCLOAK_USER_ADMIN_CLIENT_ID` and keeps it in memory
until 30 seconds before it expires; it never leaves the admin client module, and it is never logged. The client's
service account holds `realm-management` `view-users`, `query-users`, `manage-users`, `view-clients` (to find the
`scorpio` and `fuseki` clients and their roles) and `view-realm` (the realm roles), and never `realm-admin`. Keycloak
itself refuses to let `manage-users` assign `realm-management` roles the account doesn't hold (measured on k3d:
`realm-admin`, `manage-realm` and `manage-clients` are refused), so even a leaked secret can't create a realm
administrator. It can, however, grant the five roles it holds, `manage-users` included, so a leaked secret can make
another user administrator; XANA's allowlist (decision 4) is what keeps those roles out of XANA, and the secret must
stay private.

Alternatives:
- *One `xana` client for background runs and user management*: one secret fewer, but a read-only diagnostic identity
  would carry `manage-users`, and Keycloak could not tell the two apart (the same reasoning as kms-deployer's own
  client).
- *The superuser's own token*, with `Tenant-Admin` as a composite of the `realm-management` roles: no standing secret
  and Keycloak attributes changes to the real person, but every `Tenant-Admin` could then bypass XANA's allowlist and
  the read-only rule in Keycloak's admin console (for example, assign `Tenant-Admin` or `Factory-Writer`). Rejected:
  the allowlist must hold.

### 4. Role sets, resolved by name

| Role set (UI)   | Keycloak roles                                                                 |
|-----------------|--------------------------------------------------------------------------------|
| Factory-Admin   | client role `Factory-Admin` on `KEYCLOAK_CLIENT_ID` and on `KEYCLOAK_FUSEKI_CLIENT_ID` |
| Factory-Reader  | client role `Factory-Reader` on both                                           |
| KMS deployer    | realm role `KMS_ADMIN_ROLE`                                                    |

The sets are fixed in code; only the client IDs and role names come from settings. Client UUIDs and role
representations are looked up by name for each change (two or three admin calls), not cached, so a role created
after the backend started is found. A missing role is a `conflict` naming it (the platform lacks the DigitalTwin
change). A set is *held* when all its roles are held as direct mappings, *partial* when some are.

`PUT …/roles` reads the user's current mappings, then adds the missing roles of chosen sets and removes the roles of
sets not chosen; roles outside the sets (`Factory-Writer`, other clients) are never touched.

Keycloak name of the KMS role: it stays `kms-admin`, which XANA already checks and k3d's users already hold; the UI
calls it *KMS deployer*. Renaming the Keycloak role to `KMS-deployer` would only change the default of
`KMS_ADMIN_ROLE` and the DigitalTwin chart, and would make every existing holder lose the role, so it was not chosen.

Alternatives: free choice of any role on `scorpio` (no allowlist, offers `Factory-Writer`, which nothing checks);
assigning only the `scorpio` roles (users would lack the knowledge base's roles the installer's user has).

### 5. The user's lifecycle with Keycloak's admin API

- **Create**: `POST /users` (enabled, username, first and last name, e-mail, all required because Keycloak 25's user
  profile refuses a sign-in without them — measured on k3d: "Account is not fully set up";
  `requiredActions: [UPDATE_PASSWORD]`), the id from
  `Location`, `PUT /users/{id}/reset-password` with a temporary credential, then the role mappings. If anything after
  the user's creation fails, the user is deleted again, so a half-made user is not left behind.
- **Temporary password**: 20 characters from Python's `secrets` over letters and digits, returned once in the answer
  and dropped; it is never part of a log line, record or exception text.
- **Disable / enable**: `PUT /users/{id}` with `enabled`; disabling also ends the user's Keycloak sessions
  (`POST /users/{id}/logout`), so a running XANA session of that user fails its next refresh.
- **Reset**: a new temporary credential plus `UPDATE_PASSWORD`, and the user's sessions are ended.
- **Delete**: `DELETE /users/{id}` only when the body's `confirm` equals the username.
- **List**: `GET /users?first&max&search&briefRepresentation=false` plus, per listed user, its realm and the two
  clients' role mappings — bounded by the page size (default 25, at most 100). `GET /users/count` gives the total.

Alternatives: e-mail invitations through `execute-actions-email` (no mail server on the platform); delete without a
typed confirmation (too easy to hit by mistake); disable only, never delete (keeps stale accounts forever).

### 6. Guards

Applied in this order, each refusal recorded:
1. No session of its own → 401 (from `operator-sessions`).
2. Not a `Tenant-Admin` → `unauthorized`; Keycloak is not called.
3. User management off → `conflict` (`GET` answers `configured: false`).
4. Unknown role set → `invalid`.
5. Target is a service account (`serviceAccountClientId` set) → `not_found`; such users are also left out of lists.
6. Target holds the realm role `Tenant-Admin` (effective, composites included), or is the caller → `conflict`.

### 7. The record, as in #166

A `UserAdminLog` beside `DeletionLog`: `note()` writes `user_admin {json}` at INFO whatever the log level, then a
background task stores the row in `user_admin_actions` (migration `012`): `at`, `operator_id`, `operator_username`,
`target_id`, `target_username`, `action` (`create`, `roles`, `disable`, `enable`, `reset_password`, `delete`),
`sets_before`, `sets_after` (JSONB), `outcome` (`succeeded`, `failed`, `refused`), `message`. `GET /api/users/actions`
lists the latest 50. Passwords never reach `note()`: the function takes no field that could hold one.

Alternatives: Keycloak's admin events (they would show the service account, not the person, and need realm
configuration); log line only (no list in the UI).

### 8. No new health check

Whether user management is configured is shown in the Users area itself (`configured`, reason). The health report's
list of checks is specified by name (`backend/service-runtime`), and a missing admin client is not a degraded
installation.

Alternative: a `user_admin` check with *Not configured*; possible later without changing this change's behaviour.

### 9. Error mapping

| Keycloak answer                       | XANA answer                                                  |
|---------------------------------------|--------------------------------------------------------------|
| connection error, timeout, 5xx        | `unavailable`, "The identity provider could not be reached." |
| 401/403 to the admin client           | `unavailable`, "The user management client may not do this." |
| 404 for a user                        | `not_found`                                                  |
| 409 on create                         | `conflict`, "The username or e-mail is taken."               |
| 400 on create (e.g. invalid e-mail)   | `invalid`, with XANA's own wording per field                 |

Keycloak's body is never passed through.

### 10. The first password is set on the identity provider's account page, not in XANA

XANA signs operators in with Keycloak's password grant (`gh-21-keycloak-sign-in`). While `UPDATE_PASSWORD` is
pending, that grant gives no token; Keycloak has no way to complete a required action through it. Measured on the
local Keycloak 26:

- the correct temporary password: 400, `invalid_grant`, description "Account is not fully set up";
- a wrong password for the same account: 401, `invalid_grant`, "Invalid user credentials";
- a disabled account: `invalid_grant`, "Account disabled", whatever the password;
- the realm's account page, `<KEYCLOAK_URL>/realms/<realm>/account`, signed in there with the temporary password,
  runs `UPDATE_PASSWORD`; the new password then signs in to XANA.

So the backend recognises exactly "Account is not fully set up" (400, `invalid_grant`) and refuses the sign-in as
`unauthorized` with the reason `password_change_pending` and the account page's address in its details; the kind
stays `unauthorized`, which the data interface already knows, and the reason tells the sign-in screen apart from
wrong credentials. Since Keycloak says it only for the correct password, the answer discloses nothing to someone
without it. "Account disabled" comes whatever the password, so telling it apart would let anyone find out which
usernames exist and are disabled; it stays the generic wrong-credentials answer. Keycloak gives the same "not fully
set up" for a user profile missing a required field (decision 5); the account page asks for that too, so the same
link helps. The sign-in screen and the dialog that hands over a temporary password link to the page.

The address must be one a browser reaches, while `KEYCLOAK_URL` is the backend's and may be a host only it resolves
(compose's `http://keycloak:8080`). `KEYCLOAK_ACCOUNT_URL` sets it; by default it is derived from `KEYCLOAK_URL`, which
the chart already takes as browsers reach it. It is shown as a link, so only `http` and `https` addresses are
accepted, by the backend at start and by the UI before it links.

Alternatives:
- *XANA asks for the new password and sets it*, with the admin client's `reset-password`: XANA would handle a user's
  own password, and the admin client, which acts only for a `Tenant-Admin` (decision 3), would act for any user
  holding a temporary password; a stolen temporary password would be enough to choose the account's password
  without Keycloak's own checks. Rejected.
- *Sign-in through Keycloak's browser flow* (authorization code), where Keycloak runs required actions itself: the
  right long-term direction, but it changes XANA's whole sign-in and session handling (`operator-sessions`); out of
  scope.
- *No temporary password*: e-mail actions need a mail server the platform doesn't have (decision 5).

## Architectural implications

- `architecture.md` gains a Users area, a `/api/users/*` endpoint row, the `user_admin_actions` table, and in
  **Sign-in** the superuser role, the admin client and the first password on the account page. Conflict with `gh-21`'s open API: resolved by
  `operator-sessions`, on which this change depends; no other conflict with `architecture.md` or existing specs.
- XANA becomes a writer to the platform's identity provider. That widens what a compromised XANA backend can do (create
  users with the three role sets, or, using the secret directly, any non-admin role in the realm). Mitigated by the
  dedicated client, its minimal rights and the record.

## Risks / Trade-offs

- [A leaked `xana-user-admin` secret can assign any non-admin realm or client role, including `Tenant-Admin`] → the
  secret lives only in the platform's Secret and XANA's own; docs say how to rotate it (regenerate in Keycloak, re-run
  the DigitalTwin Job or update the Secret, redeploy XANA).
- [The installer's realm user also holds `manage-users` and can bypass XANA in Keycloak's console] → accepted; the
  installer is trusted, and the docs say so.
- [Role changes are read-modify-write; two superusers editing one user at once] → the last write wins; each change
  reads fresh mappings, and the record shows both.
- [A role change fails half way (added, but the removal refused)] → the answer and the record say `failed` with what
  was done; the list shows the user's real state.
- [Listing costs one plus three admin calls per user] → bounded by the page size; default 25.
- [A disabled user keeps a valid access token until it expires] → their Keycloak sessions are ended, so XANA's next
  refresh fails and the session ends (at most one token lifetime).

- [A user's browser can't reach the account page] → `KEYCLOAK_ACCOUNT_URL` names the address it reaches; without
  the page, the user can't finish the first sign-in, and the superuser sees the link in the password dialog to check.

## Migration Plan

1. Deploy the DigitalTwin change: the roles, the `xana-user-admin` client and Secret `keycloak-client-secret-xana-user-admin`.
2. Deploy `operator-sessions`.
3. Deploy this change with `keycloakUserAdminClientId: xana-user-admin`; the secret is looked up.
4. Rollback: empty `keycloakUserAdminClientId` turns user management off; users already created stay in Keycloak, and
   the migration's table stays (harmless).

## Open Questions

None.
