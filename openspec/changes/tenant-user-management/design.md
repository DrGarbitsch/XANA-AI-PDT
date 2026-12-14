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
service account holds only `realm-management` `manage-users` (the platform's security review, verified on Keycloak
25), never `view-realm`, `view-clients` or `realm-admin`: it reads users and their role mappings, and it can't read the
realm's roles or clients (decision 4 finds roles without that). Keycloak itself refuses to let `manage-users` assign
`realm-management` roles the account doesn't hold (measured: `realm-admin`, `manage-realm` and `manage-clients` are
refused), so even a leaked secret can't create a realm administrator. It can, however, grant `manage-users`, the role
it holds, so a leaked secret can make another user a user administrator; XANA's allowlist (decision 4) keeps that role
out of XANA, and the secret must stay private.

The contract with the platform, which XANA keeps whatever Keycloak would allow: it maps no role outside the three role
sets; it acts on no service account, no user with a direct `realm-management` role (which covers the installer's realm
user), no holder of `Tenant-Admin` and not the caller (decision 6); it lists no service account; and it records every
role it grants or removes (decision 7).

Alternatives:
- *One `xana` client for background runs and user management*: one secret fewer, but a read-only diagnostic identity
  would carry `manage-users`, and Keycloak could not tell the two apart (the same reasoning as kms-deployer's own
  client).
- *The superuser's own token*, with `Tenant-Admin` as a composite of the `realm-management` roles: no standing secret
  and Keycloak attributes changes to the real person, but every `Tenant-Admin` could then bypass XANA's allowlist and
  the read-only rule in Keycloak's admin console (for example, assign `Tenant-Admin` or `Factory-Writer`). Rejected:
  the allowlist must hold.

### 4. Role sets, found among the roles a user may be given

| Role set (UI)   | Keycloak roles                                                                 |
|-----------------|--------------------------------------------------------------------------------|
| Factory-Admin   | client role `Factory-Admin` on `KEYCLOAK_CLIENT_ID` and on `KEYCLOAK_FUSEKI_CLIENT_ID` |
| Factory-Reader  | client role `Factory-Reader` on both                                           |
| KMS deployer    | realm role `KMS_ADMIN_ROLE`                                                    |

The sets are fixed in code; only the client IDs and role names come from settings. With `manage-users` alone the
client can't read `GET /roles/{name}` or `GET /clients?clientId=`, so each role to add is found among the roles
Keycloak lists as still assignable to that user, for each change, not cached:

- a realm role in `GET /users/{id}/role-mappings/realm/available`, by name (one call for the change);
- a client role through the admin console's own search, `GET /ui-ext/available-roles/users/{id}?first=0&max=100&search=<role>`,
  taking the entry whose `client` is the client ID and whose `role` is the name; its `clientId` is the client's
  internal id, which the mapping's path takes (`POST /users/{id}/role-mappings/clients/{that id}`). Further pages are
  read while a page is full, up to ten.

Both lists leave out the roles the user holds directly. So a role not listed is *held* when the user's direct role
mappings show it, and is skipped, and is *missing in the realm* otherwise, a `conflict` naming it (the platform lacks
the DigitalTwin change). As the lists need the user, a new user is created before its roles are looked up (decision
5). A set is *held* when all its roles are held as direct mappings, *partial* when some are. Just before a mapping is
sent, the backend checks once more that every role in it belongs to a set.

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
  `Location`, `PUT /users/{id}/reset-password` with a temporary credential, then, set by set, the roles looked up for
  the new user (decision 4) and their mappings. If anything after the user's creation fails, a role missing in the
  realm included, the user is deleted again, so a half-made user is not left behind; the record says `failed`.
- **Temporary password**: 20 characters from Python's `secrets` over letters and digits, returned once in the answer
  and dropped; it is never part of a log line, record or exception text.
- **Disable / enable**: `PUT /users/{id}` with `enabled`; disabling also ends the user's Keycloak sessions
  (`POST /users/{id}/logout`), so a running XANA session of that user fails its next refresh.
- **Reset**: a new temporary credential plus `UPDATE_PASSWORD`, and the user's sessions are ended.
- **Delete**: `DELETE /users/{id}` only when the body's `confirm` equals the username.
- **List**: `GET /users?first&max&search&briefRepresentation=false` plus, per listed user, its realm and the two
  clients' role mappings — bounded by the page size (default 25, at most 100). Keycloak's own count
  and paging include service accounts, so the backend reads the matching users 100 at a time (at most 100 pages),
  leaves the service accounts out, and takes the page and the total from what is left.

Alternatives: e-mail invitations through `execute-actions-email` (no mail server on the platform); delete without a
typed confirmation (too easy to hit by mistake); disable only, never delete (keeps stale accounts forever).

### 6. Guards

Applied in this order, each refusal recorded:
1. No session of its own → 401 (from `operator-sessions`).
2. Not a `Tenant-Admin` → `unauthorized`; Keycloak is not called.
3. User management off → `conflict` (`GET` answers `configured: false`).
4. Unknown role set → `invalid`.
5. A change by a caller whose token has no `sub` → `conflict`: without it XANA couldn't keep the caller from changing
   themselves. The tokens of `xana-operator` carry `sub` (DigitalTwin).
6. Target is a service account (`serviceAccountClientId` set) → `not_found`; such users are also left out of lists.
7. Target holds the realm role `Tenant-Admin` (effective, composites included), or is the caller, compared by the
   token's `sub` → `conflict`.
8. Target holds a role of the client `realm-management` directly (such as the installer's realm user with
   `manage-users`, or any realm administrator) → `conflict`.

The list marks the targets of 7 and 8 `readOnly`, and the UI shows them without controls.

### 7. The record, as in #166

A `UserAdminLog` beside `DeletionLog`: `note()` writes `user_admin {json}` at INFO whatever the log level, then a
background task stores the row in `user_admin_actions` (migration `012`): `at`, `operator_id`, `operator_username`,
`target_id`, `target_username`, `action` (`create`, `roles`, `disable`, `enable`, `reset_password`, `delete`),
`sets_before`, `sets_after` (JSONB), `roles_granted`, `roles_removed` (JSONB, every role mapped and unmapped as it
reads, such as `Factory-Admin on scorpio`, added as each mapping call succeeds, so a change that fails half way names
what it did), `outcome` (`succeeded`, `failed`, `refused`), `message`. `GET /api/users/actions` lists the latest 50. Passwords never reach `note()`: the function takes no field that could hold one.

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

### 10. The first password is set at the first sign-in, on the identity provider's page

A new user, and a user whose password was reset, holds a temporary password and the required action
`UPDATE_PASSWORD` (decision 5). Operators sign in on Keycloak's own page through the authorization code flow
(`operator-sessions`, decision 9), and Keycloak runs required actions there: the user signs in with the temporary
password, is asked for a new one, and is then sent back to XANA, signed in. XANA never sees either password. The
dialog that hands over a temporary password says that the user sets a new password at their first sign-in; nothing
links to the account page.

This replaces an earlier design for the password grant, which can't run a required action: Keycloak refused the
correct temporary password with 400 `invalid_grant` "Account is not fully set up", so XANA recognised that answer and
pointed the user to the realm's account page first. With the code flow that detour, its
setting and its refusal are gone.

Alternatives:
- *XANA asks for the new password and sets it*, with the admin client's `reset-password`: XANA would handle a user's
  own password, and the admin client, which acts only for a `Tenant-Admin` (decision 3), would act for any user
  holding a temporary password. Rejected.
- *No temporary password*: e-mail actions need a mail server the platform doesn't have (decision 5).

## Architectural implications

- `architecture.md` gains a Users area, a `/api/users/*` endpoint row, the `user_admin_actions` table, and in
  **Sign-in** the superuser role, the admin client and the first password set at the first sign-in. Conflict with `gh-21`'s open API: resolved by
  `operator-sessions`, on which this change depends; no other conflict with `architecture.md` or existing specs.
- XANA becomes a writer to the platform's identity provider. That widens what a compromised XANA backend can do (create
  users with the three role sets, or, using the secret directly, any non-admin role in the realm). Mitigated by the
  dedicated client, its minimal rights and the record.

## Risks / Trade-offs

- [A leaked `xana-user-admin` secret can assign any non-admin realm or client role, including `Tenant-Admin`, and
  `manage-users`] → the
  secret lives only in the platform's Secret and XANA's own; docs say how to rotate it (regenerate in Keycloak, re-run
  the DigitalTwin Job or update the Secret, redeploy XANA).
- [The installer's realm user also holds `manage-users` and can bypass XANA in Keycloak's console] → accepted; the
  installer is trusted, and the docs say so.
- [Role changes are read-modify-write; two superusers editing one user at once] → the last write wins; each change
  reads fresh mappings, and the record shows both.
- [A role change fails half way (added, but the removal refused)] → the answer and the record say `failed` with what
  was done; the list shows the user's real state.
- [Listing costs one plus two admin calls per user] → bounded by the page size; default 25.
- [A client role found through the admin console's search (`ui-ext`), which Keycloak doesn't document as a stable
  API] → it is the only way `manage-users` alone finds a client role; verified on Keycloak 25, and the fake Keycloak of
  the unit tests answers as it does. A Keycloak upgrade must be checked against it.
- [A disabled user keeps a valid access token until it expires] → their Keycloak sessions are ended, so XANA's next
  refresh fails and the session ends (at most one token lifetime).

## Migration Plan

1. Deploy the DigitalTwin change: the roles, the `xana-user-admin` client and Secret `keycloak-client-secret-xana-user-admin`.
2. Deploy `operator-sessions`.
3. Deploy this change with `keycloakUserAdminClientId: xana-user-admin`; the secret is looked up.
4. Rollback: empty `keycloakUserAdminClientId` turns user management off; users already created stay in Keycloak, and
   the migration's table stays (harmless).

## Open Questions

None.
