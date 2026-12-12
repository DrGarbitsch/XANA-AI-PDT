# Tasks

Prerequisites: the change `operator-sessions` is implemented (each request has its own operator), and the DigitalTwin
change `keycloak-xana-user-management` provides the roles and the `xana-user-admin` client on the platform.

## 1. Settings and the superuser's right

- [x] 1.1 Add `KEYCLOAK_USER_ADMIN_CLIENT_ID`, `KEYCLOAK_USER_ADMIN_CLIENT_SECRET`, `TENANT_ADMIN_ROLE` and `KEYCLOAK_FUSEKI_CLIENT_ID` to `backend/app/config.py` with the pair checks, and to `backend/.env.example`. Verify with `test_config.py` cases for every scenario of *User management settings*, including that `Settings` never prints the secret.
- [x] 1.2 Add the right to manage users to the session status (realm role only) (design 2). Verify with `test_auth.py` cases for every scenario of *Right to manage users*.

## 2. Keycloak admin client

- [x] 2.1 Add the admin client (`backend/app/users/keycloak_admin.py`): client-credentials token kept in memory until 30 s before expiry, users list/count/search, create, update, reset-password, logout, delete, role lookups by name and role mappings, with the error mapping of design 9. Verify with unit tests against an `httpx.MockTransport` Keycloak covering each call, token reuse and refresh, each mapped error, and that no log line or exception text holds the token or Keycloak's body.
- [x] 2.2 Add the role sets (design 4): resolution by name, held / partial / none, and the add/remove plan for a change that leaves other roles alone. Verify with unit tests for *Assignable roles* and *Role sets held*, including a missing `kms-admin` and a user with `Factory-Writer`.

## 3. User management routes

- [x] 3.1 Add `/api/users` with the guards of design 6 in their order, using the request's own operator from `operator-sessions`. Verify with route tests for every scenario of *Only a tenant superuser* and *Off when not configured*, asserting that the mock Keycloak receives no request on a refusal.
- [x] 3.2 List and search with paging, hiding service accounts. Verify with route tests for *List and search users* (130 users, search, a service account).
- [x] 3.3 Create with a generated temporary password, `UPDATE_PASSWORD` and the role sets, deleting the user again when a later step fails. Verify with route tests for *Create a user* and *The temporary password* (length, alphabet, only in the creation answer; a log capture at DEBUG holds no password).
- [x] 3.4 Change roles, disable (ending sessions), enable, reset (ending sessions) and delete with the typed confirmation. Verify with route tests for *Change a user's roles*, *Disable and enable a user*, *Reset a user's password* and *Delete a user*.
- [x] 3.5 Refuse every change to a tenant superuser and to oneself. Verify with route tests for *Tenant superusers are read-only*.
- [x] 3.6 Add security route tests, written before 3.1 to 3.5: (a) granting a role outside the allowlist (`Factory-Writer`, `Tenant-Admin`, `realm-admin`, `manage-users`, an unknown name, a role of another client) is refused by the backend with the mock Keycloak set to accept every role mapping, as `xana-user-admin`'s `manage-users` would, and the mock receives no role-mapping request; (b) every `/api/users` route and method, read and change alike, refuses a caller without `Tenant-Admin` (no session, Factory-Admin, Factory-Reader, kms-admin, `Tenant-Admin` only as a client role) before any request to the mock; (c) a Tenant-Admin can't be created (a creation naming `Tenant-Admin`) or changed, disabled, reset or deleted through the API, the caller included. Verify that the tests fail before the guards and pass after them, and that a parametrised list of routes fails the test when a new route is added without being listed.
- [x] 3.7 Map the identity provider's failures. Verify with route tests for *The identity provider's answers*.

## 4. The record

- [x] 4.1 Add `UserAdminLog` and migration `012_user_admin_actions.sql`, write a record for every change and refusal, and list the latest 50 at `GET /api/users/actions` (design 7). Verify with unit tests for *The record of user management* and *Listing the record*, against a database (as `test_deletions_real.py`), and `test_migrate.py` for the new migration.

## 5. Operator UI

- [x] 5.1 Add `listUsers`, `createUser`, `setUserRoles`, `disableUser`, `enableUser`, `resetUserPassword`, `deleteUser` and `listUserActions` to the data interface, the backend source and the mock source (in-memory users), with the backend fixtures and `frontend/docs/data-interface.md`. Verify with the interface and shape tests.
- [x] 5.2 Add the Users entry to the navigation for a tenant superuser. Verify with component tests for every scenario of the modified *Main navigation*.
- [x] 5.3 Add the Users area (`frontend/src/features/users/`): list, search, paging, role sets with partial ones, the not-configured and no-role states, tenant superusers without controls. Verify with component tests for *Users area*, *Only for a tenant superuser*, *Not configured*, *Role sets shown as XANA knows them* and *Tenant superusers can't be changed here*.
- [x] 5.4 Add *New user…* with the one-time password dialog and *Copy*, role changes, *Disable*/*Enable*, *Reset password…*, *Delete…* with the typed username, the refusals and the record list. Verify with component tests for *Create a user*, *Change a user's roles*, *Disable, enable, reset and delete*, *A refusal is shown* and *The record*, and an accessibility check of the dialogs (axe, as `accessibility.spec.js`).

## 6. Local environment, chart and documents

- [x] 6.1 Extend `backend/keycloak/realm-iff.json`: realm roles `Tenant-Admin` and `kms-admin`, the `fuseki` client with `Factory-Admin` and `Factory-Reader`, the `xana-user-admin` development client with exactly the five `realm-management` roles, a tenant superuser test user; document the settings in `backend/README.md`. Verify with the scenarios of *Local realm for user management* by starting compose with `--profile auth` and inspecting the service account's roles.
- [x] 6.2 Pass the settings in the chart, add the `secretLookups` entry for `keycloak-client-secret-xana-user-admin`, the render check, the `envs/iff-cluster.sh` export, and the keys in `default.yaml`. Verify with the chart's render tests for every scenario of *User management in the chart* and the committed-secret check.
- [x] 6.3 Document in `helm/README.md` and `backend/README.md`: how the first `Tenant-Admin` exists (the installer's realm user, from the DigitalTwin chart), how a `Tenant-Admin` assigns Factory-Admin, Factory-Reader and KMS deployer in XANA, which Keycloak roles each set consists of and how to assign them by hand in Keycloak, how a new user sets the first password on the identity provider's account page (and `KEYCLOAK_ACCOUNT_URL`), and how to rotate the `xana-user-admin` secret. Verify by following the documented steps on the local environment.
- [x] 6.4 Update `architecture.md`: the Users row in the UI areas and the navigation, the `/api/users/*` endpoint row, the `user_admin_actions` table, the superuser role, the admin client and the first password on the account page under **Sign-in**, and the configuration listing. Verify by reading them against the delta specs.

## 7. End to end and checks

- [x] 7.1 Add `frontend/e2e/backend/users.spec.js` (run with `XANA_E2E_SIGNIN=1` against the local Keycloak): the tenant superuser creates a user with Factory-Reader, the new user's sign-in to XANA with the temporary password says to set their own password first and links to the account page, the test follows the link, sets a new password there and signs in to XANA with it, its token carries `Factory-Reader` on `scorpio` and `fuseki`, the superuser gives it KMS deployer, disables it (sign-in refused), enables, resets it (the old password refused, a new one set on the account page) and deletes it, and a Factory-Admin without `Tenant-Admin` sees no Users entry and gets 403/`unauthorized` from `/api/users` and stays signed in. Verify that it passes locally.
- [x] 7.2 Verify on a platform deployment (k3d, only with Marcel's OK): the installer's realm user as `Tenant-Admin` creates a user with each role set, the user reads data (Factory-Reader), changes it (Factory-Admin) and deploys a KMS package (KMS deployer), and the existing test users `xana-role-admin` and `xana-role-reader` are untouched.
- [x] 7.3 Run the linters, the backend and frontend tests and the production build, and measure the coverage of the changed code. Verify that all pass and the coverage is above 80 %.

## 8. The first password on the account page (superseded by section 9)

Implemented with the password grant, then replaced when sign-in moved to the identity provider's page
(`operator-sessions` decision 9).

- [x] 8.1 `KEYCLOAK_ACCOUNT_URL` and the refusal `password_change_pending` (removed again in 9.1)
- [x] 8.2 The account page's address in the answers of creating a user and resetting a password (removed again in 9.2)
- [x] 8.3 The *Set your password* link on the sign-in screen and in the password dialog (removed again in 9.3)
- [x] 8.4 `keycloakAccountUrl` in the chart and `KEYCLOAK_ACCOUNT_URL` in compose (removed again in 9.4)

## 9. The first password at the first sign-in (design 10)

- [ ] 9.1 Remove `KEYCLOAK_ACCOUNT_URL` and the refusal of a pending password change from the backend (settings, `.env.example`, compose); verify with `test_config.py` and `test_auth.py`
- [ ] 9.2 Creating a user and resetting a password answer `{user, temporaryPassword}` without an account page; verify with route tests for *The temporary password*
- [ ] 9.3 The password dialog says that the user sets a new password at their first sign-in, without a link; remove the account page from the data interface, the mock source and the recorded fixtures; verify with component tests for *Create a user* and *Disable, enable, reset and delete*, written first, and the shape tests
- [ ] 9.4 Remove `keycloakAccountUrl` from the chart (the retired keys stop a render that still sets it), its render check and the READMEs; verify with `check_render.py` and `check_values.py`
- [ ] 9.5 `frontend/e2e/backend/users.spec.js`: the new user's first sign-in on Keycloak's page sets a new password there and lands in XANA; verify locally against the compose `auth` profile where possible
- [ ] 9.6 `openspec validate tenant-user-management --strict` passes

## Workflow follow-up

- Order: DigitalTwin `keycloak-xana-user-management` first (it creates the clients and roles), then `operator-sessions`, then `tenant-user-management`, on k3d and upstream alike; this change is the third.
- Upstream phase: wagmarcel opens the issue; the change is renamed to `gh-<n>-tenant-user-management` and its first line set to `Issue: #<n>`; pankaj-kumar42 opens the spec Pull Request, bhavana101010 reviews, approves and merges.
- Archive the change after its Pull Request is merged.
