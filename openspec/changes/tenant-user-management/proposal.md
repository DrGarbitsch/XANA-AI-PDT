# Proposal

Issue: (to be opened upstream; the change ID becomes `gh-<n>-tenant-user-management`)

## Why

Every operator account of a XANA installation is created by hand in the platform's Keycloak today, by someone with the
Keycloak administrator's password, and the roles XANA checks (`Factory-Admin`, `Factory-Reader`, `kms-admin`) are
assigned there, one client at a time. A factory needs one person of its own, a **tenant superuser**, who creates its
operators in the XANA UI and gives them exactly the rights XANA knows, without access to Keycloak's administration.

## What Changes

- **A tenant superuser.** The realm role `Tenant-Admin` (setting `TENANT_ADMIN_ROLE`) may manage the users of the
  platform's realm in XANA. The tenant is the realm: one realm is one factory. The role gives no right on the
  factory's data by itself. The platform's installer has it (the DigitalTwin Keycloak chart gives it to the
  installer's realm user); XANA never assigns it.
- **Three assignable roles, and nothing else.** The UI offers bundles, and the backend refuses anything outside them:
  - *Factory-Admin*: `Factory-Admin` on the platform's client (`KEYCLOAK_CLIENT_ID`, `scorpio`) and on the
    knowledge-base client (`KEYCLOAK_FUSEKI_CLIENT_ID`, `fuseki`);
  - *Factory-Reader*: `Factory-Reader` on both clients;
  - *KMS deployer*: the realm role `kms-admin` (`KMS_ADMIN_ROLE`).
- **User management routes** under `/api/users`: list and search users with paging, create a user with a one-time
  temporary password that must be changed at first sign-in, change a user's roles, disable and enable, reset the
  password, and delete after confirmation. Every route checks that **the request's own operator** holds
  `Tenant-Admin` before anything is asked of Keycloak. Users with `Tenant-Admin`, the caller included, are read-only;
  service accounts are not listed.
- **A dedicated Keycloak client for it.** The backend calls Keycloak's admin API as the service account of the
  confidential client `xana-user-admin` (`KEYCLOAK_USER_ADMIN_CLIENT_ID`, `KEYCLOAK_USER_ADMIN_CLIENT_SECRET`), which
  holds only `view-users`, `query-users`, `manage-users`, `view-clients` and `view-realm`. Without it, user management
  is shown as not configured.
- **The first password on the identity provider's account page.** XANA signs in with the password grant, which
  Keycloak refuses with "Account is not fully set up" while the temporary password must still be changed. XANA
  recognises that answer and tells the user to set their own password on the realm's account page first, with a link
  (`KEYCLOAK_ACCOUNT_URL`, by default `KEYCLOAK_URL` + `/realms/<realm>/account`); the dialog that hands over a
  temporary password says the same. XANA never handles the user's new password.
- **A record.** Every change and every refusal is recorded as in #166: a log line `user_admin {json}` always, and a row
  in the memory database where there is one, never with a password or token; the latest 50 are shown.
- **A Users area** in the UI, offered in the navigation to a `Tenant-Admin` only.
- **Chart and local environment.** The chart passes the new settings and reads the client's secret from the
  platform's Secret `keycloak-client-secret-xana-user-admin`. The local realm gets the roles, the `fuseki` client
  roles, the `xana-user-admin` client and a tenant superuser for tests.
- **Documentation**: how the first `Tenant-Admin` exists, how a `Tenant-Admin` assigns the three roles in XANA, and
  how to assign them in Keycloak by hand.

## Capabilities

### New Capabilities
- `backend/user-admin-api`: the user management routes, who may use them, the role bundles, the lifecycle of a user,
  the guards and the record.
- `operator-ui/user-management`: the Users area: the list, creating a user and handing over its temporary password,
  changing roles, disabling, resetting and deleting, and the record.

### Modified Capabilities
- `backend/authentication`: ADDED **Right to manage users** (the session status says whether the operator is a
  `Tenant-Admin`), **Sign-in while a password change is pending** and **The account page's address**.
- `backend/service-runtime`: ADDED **User management settings** (set together, kept secret).
- `operator-ui/app-shell`: MODIFIED **Main navigation** (a Users entry for a `Tenant-Admin`); ADDED **Setting one's
  own password first** (the sign-in screen links to the account page).
- `deployment/kubernetes`: ADDED **User management in the chart** and **The identity provider's account page in the
  chart** (`keycloakAccountUrl`).
- `backend/local-environment`: ADDED **Local realm for user management**.

## Impact

- **Depends on** the change `operator-sessions` (each request is resolved to its own operator's session, and every
  `/api` call checks that operator) and on the DigitalTwin change `keycloak-xana-user-management` (the realm roles
  `Tenant-Admin` and `kms-admin`, the `xana-user-admin` client and its Secret, on new and on running platforms).
  Without `operator-sessions` the check "the caller is a `Tenant-Admin`" would only say that some `Tenant-Admin`
  signed in to the backend.
- **Backend:** `backend/app/api/users.py` (new), `backend/app/users/` (new: the admin client, the bundles, the record),
  `backend/app/config.py` (settings), `backend/app/auth.py` (the right in the session status, the refusal of a
  pending password change),
  `backend/migrations/012_user_admin_actions.sql` (new), `backend/keycloak/realm-iff.json`, `backend/compose.yaml`,
  `backend/.env.example`, `backend/README.md`.
- **Frontend:** `frontend/src/features/users/` (new), the navigation and the sign-in screen in `frontend/src/app/`,
  `frontend/src/data/`
  (interface, backend and mock sources).
- **Helm:** `helm/environment/default.yaml`, the chart's ConfigMap, Secret and checks, `helm/envs/iff-cluster.sh`,
  `helm/README.md`.
- **No new runtime dependency**: the admin API is called with the HTTP client the backend already uses.
- **Affected sections of architecture.md:**
  - the table of UI areas (a Users row) and the main navigation;
  - the table of endpoints (a `/api/users/*` row);
  - the memory database's schema (`user_admin_actions`);
  - the **Sign-in** paragraph (the superuser role and the admin client);
  - the **Sign-in** paragraph also: the first password is set on the identity provider's account page;
  - the configuration listing (`TENANT_ADMIN_ROLE`, `KEYCLOAK_FUSEKI_CLIENT_ID`, `KEYCLOAK_USER_ADMIN_CLIENT_*`,
    `KEYCLOAK_ACCOUNT_URL`).

## Out of Scope

- Several tenants in one realm (groups, Keycloak organisations) and per-user factory claims.
- Creating, changing or removing a `Tenant-Admin` in XANA; that stays with the installer.
- Invitations by e-mail (the platform has no mail server configured); self-service registration and password
  recovery.
- Changing a password in XANA, the first one included: the identity provider's account page does it.
- `Factory-Writer` and roles of other clients (Alerta, the fusion backend, MQTT).
- Creating the roles and the `xana-user-admin` client in Keycloak: the DigitalTwin change does that.
- Keycloak's own admin events; per-operator sessions themselves (`operator-sessions`).
