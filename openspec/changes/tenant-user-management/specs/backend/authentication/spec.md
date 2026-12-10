## ADDED Requirements

### Requirement: Right to manage users
The session status SHALL say whether the signed-in operator may manage users, which needs the realm role named by `TENANT_ADMIN_ROLE` (default `Tenant-Admin`), and SHALL name that role. The role SHALL give no right on the factory's data by itself. Without a signed-in operator it SHALL say no.

#### Scenario: Tenant superuser
- **WHEN** the operator holds the realm role `Tenant-Admin`
- **THEN** the status says they may manage users, and names the realm role `Tenant-Admin`

#### Scenario: The role on a client
- **WHEN** the operator holds a client role named `Tenant-Admin` but not the realm role
- **THEN** the status says they may not manage users

#### Scenario: No data rights from it
- **WHEN** the operator holds only `Tenant-Admin`
- **THEN** the status says they may manage users, and may neither read nor change the factory's data

### Requirement: Sign-in while a password change is pending
When the identity provider refuses a sign-in because the account is not fully set up, as for the correct temporary password of a pending password change, the backend SHALL refuse it as `unauthorized` (401) with the reason `password_change_pending` and the account page's address, and SHALL start no session. It SHALL NOT take or set the new password itself. Every other refusal of the credentials SHALL stay the refusal of wrong credentials, without the reason or the address.

#### Scenario: The temporary password
- **WHEN** a user whose password change is pending signs in with the correct temporary password
- **THEN** the sign-in is refused as `unauthorized` with status 401 and the reason `password_change_pending`, saying "Your account is not fully set up: set your own password on the identity provider's account page first, then sign in here with it.", the answer gives the account page's address, no session exists and no cookie is set

#### Scenario: A wrong password while the change is pending
- **WHEN** that user signs in with a wrong password
- **THEN** the sign-in is refused saying "The username or password is not correct.", without the reason or the account page's address

#### Scenario: A disabled account
- **WHEN** a disabled user signs in, with the correct password or another
- **THEN** the sign-in is refused saying "The username or password is not correct."

#### Scenario: The user's own password
- **WHEN** the user has set their own password on the account page and signs in to XANA with it
- **THEN** the session is valid

### Requirement: The account page's address
The account page's address SHALL be `KEYCLOAK_ACCOUNT_URL` when it is set, and otherwise `KEYCLOAK_URL` followed by `/realms/<realm>/account`. `KEYCLOAK_ACCOUNT_URL` SHALL be an `http` or `https` address set only with `KEYCLOAK_URL`; otherwise the backend SHALL refuse to start.

#### Scenario: The address browsers reach
- **WHEN** `KEYCLOAK_URL` is `http://keycloak:8080`, a host only the backend reaches, and `KEYCLOAK_ACCOUNT_URL` is `http://localhost:8081/realms/iff/account`
- **THEN** the refusal gives `http://localhost:8081/realms/iff/account`

#### Scenario: Derived from the identity provider's address
- **WHEN** `KEYCLOAK_ACCOUNT_URL` is not set, `KEYCLOAK_URL` is `https://keycloak.example.org/auth` and the realm is `iff`
- **THEN** the refusal gives `https://keycloak.example.org/auth/realms/iff/account`

#### Scenario: Not a web address
- **WHEN** `KEYCLOAK_ACCOUNT_URL` is `javascript:alert(1)`
- **THEN** the backend refuses to start, saying that `KEYCLOAK_ACCOUNT_URL` must be an http or https address

#### Scenario: Without an identity provider
- **WHEN** `KEYCLOAK_ACCOUNT_URL` is set and `KEYCLOAK_URL` is not
- **THEN** the backend refuses to start with "KEYCLOAK_URL is required when KEYCLOAK_ACCOUNT_URL is set"
