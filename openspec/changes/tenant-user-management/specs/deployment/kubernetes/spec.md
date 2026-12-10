## ADDED Requirements

### Requirement: User management in the chart
The chart SHALL pass `keycloakUserAdminClientId`, `tenantAdminRole` and `keycloakFusekiClientId` as configuration, and `KEYCLOAK_USER_ADMIN_CLIENT_SECRET` as a secret, read when not given from the platform's Secret `keycloak-client-secret-xana-user-admin` (key `CLIENT_SECRET`) in `platformNamespace`, and SHALL stop the render when only one of the client's ID and secret is there.

#### Scenario: On a platform with the client
- **WHEN** `keycloakUserAdminClientId` is `xana-user-admin` and the platform has the Secret `keycloak-client-secret-xana-user-admin`
- **THEN** the backend's Secret holds `KEYCLOAK_USER_ADMIN_CLIENT_SECRET` from it, and its ConfigMap holds the ID, `TENANT_ADMIN_ROLE` and `KEYCLOAK_FUSEKI_CLIENT_ID`

#### Scenario: Only the ID
- **WHEN** the ID is set and no secret is given or found
- **THEN** the render stops with the backend's message "KEYCLOAK_USER_ADMIN_CLIENT_ID and KEYCLOAK_USER_ADMIN_CLIENT_SECRET must be set together"

#### Scenario: Off by default
- **WHEN** `keycloakUserAdminClientId` is empty
- **THEN** no user management client setting is passed, and nothing is looked up for it

#### Scenario: The cluster secrets helper
- **WHEN** `helm/envs/iff-cluster.sh` is sourced on a platform with that Secret
- **THEN** it exports `KEYCLOAK_USER_ADMIN_CLIENT_SECRET` from it

### Requirement: The identity provider's account page in the chart
The chart SHALL pass `keycloakAccountUrl` as `KEYCLOAK_ACCOUNT_URL` when it is set, and nothing when it is empty, so that the backend derives the account page from `keycloakUrl`, which the chart already takes as browsers reach it.

#### Scenario: Given
- **WHEN** `keycloakAccountUrl` is `https://login.example.org/auth/realms/iff/account`
- **THEN** the backend's ConfigMap holds `KEYCLOAK_ACCOUNT_URL` with that address

#### Scenario: Empty by default
- **WHEN** `keycloakAccountUrl` is empty
- **THEN** the ConfigMap holds no `KEYCLOAK_ACCOUNT_URL`

#### Scenario: Without sign-in
- **WHEN** `keycloakAccountUrl` is set and `keycloakUrl` is empty
- **THEN** the render stops with the backend's message "KEYCLOAK_URL is required when KEYCLOAK_ACCOUNT_URL is set"
