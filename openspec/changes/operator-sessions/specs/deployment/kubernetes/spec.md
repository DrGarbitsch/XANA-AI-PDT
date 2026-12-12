# Spec Delta

## ADDED Requirements

### Requirement: The platform's service client by default
The default environment SHALL read `KEYCLOAK_SERVICE_CLIENT_SECRET` from the Secret `keycloak-client-secret-xana` (key `CLIENT_SECRET`) in the platform namespace. With sign-in on (`keycloakUrl` set), when `keycloakServiceClientId` is empty and that Secret is found, the backend SHALL receive `KEYCLOAK_SERVICE_CLIENT_ID=xana`. Without it and without an ID, the backend SHALL receive neither, and deploying SHALL NOT stop. With sign-in off, a found Secret SHALL be left out.

#### Scenario: Platform with the client
- **WHEN** the chart is applied with `keycloakUrl` set, `keycloakServiceClientId` empty, and `keycloak-client-secret-xana` in the platform namespace
- **THEN** the backend's Secret holds `KEYCLOAK_SERVICE_CLIENT_SECRET`, its ConfigMap sets `KEYCLOAK_SERVICE_CLIENT_ID=xana`, and the secret is in no ConfigMap

#### Scenario: Platform without the client
- **WHEN** the chart is applied, `keycloakServiceClientId` is empty, and the Secret doesn't exist
- **THEN** the apply succeeds, neither variable is set, and `NOTES` says that machine events and live updates are off until the platform has the client

#### Scenario: Sign-in off on a platform with the client
- **WHEN** the chart is applied with `keycloakUrl` empty and `keycloak-client-secret-xana` in the platform namespace
- **THEN** the apply succeeds and neither variable is set

#### Scenario: Another client
- **WHEN** `keycloakServiceClientId` and its secret are given in the shell or the environment file
- **THEN** they win over the default and the lookup

#### Scenario: Without a cluster
- **WHEN** `helmfile -e default template` runs with `KUBECONFIG=/dev/null`
- **THEN** it renders, with no service client set

### Requirement: Session limits in the chart
The default environment SHALL set `SESSION_IDLE_TIMEOUT_S` (`sessionIdleTimeoutS`, 28800) and `SESSION_MAX_LIFESPAN_S` (`sessionMaxLifespanS`, 86400) for the backend, matching the platform realm's session limits, and an environment file SHALL be able to change them.

#### Scenario: Defaults
- **WHEN** `helmfile -e default template` runs without either key changed
- **THEN** the backend's ConfigMap sets `SESSION_IDLE_TIMEOUT_S=28800` and `SESSION_MAX_LIFESPAN_S=86400`

#### Scenario: Changed
- **WHEN** an environment file sets `sessionIdleTimeoutS: 3600`
- **THEN** the backend's ConfigMap sets `SESSION_IDLE_TIMEOUT_S=3600`
