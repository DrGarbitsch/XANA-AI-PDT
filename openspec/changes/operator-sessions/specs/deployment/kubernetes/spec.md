# Spec Delta

## ADDED Requirements

### Requirement: The platform's service client by default
The default environment SHALL read `KEYCLOAK_SERVICE_CLIENT_SECRET` from the Secret `keycloak-client-secret-xana` (key `CLIENT_SECRET`) in the platform namespace. When `keycloakServiceClientId` is empty and that Secret is found, the backend SHALL receive `KEYCLOAK_SERVICE_CLIENT_ID=xana`. When it is not found and no ID is given, the backend SHALL receive neither, and deploying SHALL NOT stop for it.

#### Scenario: Platform with the client
- **WHEN** the chart is applied, `keycloakServiceClientId` is empty, and `keycloak-client-secret-xana` exists in the platform namespace
- **THEN** the backend's Secret holds `KEYCLOAK_SERVICE_CLIENT_SECRET`, its ConfigMap sets `KEYCLOAK_SERVICE_CLIENT_ID=xana`, and the secret is in no ConfigMap

#### Scenario: Platform without the client
- **WHEN** the chart is applied, `keycloakServiceClientId` is empty, and the Secret doesn't exist
- **THEN** the apply succeeds, neither variable is set, and `NOTES` says that machine events and live updates are off until the platform has the client

#### Scenario: Another client
- **WHEN** `keycloakServiceClientId` and its secret are given in the shell or the environment file
- **THEN** they win over the default and the lookup

#### Scenario: Without a cluster
- **WHEN** `helmfile -e default template` runs with `KUBECONFIG=/dev/null`
- **THEN** it renders, with no service client set
