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
