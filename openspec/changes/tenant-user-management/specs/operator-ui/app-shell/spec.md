## MODIFIED Requirements

### Requirement: Main navigation
The header SHALL show the product name and a navigation entry for each area: Dashboard, Active incidents, Data explorer, Alerts, Incident history, Dataspace, Flink and System, and Users for an operator the session status names a tenant superuser, with the current area marked.

#### Scenario: Navigate between areas
- **WHEN** the operator selects a navigation entry
- **THEN** that area is shown and its entry is marked as current, both visually and for assistive technology

#### Scenario: Flink entry
- **WHEN** the operator selects Flink
- **THEN** the Flink area is shown at `/flink`

#### Scenario: Users entry
- **WHEN** a tenant superuser selects Users
- **THEN** the Users area is shown at `/users`

#### Scenario: No Users entry
- **WHEN** the signed-in operator is not a tenant superuser, or sign-in is off
- **THEN** the navigation has no Users entry

## ADDED Requirements

### Requirement: Setting one's own password first
When the backend refuses a sign-in because the user must still set their own password, the sign-in screen SHALL stay open and say so instead of the message for wrong credentials, with a link to the identity provider's account page that the backend gave, opened in a new tab, where the user sets their password; XANA SHALL NOT ask for the new password itself. Only an `http` or `https` address SHALL be shown as a link.

#### Scenario: First sign-in with the temporary password
- **WHEN** a user signs in with the temporary password they were given
- **THEN** the sign-in screen says "Your account is not fully set up: set your own password on the identity provider's account page first, then sign in here with it." with a link *Set your password* to the account page, and no other message

#### Scenario: Signing in after setting it
- **WHEN** the user has followed the link, set their own password there, and signs in on the same screen with it
- **THEN** the application opens on the screen that was requested

#### Scenario: Wrong password
- **WHEN** the sign-in is refused for wrong credentials
- **THEN** the screen says that the username or password is not correct, and shows no link to the account page
