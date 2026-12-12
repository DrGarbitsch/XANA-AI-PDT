# Spec Delta

## MODIFIED Requirements

### Requirement: Sign-in when authentication is enabled
When the data source reports that authentication is enabled and this browser has no valid session, the UI SHALL show a sign-in screen instead of the application, naming the identity provider it signs in to.

#### Scenario: No session
- **WHEN** authentication is enabled and no session exists
- **THEN** the sign-in screen is shown with username and password fields and no application navigation

#### Scenario: Successful sign-in
- **WHEN** the operator submits valid credentials
- **THEN** the application opens on the screen that was requested

#### Scenario: Failed sign-in
- **WHEN** the operator submits invalid credentials or the identity provider cannot be reached
- **THEN** the sign-in screen stays open and shows a message that distinguishes wrong credentials from an unreachable provider

#### Scenario: Authentication disabled
- **WHEN** the data source reports that authentication is disabled
- **THEN** the application opens without a sign-in screen

#### Scenario: Another browser
- **WHEN** an operator is signed in in one browser, and the UI is opened in another browser
- **THEN** the other browser shows the sign-in screen, and nothing of the first operator's session

### Requirement: Session expiry
The UI SHALL re-check the session periodically and return to the sign-in screen when the session is no longer valid, and also as soon as any request of the UI is refused because there is no valid session.

#### Scenario: Session expires while working
- **WHEN** a periodic session check reports that the session is no longer valid
- **THEN** the sign-in screen is shown, and after signing in again the operator returns to the same screen

#### Scenario: A request refused for want of a session
- **WHEN** a request of the UI is answered 401 because the session ended, for example after a backend restart
- **THEN** the sign-in screen is shown at once, and after signing in again the operator returns to the same screen

#### Scenario: A session ended by its limits
- **WHEN** the backend says the session ended after the time without activity, or after the longest time a session may last
- **THEN** the sign-in screen says so, naming the time, for example "Your session ended after 8 hours without activity. Sign in again." or "Your session ended 24 hours after you signed in. Sign in again."

### Requirement: Sign-out
The UI SHALL let the operator sign out from the user menu, which ends the session of this browser only.

#### Scenario: Sign out
- **WHEN** the operator chooses sign-out
- **THEN** the session is ended and the sign-in screen is shown

#### Scenario: Other browsers stay signed in
- **WHEN** an operator signs out in one browser, while another operator works in a second browser
- **THEN** the second browser stays signed in and keeps working
