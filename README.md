# Authentication Service

## What It Does

This project is a backend authentication service.

It allows a client to:

- register a user account
- log in with email and password
- maintain a server-side authenticated session
- retrieve the currently authenticated user
- log out and invalidate the session

The system uses PostgreSQL for user and session persistence, Argon2id for password hashing, cryptographically secure random session tokens, and CSRF protection for authenticated state-changing requests.

The implementation intentionally uses Java's built-in `HttpServer` and JDBC rather than Spring Security so the authentication mechanisms remain explicit and inspectable.

## Technology

- Java 21
- Maven
- Java `HttpServer`
- Jackson
- JDBC
- PostgreSQL
- Password4j
- Argon2id
- JUnit 5
- Testcontainers

## API

### POST /register

Creates a new user.

Example request:

```json
{
  "email": "alice@example.com",
  "password": "secret123"
}
```

Success:

```text
201 Created
```

Possible errors:

- `400 Bad Request` — malformed JSON, JSON `null`, missing email, or missing password
- `409 Conflict` — email already exists
- `405 Method Not Allowed` — request method is not `POST`

Email addresses are normalized by trimming whitespace and converting them to lowercase before persistence.

### POST /login

Authenticates a user and creates a new server-side session.

Example request:

```json
{
  "email": "alice@example.com",
  "password": "secret123"
}
```

Success:

```text
200 OK
```

A successful login returns two cookies.

Session cookie:

```text
session=<raw-session-token>; HttpOnly; Secure; SameSite=Lax; Path=/
```

CSRF cookie:

```text
csrf=<raw-csrf-token>; Secure; SameSite=Lax; Path=/
```

Possible errors:

- `400 Bad Request` — malformed JSON, JSON `null`, missing email, or missing password
- `401 Unauthorized` — invalid credentials
- `405 Method Not Allowed` — request method is not `POST`

Unknown email addresses and incorrect passwords produce the same authentication failure.

### GET /me

Returns the currently authenticated user.

The request must include:

```text
Cookie: session=<raw-session-token>
```

Example success response:

```json
{
  "id": 1,
  "email": "alice@example.com"
}
```

Possible errors:

- `401 Unauthorized` — session is missing, invalid, idle-expired, or absolute-expired
- `405 Method Not Allowed` — request method is not `GET`

A successful authentication may extend the session's sliding idle expiration.

### POST /logout

Invalidates the current session.

An authenticated logout requires:

```text
Cookie: session=<raw-session-token>
```

and:

```text
X-CSRF-Token: <raw-csrf-token>
```

Success:

```text
204 No Content
```

The response clears both authentication cookies.

If the session is already missing or invalid, logout remains idempotent and returns `204`.

Possible error:

- `403 Forbidden` — an authenticated session exists but the CSRF token is missing or incorrect
- `405 Method Not Allowed` — request method is not `POST`

## Architecture

The application is divided into HTTP, service, security, domain, and persistence components.

```text
Client
  |
  v
Java HttpServer
  |
  +--> RegisterHandler
  |      |
  |      v
  |    RegistrationService
  |
  +--> LoginHandler
  |      |
  |      v
  |    LoginService
  |
  +--> MeHandler
  |      |
  |      v
  |    CurrentUserService
  |
  +--> LogoutHandler
         |
         +--> SessionAuthenticator
         +--> CsrfVerifier
         +--> LogoutService

Services
  |
  +--> UserRepository --------> PostgreSQL
  |
  +--> SessionRepository -----> PostgreSQL
  |
  +--> PasswordHasher --------> Argon2id
  |
  +--> SecureTokenGenerator
  |
  +--> SecureTokenHasher
```

### Component Responsibilities

- `RegisterHandler` maps registration HTTP requests to the registration service.
- `LoginHandler` maps login requests and creates authentication cookies.
- `MeHandler` resolves the currently authenticated user.
- `LogoutHandler` authenticates the session, verifies CSRF, invalidates the session, and clears cookies.
- `RegistrationService` normalizes registration input and hashes passwords.
- `LoginService` verifies credentials and creates sessions.
- `SessionAuthenticationService` validates sessions and manages sliding idle expiration.
- `CurrentUserService` resolves the authenticated user.
- `LogoutService` invalidates persisted sessions.
- `CsrfVerifier` validates the CSRF token associated with the session.
- `JdbcUserRepository` persists user records in PostgreSQL.
- `JdbcSessionRepository` persists and validates session records.
- `Argon2PasswordHasher` handles password hashing and verification.
- `LimitedPasswordHasher` limits how many passwords are hashed at the same time.
- `SecureRandomTokenGenerator` creates high-entropy authentication tokens.
- `Sha256SecureTokenHasher` hashes session and CSRF tokens before persistence.

## Request Flows

### Register

```text
POST /register
↓
parse JSON
↓
validate email and password
↓
normalize email
↓
hash password with Argon2id
↓
insert user into PostgreSQL
↓
201 Created
```

PostgreSQL provides the authoritative unique constraint on user email.

A duplicate email is translated into:

```text
409 Conflict
```

### Login

```text
POST /login
↓
parse JSON
↓
normalize email
↓
find user
↓
verify Argon2id password hash
↓
generate random session token
↓
generate independent random CSRF token
↓
SHA-256 both tokens
↓
store hashed session state in PostgreSQL
↓
return raw tokens as cookies
↓
200 OK
```

The raw session credential is never stored directly in PostgreSQL.

### Authenticated Request

```text
GET /me
↓
read session cookie
↓
hash raw session token
↓
find valid PostgreSQL session
↓
check idle expiration
↓
check absolute expiration
↓
extend idle expiration if appropriate
↓
load user
↓
200 OK
```

### Logout

```text
POST /logout
↓
read session cookie
↓
authenticate session
↓
read X-CSRF-Token
↓
verify CSRF token
↓
delete session from PostgreSQL
↓
clear session + CSRF cookies
↓
204 No Content
```

After logout, the old session token no longer authenticates successfully.

## Authentication Security

### Password Hashing

Passwords are stored using Argon2id.

```text
raw password
↓
Argon2id
↓
password hash
↓
PostgreSQL
```

Passwords are low-entropy human-created secrets, so they require a deliberately expensive password-hashing algorithm.

The application also performs verification against a dummy password hash when an email does not exist.

This reduces observable timing differences between:

```text
unknown user
```

and:

```text
known user + incorrect password
```

### Session Tokens

Session identifiers are generated from 32 bytes of cryptographically secure randomness.

The client receives the raw token.

PostgreSQL stores only:

```text
SHA-256(raw session token)
```

The raw bearer credential therefore does not exist directly in the session table.

### CSRF Tokens

Login also creates an independent random CSRF token.

The client receives the raw CSRF token while PostgreSQL stores only:

```text
SHA-256(raw CSRF token)
```

Authentication and CSRF protection therefore use different credentials.

### Session Expiration

Sessions use two expiration boundaries:

```text
idle timeout      = 30 minutes
absolute lifetime = 8 hours
```

The idle timeout uses sliding expiration.

The absolute expiration is a hard maximum that activity cannot extend beyond.

```text
created
   |
   +--------------------------> absolute expiration
   |
   +---- idle expiration

authenticated activity
        |
        └── may extend idle expiration
            but never beyond absolute expiration
```

### Concurrent Session Renewal

Session idle expiration must be monotonic:

```text
new expiration >= current expiration
```

An older concurrent request must not shorten a session already extended by a newer request.

The service layer avoids applying an older expiration to the domain object.

The PostgreSQL repository additionally updates with:

```sql
GREATEST(idle_expires_at, ?)
```

This prevents stale writes arriving out of order from moving persisted session state backward.

### Cookie Security

The session cookie uses:

```text
HttpOnly
Secure
SameSite=Lax
Path=/
```

The CSRF cookie uses:

```text
Secure
SameSite=Lax
Path=/
```

The CSRF cookie is deliberately not `HttpOnly` because the client must be able to read the token and send it as:

```text
X-CSRF-Token
```

for protected state-changing requests.

## Failure Behavior

The service handles authentication failures according to their security meaning.

| Situation | Behavior |
|---|---|
| Malformed JSON | `400 Bad Request` |
| JSON `null` request | `400 Bad Request` |
| Missing email/password | `400 Bad Request` |
| Duplicate registration email | `409 Conflict` |
| Unknown login email | `401 Unauthorized` |
| Incorrect password | `401 Unauthorized` |
| Missing session | `401 Unauthorized` |
| Expired/invalid session | `401 Unauthorized` |
| Missing/incorrect CSRF token on authenticated logout | `403 Forbidden` |
| Logout with no valid session | Clear cookies and return `204 No Content` |

### Why Login Failures Are Deliberately Generic

The login endpoint does not reveal whether an email address exists.

Both:

```text
unknown email
```

and:

```text
incorrect password
```

result in:

```text
401 Unauthorized
```

This avoids exposing account existence through the HTTP response.

The application also performs dummy password verification for unknown accounts to reduce timing differences between the two failure paths.

## Configuration

The application reads runtime configuration from environment variables.

### Database

| Variable | Default | Required |
|---|---|---|
| `DB_HOST` | `127.0.0.1` | No |
| `DB_PORT` | `5433` | No |
| `DB_NAME` | `authentication_service` | No |
| `DB_USER` | `postgres` | No |
| `DB_PASSWORD` | none | Yes |

`DB_PASSWORD` is required and has no hard-coded default.

If PostgreSQL uses the standard `5432` port:

```powershell
$env:DB_PORT = "5432"
```

### HTTP Server

| Variable | Default |
|---|---|
| `SERVER_PORT` | `8080` |

The application listens on:

```text
http://localhost:8080
```

by default.

### HTTPS Boundary

The Java `HttpServer` does not terminate TLS.

Authentication cookies use the `Secure` attribute, so a realistic browser deployment requires HTTPS at the public boundary.

Example deployment:

```text
Browser
↓
HTTPS
↓
Reverse Proxy / Load Balancer
↓
Java Authentication Service
```

The reverse proxy or equivalent infrastructure is responsible for public TLS termination.

The service should not be exposed directly to the public internet over plain HTTP.

## Running Locally

### Requirements

- Java 21
- Maven
- PostgreSQL

Docker is additionally required to run the integration test suite.

### PostgreSQL

Create a database:

```text
authentication_service
```

Apply the schema:

```text
src/main/resources/schema.sql
```

Set the required password:

```powershell
$env:DB_PASSWORD = "<your-local-password>"
```

If PostgreSQL runs on `5432`:

```powershell
$env:DB_PORT = "5432"
```

### Start the Application

Run:

```text
com.hao.auth.Main
```

from your IDE.

By default, the backend listens on:

```text
http://localhost:8080
```

The plain HTTP listener is suitable for backend development and non-browser protocol testing.

Browser usage with the application's `Secure` cookies requires HTTPS at the external boundary.

### Example Requests

Register:

```powershell
Invoke-WebRequest `
    -Method Post `
    -Uri "http://localhost:8080/register" `
    -ContentType "application/json" `
    -Body '{"email":"alice@example.com","password":"secret123"}'
```

Login:

```powershell
Invoke-WebRequest `
    -Method Post `
    -Uri "http://localhost:8080/login" `
    -ContentType "application/json" `
    -Body '{"email":"alice@example.com","password":"secret123"}'
```

A successful login returns session and CSRF cookies.

## Testing

The project uses JUnit 5 and Testcontainers.

Run the complete automated test suite with:

```powershell
mvn test
```

Docker must be running because database-backed integration tests use a disposable PostgreSQL container.

The test suite does not require:

```text
a developer DB_PASSWORD
a locally running PostgreSQL test database
a fixed PostgreSQL host port
```

The disposable test database is initialized from the real application schema.

The focused tests cover important authentication behavior, including:

- Argon2id hashing and password verification
- secure random token generation
- token hashing
- registration and email normalization
- duplicate-email handling
- login success and invalid credentials
- hashed session persistence
- session idle expiration
- session absolute expiration
- monotonic concurrent session renewal
- stale database update protection
- current-user authentication
- CSRF validation
- session deletion during logout
- authentication cookie behavior
- malformed HTTP request handling
- JSON `null` request handling
- complete register → login → `/me` → logout flow
- rejection of the old session after logout
- a slow request not holding up the others
- requests beyond the thread limit waiting for their turn
- password hashes beyond their limit waiting for their turn

### Integration Tests

Database integration tests execute against real PostgreSQL using Testcontainers.

This verifies behavior that fake repositories cannot prove, including:

- JDBC SQL correctness
- PostgreSQL unique constraints
- persisted expiration updates
- session deletion
- complete HTTP authentication flow through the real repositories

The integration database is disposable and isolated from the developer's local PostgreSQL installation.

## Design Decisions

### Server-Side Sessions Instead of JWTs

The service uses opaque, server-side sessions.

This provides:

- immediate logout
- straightforward server-side revocation
- centralized expiration enforcement
- no authentication claims stored in a client-managed bearer token

The tradeoff is that authenticated requests require access to server-side session state.

### Argon2id for Passwords

Passwords are low-entropy secrets.

Argon2id is deliberately expensive and memory-hard, making it appropriate for password storage.

### SHA-256 for Random Authentication Tokens

Session and CSRF tokens are generated from high-entropy secure randomness.

They do not require slow password hashing.

The application hashes these tokens with SHA-256 before persistence so a session-table disclosure does not directly reveal the raw bearer credentials.

### Idle + Absolute Session Expiration

Idle expiration limits how long an inactive session remains useful.

Absolute expiration prevents continuously active sessions from remaining valid indefinitely.

### Hashed Session Storage

Only the hash of the session token is stored.

The raw session value exists on the client side as the bearer credential.

### Separate CSRF Credential

The CSRF token is generated independently from the session token.

Authentication and CSRF protection therefore do not reuse the same secret.

### Concurrent Session-Renewal Protection

The service prevents in-memory session expiration from moving backward.

PostgreSQL uses:

```sql
GREATEST(idle_expires_at, ?)
```

to prevent stale concurrent writes from reducing persisted expiration.

### HTTPS and Secure Cookies

The application deliberately marks authentication cookies as `Secure`.

The project therefore assumes HTTPS exists at the deployment boundary even though the Java application itself uses the built-in HTTP server.

### Limits for Requests and Password Hashes

The service handles requests with a pool of 32 threads.

Each request can open its own PostgreSQL connection, and PostgreSQL allows 100 by default, so three application instances still fit. Further requests wait for a free thread.

Password hashing has a lower limit: one hash per processor at the same time.

Each Argon2id hash needs 19 MB of memory and keeps one processor busy. More at once would not be faster, but 32 logins would need about 600 MB, which is more than a small server can give.

## Known Limitations

This project intentionally stops at a reasonable backend-authentication portfolio scope.

Known limitations include:

- Uses Java's built-in `HttpServer` rather than Spring Boot.
- Does not terminate TLS directly.
- Requires an HTTPS reverse proxy or equivalent TLS termination for browser deployment.
- Uses `PGSimpleDataSource` rather than a production connection pool such as HikariCP.
- Handles at most 32 requests at a time, so 32 very slow clients could occupy every thread. The reverse proxy in front should read complete requests before passing them on.
- Has no email verification.
- Has no password-reset flow.
- Has no multi-factor authentication.
- Has no login rate limiting or account lockout.
- Has no advanced password-strength policy beyond requiring a nonblank password.
- Has no role or permission authorization model.
- Has no user-facing session-management interface.
- Has no “log out all devices” functionality.
- Has no structured production logging.
- Has no metrics, tracing, or health endpoints.
- Has no production secret-management integration.
- Has no automated deployment pipeline.

These limitations are documented rather than hidden because they belong outside the intended scope of this project.