# Authentication And Authorization

Authentication is a release requirement for tenant-facing APIs. Always enable
TLS and configured OAuth2/OIDC authentication before binding the controller
beyond loopback.

## Implemented So Far

The API accepts OAuth2 bearer access tokens via:
- **RFC 7662 token introspection** (`introspection` provider or `LATTICEVE_OAUTH2_*` env vars),
- **Local JWT/JWKS validation** (`jwt` provider, supporting `RS256`/`RS384`/`RS512`, `ES256`/`ES384`/`ES512`, and `EdDSA`, with bounded JWKS caching, key rotation refresh, last-known-good key fallback, and strict rejection of `id+jwt` / `nonce`-bearing ID tokens), and
- **Multi-issuer routing** (`LATTICEVE_AUTH_PROVIDERS_FILE` JSON array), routing JWTs by `iss` claim and opaque tokens to configured introspection providers while failing closed for unknown issuers.

For browser clients, **OIDC Authorization Code + PKCE (`S256`)** is implemented via `/auth/providers`, `/auth/login`, `/auth/callback`, `/auth/me`, and `/auth/logout`, alongside **local username/password authentication** via `/auth/password-login`, `/auth/change-password`, and `/api/v1/local-users`:
- Single-use OIDC `state`, `nonce`, and `code_verifier` are persisted in PostgreSQL (`latticeve.oidc_auth_states`) and bound to an `HttpOnly`, `SameSite=Lax` state cookie.
- ID tokens are verified against the provider's JWKS for signature, `iss`, `aud`, `azp`, `exp`, `nbf`, and `nonce`.
- Verified logins (OIDC, local password, or break-glass login token) create a revocable PostgreSQL session (`latticeve.browser_sessions`) delivered via an `HttpOnly`, `SameSite=Lax` `latticeve_session` cookie. Mutating requests authenticated by session cookie require a matching `X-CSRF-Token` header.
- Personal **API keys** (`lve_ak_*`) require an existing active local principal (`latticeve.principals`), are capped per principal, and are rate-limited on creation.

`GET /api/v1/projects` filters projects inside PostgreSQL using the principal's
active project, account, and system role bindings. The zones endpoints require
system role bindings: `system_reader` or `system_admin` for reads, and
`system_admin` for mutations. `POST /api/v1/accounts` is system-admin-only;
`POST /api/v1/accounts/{accountID}/projects` requires an account admin or
system admin and writes the project and its supported quota limits atomically.
Account and project member APIs list, grant, and revoke scoped roles. Grants
are restricted to the actor's issuer, recheck administrator privileges in the
same transaction as the change, and record an immutable audit event. Ordinary
API requests cannot grant system roles. Initial setup requires a one-time code
issued from the controller shell with database access.
Configure `LATTICEVE_AUTH_PROVIDERS_FILE` (for multi-issuer JWT/JWKS, OIDC
PKCE, or introspection providers) or the legacy
`LATTICEVE_OAUTH2_INTROSPECTION_URL`, `LATTICEVE_OAUTH2_CLIENT_ID`,
`LATTICEVE_OAUTH2_CLIENT_SECRET`, `LATTICEVE_OAUTH2_ISSUER`, and
`LATTICEVE_OAUTH2_AUDIENCE` environment variables to enable federated sign-in.
The controller does not accept unverified JWTs as API bearer tokens.

## Initial setup, local password accounts, and break-glass sign-in

1. Run `latticeve migrate` and `latticeve serve` with the installation's database configuration.
2. On the controller shell, create the first local system administrator:
   ```sh
   latticeve create-admin --username admin
   ```
   On package/systemd installs where `LATTICEVE_DATABASE_URL` lives in `/etc/latticeve/controller.env`, source it first (`set -a; source /etc/latticeve/controller.env; set +a`). The command prompts interactively for a password (12–128 characters, hidden TTY input), or accepts `--password-stdin` / `--password-file` and optional `--must-change-password` for automated provisioning.
   - **Upgrading an existing installation:** If you upgraded from an earlier release with no local password accounts, no OIDC providers, and `LATTICEVE_LOCAL_ADMIN=false`, the sign-in screen shows only the OAuth2 access token form until you create your first local password administrator with `latticeve create-admin --username admin --allow-existing`. The username/password sign-in form appears immediately on page refresh without restarting the controller.
3. Open the dashboard and sign in with your new username and password (or with an OAuth2 access token if an external JWT/OIDC provider is already configured), then configure OIDC providers, additional local users, accounts, projects, and zones.

Alternatively, you can use `latticeve setup-token` to generate a single-use 10-minute browser setup code and complete setup from **Set up LatticeVE → Use a one-time setup code** (which can also create an optional local admin username and password).

### Local username/password accounts

System administrators can create, update, disable, unlock, reset passwords for, and delete local password accounts via **Settings → Local Users** or `/api/v1/local-users`:
- **Password hashing:** Passwords are hashed with **Argon2id** (`m=64 MiB`, `t=3`, `p=1`, 32-byte key) using a unique 16-byte `crypto/rand` salt per password stored in PHC format (`$argon2id$v=19$...`). Verification is constant-time and runs a dummy Argon2id check for unknown or locked usernames to prevent user-enumeration timing leaks.
- **Lockout & unlock:** Five consecutive failed sign-ins lock the account for 15 minutes (`429 Too Many Requests`). A system administrator can unlock the account early via `PATCH /api/v1/local-users/{userID}` with `{"unlock": true}`.
- **Mandatory password change (`must_change_password`):** Enforced server-side across browser sessions, Bearer tokens, and API keys. Until the user completes `POST /auth/change-password`, all API requests other than `/auth/me`, `/auth/change-password`, and `/auth/logout` are rejected with `403 Forbidden`.
- **Credential revocation & CLI recovery:** Admin password resets, self-service password changes, disables, and deletions revoke active browser sessions (self-service change keeps only the caller's current session) and permanently revoke active `lve_ak_*` API keys for that user. If an administrator forgets their password or is locked out, run `latticeve reset-password --username <name>` on the controller shell (after sourcing `/etc/latticeve/controller.env` on systemd installs) to set a new password, clear lockout, and revoke active sessions and API keys.
- **Last-admin & OIDC lockout guards:** The controller prevents disabling, demoting, or deleting the last active `system_admin`. `GET /auth/setup` exposes both `local_password_enabled` (any active local user, used to show the sign-in form) and `local_admin_password_enabled` (an active, unlocked `system_admin` local user, used by the OIDC UI to guard against disabling the last sign-in recovery path).

### Break-glass CLI login tokens

For break-glass sessions, use `latticeve login-token` and the dashboard's break-glass
sign-in form. Codes expire after 10 minutes, are single-use, and replace any
previous unused code when issued. Treat them as credentials. There is no default
password and the browser cannot generate a code. An installation with an existing
system administrator cannot be claimed through setup; deleting a local role
does not reopen it.

Break-glass CLI sign-in defaults to enabled on loopback. To enable it on a
remotely reachable TLS listener, explicitly set `LATTICEVE_LOCAL_ADMIN=true`.
Set `LATTICEVE_LOCAL_ADMIN=false` to disable break-glass `installation-admin` sign-in
and reject existing break-glass sessions while the setting is off. Local password
accounts and configured OAuth2/OIDC sign-in are managed separately.

### Federated administrator bootstrap

To use only a federated identity instead, bootstrap an administrator through a
trusted PostgreSQL administrative session after confirming the issuer and subject
from the configured provider:

```sql
BEGIN;
INSERT INTO latticeve.principals (id, issuer, subject, principal_type)
VALUES ('<generated-uuid>', '<exact-issuer>', '<verified-subject>', 'user')
ON CONFLICT (issuer, subject) DO NOTHING;
INSERT INTO latticeve.system_role_bindings (principal_id, role)
SELECT id, 'system_admin' FROM latticeve.principals
WHERE issuer = '<exact-issuer>' AND subject = '<verified-subject>'
ON CONFLICT DO NOTHING;
COMMIT;
```

Treat this as privileged bootstrap: never use email as the subject and never
run it with unverified claims.

Provider group-claim mapping and self-service service-principal provisioning
are not yet implemented.

## Provider Protocols

- Support OpenID Connect providers using Authorization Code flow with PKCE for
  browser sign-in. Validate issuer, audience, signature, expiry, nonce, and
  state; discover provider metadata and rotate signing keys through JWKS.
- Use OIDC ID tokens only to establish a browser login. API requests must use
  OAuth2 access tokens intended for the LatticeVE API, never an ID token.
- Accept OAuth2 bearer access tokens for API clients. Validate signature and
  issuer/audience/expiry locally when the provider publishes suitable
  metadata/JWKS, or use configured token introspection when it does not.
- Support OAuth2 client-credentials clients for automation when the configured
  authorization server issues audience-restricted service tokens.
- OAuth2 alone does not define user identity. A non-OIDC provider must expose a
  stable subject through a configured UserInfo or introspection contract;
  otherwise it is valid only for machine clients.

## Tenant Authorization

- Identify a human or service principal by the pair `(issuer, subject)`, never
  by email address alone. Email and display name are mutable profile claims.
- Map principals and optional provider groups to explicit local roles scoped
  to an account or project. Do not treat token scopes or group names as
  authorization by themselves.
- Enforce authorization in the API/service layer and in every database query
  touching tenant-owned resources. Project IDs supplied by clients are not
  authorization evidence.
- Fail closed for unknown issuers, audiences, keys, subjects, and role
  bindings. Do not silently create administrator roles from claims.
- Use short-lived access tokens, secure HttpOnly/SameSite browser sessions,
  CSRF protection for cookie-authenticated mutations, and explicit logout and
  session expiration behavior.

## Configuration And Secrets

Configure one or more trusted issuers, API audience, client IDs, redirect
URIs, and optional group-claim mapping explicitly. Never accept arbitrary
issuer URLs from a request. Store client secrets only in an external secret
store or protected host configuration; never put credentials in durable jobs,
logs, or database request payloads. Provider discovery and key refresh must
use bounded timeouts and cached last-known keys, while rejecting tokens whose
signing key is unknown.

## Acceptance

Tests must cover valid and invalid signatures, issuer/audience mismatch,
expiry, `nbf`, nonce/state replay, key rotation, introspection failure, group
mapping, cross-project access denial, disabled principals, and service-client
scoping. The UI callback and API bearer-token paths must be tested separately.
