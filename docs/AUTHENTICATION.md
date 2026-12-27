# Authentication And Authorization

Authentication is a release requirement for tenant-facing APIs. Always enable
TLS and configured OAuth2/OIDC authentication before binding the controller
beyond loopback.

## Implemented So Far

The API accepts OAuth2 bearer access tokens via:
- **RFC 7662 token introspection** (`introspection` provider or `LATTICEVE_OAUTH2_*` env vars),
- **Local JWT/JWKS validation** (`jwt` provider, supporting `RS256`/`RS384`/`RS512`, `ES256`/`ES384`/`ES512`, and `EdDSA`, with bounded JWKS caching, key rotation refresh, last-known-good key fallback, and strict rejection of `id+jwt` / `nonce`-bearing ID tokens), and
- **Multi-issuer routing** (`LATTICEVE_AUTH_PROVIDERS_FILE` JSON array), routing JWTs by `iss` claim and opaque tokens to configured introspection providers while failing closed for unknown issuers.

For browser clients, **OIDC Authorization Code + PKCE (`S256`)** is implemented via `/auth/providers`, `/auth/login`, `/auth/callback`, `/auth/me`, and `/auth/logout`:
- Single-use OIDC `state`, `nonce`, and `code_verifier` are persisted in PostgreSQL (`latticeve.oidc_auth_states`) and bound to an `HttpOnly`, `SameSite=Lax` state cookie.
- ID tokens are verified against the provider's JWKS for signature, `iss`, `aud`, `azp`, `exp`, `nbf`, and `nonce`.
- Verified logins create a revocable PostgreSQL session (`latticeve.browser_sessions`) delivered via an `HttpOnly`, `SameSite=Lax` `latticeve_session` cookie. Mutating requests authenticated by session cookie require a matching `X-CSRF-Token` header.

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

## Initial setup and local sign-in

1. Run `latticeve migrate` and `latticeve serve` with the installation's database configuration.
2. On the controller shell, run `latticeve setup-token` with the same `LATTICEVE_DATABASE_URL`.
3. Open the dashboard and paste the code into **Set up LatticeVE**. This creates the first local system administrator and signs you in.
4. Create the first account, project, and zone from the overview checklist.

For subsequent sessions, use `latticeve login-token` and the dashboard's local
sign-in form. Codes expire after 10 minutes, are single-use, and replace any
previous unused code when issued. Treat them as credentials. There is no default
password and the browser cannot generate a code. An installation with an existing
system administrator cannot be claimed through setup; deleting a local role
does not reopen it.

Local administrator access defaults to enabled on loopback. To enable it on a
remotely reachable TLS listener, explicitly set `LATTICEVE_LOCAL_ADMIN=true`.
Set `LATTICEVE_LOCAL_ADMIN=false` to disable local sign-in and reject existing
local sessions while the setting is off. Configured OAuth2/OIDC sign-in is separate.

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
