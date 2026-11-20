# Authentication And Authorization

Authentication is a release requirement for tenant-facing APIs. The current
controller must remain bound to loopback until authenticated TLS and the
remaining authentication workflows are implemented and tested.

## Implemented So Far

The API currently accepts OAuth2 bearer access tokens through a configured
RFC 7662-style introspection endpoint. It requires an active token with exact
issuer and API audience matches, a future expiry, and either a subject or
client ID. User principals use `(issuer, sub)`; client-credentials principals
use `(issuer, client_id)`. Introspection uses HTTP Basic client authentication
over HTTPS and does not follow redirects. Invalid tokens return 401; provider
failures fail closed with 503.

`GET /api/v1/projects` filters projects inside PostgreSQL using the principal's
active project, account, and system role bindings. The zones endpoints require
system role bindings: `system_reader` or `system_admin` for reads, and
`system_admin` for mutations. `POST /api/v1/accounts` is system-admin-only;
`POST /api/v1/accounts/{accountID}/projects` requires an account admin or
system admin and writes the project and its supported quota limits atomically.
Account and project member APIs list, grant, and revoke scoped roles. Grants
are restricted to the actor's issuer, recheck administrator privileges in the
same transaction as the change, and record an immutable audit event. The first
system administrator still requires trusted database bootstrap; the API never
grants system roles.
Configure
`LATTICEVE_OAUTH2_INTROSPECTION_URL`, `LATTICEVE_OAUTH2_CLIENT_ID`,
`LATTICEVE_OAUTH2_CLIENT_SECRET`, `LATTICEVE_OAUTH2_ISSUER`, and
`LATTICEVE_OAUTH2_AUDIENCE` to enable them. Without all five settings, the
routes return 503. The controller does not accept unverified JWTs as API
bearer tokens.

No principal is automatically granted a role. Bootstrap the first system
administrator through a trusted PostgreSQL administrative session after
confirming the issuer and subject from the configured provider:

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

Browser OIDC Authorization Code + PKCE, ID-token validation, secure sessions,
OAuth2 JWT/JWKS validation, token introspection against multiple providers,
and service-principal provisioning are not yet implemented.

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
