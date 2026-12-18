# Security and maintenance

Do not put personal data or real identity evidence in fixtures. Private
GitHub visibility does not make committed credentials safe.

- Report suspected vulnerabilities privately to an organisation maintainer.
  Do not include tokens, passwords, private keys, database contents or personal
  information in an issue or pull request.
- Keep environment files, runtime accounts, signing keys and databases out of
  Git and Docker build contexts. Back up persistent data together with its keys.
- Authentication, identity links and handle ownership do not grant membership.
  Check authorization at the point of access and fail closed on upstream failure.

## Trust delegated to external libraries

Most protocol-level cryptography and network hardening lives in these
packages. Vulnerabilities in any of them affect us; monitor advisories.

| We rely on                   | For                                                                          |
| ---------------------------- | ---------------------------------------------------------------------------- |
| `@atproto/oauth-client-node` | AT Protocol OAuth: PAR, PKCE, DPoP, token refresh, JWT handling              |
| `@atproto/did`               | DID parsing and validation                                                   |
| `@atproto/syntax`            | Handle structural validation (label shape, TLD policy)                       |
| `@atproto-labs/fetch-node`   | SSRF-safe fetch for production outbound calls (DNS/IP checks, size, timeout) |
| `openid-client`              | OIDC discovery, ID-token signature + nonce + PKCE + non-repudiation checks   |
| `node:sqlite`, `node:crypto` | Persistence and cryptographic primitives                                     |

## Operator responsibilities

Four assumptions the host must satisfy — violating any one breaks the
security of the whole system:

- **Single-process deployment.** `AuthStore` relies on in-process atomicity
  for flow state and identity-link invariants. Multiple processes against
  the same store directory can race and corrupt links.
- **Master key is a durable secret.** `AUTH_ENCRYPTION_KEY` or the auto-
  generated `encryption.key` file. Losing it loses every encrypted row;
  leaking it exposes all stored data retroactively. See
  [Key rotation](#key-rotation-policy) for the recovery procedure.
- **Rate limiting at the HTTP layer.** Wire a `rateLimiter` callback into
  `handleAuthRequest`; the library has no built-in throttle. Without one,
  `/auth/*` is unlimited to login brute-force and bot storms.
- **HTTPS in production.** `allowHttp: true` and `restrictedFetch` exist
  strictly for isolated-sandbox dev. Shipping either against real networks
  breaks token-audience and DPoP guarantees.

## Threat model

Scoped to what the library can defend against inside its own boundaries:

- **SSRF from compromised discovery.** Every outbound network call
  (OIDC discovery, JWKS, token exchange, DID resolution) goes through
  `publicFetch`, which wraps `@atproto-labs/fetch-node` with
  `ssrfProtection: true`, `allowHttp: false`, redirect-rejection and a 10 s
  timeout. Regression tests in `test/public-fetch.test.ts` assert that
  loopback, RFC 1918, cloud metadata (169.254.169.254), IPv4-mapped IPv6,
  `file://` and embedded-credential URLs all reject pre-connection.
- **Session hijack / wrong-user binding.** `AuthService` binds the browser
  cookie to the OAuth flow via a per-browser key stored in the flow row;
  callback rejects any browser other than the one that started the flow.
  Every signed-in session carries an `epoch` string; bumping the
  server-side epoch invalidates every cookie bound to that DID (the basis
  for `revokeAll`).
- **Replay of the OIDC callback.** `OidcProvider` validates state, nonce
  and the ID token's `aud`, `iat`, `exp` and signature; `IdentityGateway`
  adds TOCTOU checkpoints after each `await` so a parallel callback cannot
  bind a stale identity.
- **Audit tamper.** `AuthStore.audit()` is append-only; there is no
  update or delete API. Reads go through `queryAuditLog({ ... })`, which
  is bounded to 1000 rows per call and is an admin-authorization concern
  for the consumer.
- **Data at rest.** Every row in the `kv` table is AES-256-GCM with
  per-row AAD binding — a stolen ciphertext cannot be decrypted without
  the master key, and cannot be swapped between rows.

Out of scope: compromise of a running process, side-channels in the
underlying `@atproto/*` libraries, nation-state attackers, and anything
the host OS or hypervisor can observe.

## Key rotation policy

The master key does not rotate in place. `AuthStore` loads one key at
startup; every encrypted row (sessions, OAuth tokens, identity links) is
sealed under the subkey derived from it. Rotation would require re-encrypting
every row atomically — not implemented, and not safe to add without
downtime coordination.

If the key is suspected compromised:

1. **Revoke upstream.** Rotate any PDS admin credentials or OIDC client
   secrets that were stored in the AuthStore or that depended on it.
2. **Wipe the store.** Delete the entire data directory (SQLite DB +
   `encryption.key`). Every session, flow, pending link and audit entry
   is lost. Users will be logged out and need to sign in again.
3. **Restart.** On next boot the library generates a fresh master key.

If the key is only lost (not leaked), the same procedure applies —
there is no decryption path without it. Back the key up with the data
directory, not separately.

## Security-relevant primitives

| Primitive                                       | Use for                                                                             |
| ----------------------------------------------- | ----------------------------------------------------------------------------------- |
| `publicFetch`                                   | Every outbound HTTPS from the auth code paths. Do not reach for `globalThis.fetch`. |
| `handleAuthRequest({ rateLimiter })`            | Per-IP / per-DID throttle on `/auth/*`. Throw with `.status = 429` to block.        |
| `AuthService.revokeAll(did)`                    | Operator-initiated session revocation (security incident, compromised account).     |
| `POST /auth/revoke-all` (`revokeAllSelf`)       | User-initiated "log me out of all devices"; clears the current cookie.              |
| `AuthStore.queryAuditLog({ did, action, ... })` | Admin console / incident response. Gate the caller yourself.                        |
