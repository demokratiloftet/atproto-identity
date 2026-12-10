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
  leaking it exposes all stored data retroactively. No automatic rotation.
  Back it up with the store; rebuild if ever suspected compromised.
- **Rate limiting at the HTTP layer.** The library throttles nothing.
  Apply per-IP or per-session limits on login start/callback endpoints.
- **HTTPS in production.** `allowHttp: true` and `restrictedFetch` exist
  strictly for isolated-sandbox dev. Shipping either against real networks
  breaks token-audience and DPoP guarantees.
