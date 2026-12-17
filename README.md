# AT Protocol identity building blocks

A small server-side TypeScript library for standard AT Protocol sign-in, browser
sessions and optional OIDC account linking. It has no UI, deployment, fixed PDS,
organisation provider preset, or dependency on a particular application.

`main` owns the generic library. `instance/test-pds` owns our local PDS adapters,
managed-account demo and named provider integrations. See [branch boundaries and
migration](docs/BRANCHES.md).

## Start with standard sign-in

Most apps only need `createAuth` + `handleAuthRequest`:

```ts
import { createAuth, handleAuthRequest } from "atproto-identity";

const auth = createAuth({
  origin: "https://your-app.example",
  storePath: "./private-auth-data",
  encryptionKey: process.env.AUTH_ENCRYPTION_KEY,
  clientName: "Your app",
});

// In your HTTP handler:
if (await handleAuthRequest(auth, req, res)) return;
```

`createAuth` composes the encrypted store, AT OAuth client, OIDC providers (when
configured) and the account provisioner (when supplied). `handleAuthRequest`
serves the standard `/auth/*` routes; for everything else, your app's own
routing continues. See [AT Protocol composition](docs/ATPROTO.md) for the
longhand that explains what `createAuth` assembles.

Accept a handle, DID or HTTPS account-provider URL. The official AT Protocol SDK
resolves the identity, discovers its PDS and OAuth server, and verifies the
result. The default scope is always `atproto` (identity only). Apps explicitly
request additional permissions. No Bluesky/Eurosky-specific adapter is required.

## Entry points

| Import                    | Runs                | Contains                                                                                                                                         |
| ------------------------- | ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `atproto-identity`        | server              | `createAuth`, `createPdsProvisioner`, `AuthService`, `AuthStore`, `OidcProvider`, `IdentityGateway`, `publicFetch`, `restrictedFetch`, all types |
| `atproto-identity/server` | server              | `handleAuthRequest` — Node http(s) handler for the `/auth/*` routes                                                                              |
| `atproto-identity/client` | browser, with React | `useSession` — React hook that reads `/auth/me` to hydrate the signed-in user                                                                    |

Everything advanced (direct `AuthService`, `AuthStore`, `OidcProvider`, custom
transports) is reachable via the root import. Login and identity linkage never
imply membership, organisation verification or publishing rights — authorization
belongs to the consuming app.

## What else is in here

Beyond the login flow, the library ships a few primitives that most apps will
need before going to production. They are documented in detail in
[SECURITY.md](SECURITY.md):

- `publicFetch` — SSRF-safe fetch used for every outbound call in production. Regression tests in [`test/public-fetch.test.ts`](test/public-fetch.test.ts) cover loopback, RFC 1918, cloud metadata, IPv4-mapped IPv6, `file://` and credential smuggling.
- `handleAuthRequest`'s `rateLimiter` hook — plug in a per-IP/per-DID throttle for `/auth/*` endpoints. Without it, login brute-force and bot storms are unbounded.
- `AuthService.revokeAll(did)` — operator-facing session revocation (incident response). The paired `POST /auth/revoke-all` is a self-service "log me out of all devices".
- `AuthStore.queryAuditLog({ did, action, from, to, limit })` — read-side of the audit log for admin consoles and post-incident investigation.

## Develop

Requires Node.js 24.16.x and pnpm 11.8.0.

```sh
pnpm install --frozen-lockfile
pnpm test
pnpm run format:check
```

Tests use synthetic DNS/HTTP responses and temporary encrypted stores. No
running PDS, public accounts or external provider activation is required.

Consumers install this repo as a git dependency (`github:org/atproto-identity#<sha>`)
and pin to a specific commit. The package is private and not published to a
registry.

## Boundaries

This is a Node.js library, not a hosted login service or browser component.
The encrypted store and refresh locks support one process. Each app needs its
own origin, client metadata, store and keys; library reuse does not create
cross-app SSO. Recovery, account migration, distributed locking and arbitrary
provider signup are not implemented. Standard OAuth interoperability is tested
with simulated servers; live provider compatibility must be verified separately.

See [HTTP integration](docs/INTEGRATION.md) and [security boundaries](SECURITY.md).

## License

Licensed under [MIT](LICENSE).
