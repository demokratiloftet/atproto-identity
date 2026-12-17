/**
 * [IMPORTANT] createAuth — single-call composition of the storage, AT OAuth
 * client, OIDC providers (if any) and account provisioner (if any). Returns
 * an AuthService for AT-only apps or an IdentityGateway when OIDC providers
 * are configured. Consumers never construct OidcProvider or AuthService by
 * hand; they pass env-sourced configuration here.
 */
import { AuthStore } from "./store.ts";
import { AuthService } from "./service.ts";
import { createAtprotoProvider } from "./atproto.ts";
import { createPdsHandleResolver } from "./atproto-resolver.ts";
import { OidcProvider } from "./oidc.ts";
import { restrictedFetch } from "./transport.ts";
import { publicFetch } from "./public-transport.ts";
import { IdentityGateway } from "../identity/gateway.ts";
import type { Provisioner } from "../identity/types.ts";
import type { ProviderDefinition } from "./types.ts";

/**
 * Consumer-facing config for an OIDC provider. Mirrors ProviderDefinition
 * minus the internal `demo` flag used by the test harness. createAuth builds
 * the OidcProvider instance and injects origin/fetch/allowHttp from its own
 * context, so consumers never touch those.
 */
export type OidcProviderConfig = Omit<ProviderDefinition, "demo">;

export interface CreateAuthOptions {
  /** HTTPS in production, or loopback HTTP origin for isolated dev. */
  origin: string;
  /** Directory for the encrypted SQLite store. */
  storePath: string;
  /** 32-byte hex. Auto-generated and stored in `${storePath}/encryption.key` if absent. */
  encryptionKey?: string;
  /** Shown in OAuth client metadata. */
  clientName?: string;
  /**
   * AT Protocol OAuth scope the app requests from the user's PDS. Defaults
   * to `"atproto"` (identity read only). Apps that write records on the
   * user's behalf must widen this — for example `"atproto repo:*?action=*"`
   * for full repo access, or `"atproto repo:<nsid>?action=*"` scoped to a
   * single lexicon. Must include `atproto`.
   */
  scope?: string;
  /** Session cookie name; defaults to "auth" (or "__Host-auth" over HTTPS). */
  cookieName?: string;
  /**
   * AT Protocol PDS and PLC directory. Required when `origin` is http://
   * (dev); the library restricts outbound HTTP to the pds/plc origins
   * supplied here. Public HTTPS is always permitted via the SSRF-safe fetch.
   */
  pdsUrl?: string;
  plcUrl?: string;
  /**
   * OIDC providers (Idrettens ID, Vipps, BankID, Feide, ...). When non-empty,
   * createAuth returns an IdentityGateway; routes
   * /auth/oidc/:providerId/{start,callback} are served by handleAuthRequest.
   */
  providers?: OidcProviderConfig[];
  /**
   * Account provisioner. When supplied together with `providers`, first-time
   * OIDC sign-in auto-creates an AT account instead of returning 404 for an
   * unlinked identity. Use `createPdsProvisioner` for the common case of
   * creating accounts on a specific PDS.
   */
  provisioner?: Provisioner;
}

export interface AuthContext {
  store: AuthStore;
  atproto: ReturnType<typeof createAtprotoProvider>;
  /**
   * AT-OAuth, link, logout and `/auth/state` live on this. Also used by
   * `handleAuthRequest` for route dispatch. When OIDC providers are
   * configured this is the same instance as `gateway` (which extends
   * AuthService) — see `gateway` for OIDC-specific methods.
   */
  service: AuthService;
  /**
   * Present when OIDC providers are configured. Exposes onboarding, account
   * creation and OIDC sign-in without needing `instanceof` narrowing.
   */
  gateway?: IdentityGateway;
}

export function createAuth(options: CreateAuthOptions): AuthContext {
  const allowHttp = options.origin.startsWith("http://");
  const fetch = allowHttp
    ? restrictedFetch(
        Object.fromEntries(
          [options.pdsUrl, options.plcUrl]
            .filter((u): u is string => !!u)
            .map((u) => {
              const origin = new URL(u).origin;
              return [origin, origin];
            }),
        ),
      )
    : undefined;

  // Sandbox PDS hosts non-DNS handles (e.g. alice.test). Resolve through the
  // PDS directly rather than attempting DNS/HTTPS when running against HTTP.
  const handleResolver =
    allowHttp && options.pdsUrl
      ? createPdsHandleResolver(options.pdsUrl, fetch)
      : undefined;

  const store = new AuthStore(options.storePath, options.encryptionKey);
  const atproto = createAtprotoProvider({
    origin: options.origin,
    store,
    clientName: options.clientName,
    scope: options.scope,
    allowHttp,
    fetch,
    plcUrl: options.plcUrl,
    handleResolver,
  });

  const providers = (options.providers ?? []).map(
    (config) =>
      new OidcProvider(
        {
          ...config,
          // Default to "none" when no secret is supplied. Prevents consumers
          // from having to spell out clientAuth: "none" for public clients.
          clientAuth:
            config.clientAuth ?? (config.clientSecret ? undefined : "none"),
        },
        {
          origin: options.origin,
          // OIDC discovery, token endpoint, JWKS and userinfo all call out to
          // the issuer. Default to publicFetch so a malicious or compromised
          // discovery document cannot induce an SSRF against internal hosts.
          fetch: fetch ?? publicFetch,
          allowHttp,
        },
      ),
  );

  // OIDC providers configured → IdentityGateway (which extends AuthService).
  // Nothing configured → plain AuthService (AT-only).
  const gateway =
    providers.length > 0
      ? new IdentityGateway({
          store,
          atproto,
          providers,
          provisioner: options.provisioner,
          origin: options.origin,
          cookieName: options.cookieName,
        })
      : undefined;
  const service =
    gateway ??
    new AuthService({
      store,
      atproto,
      origin: options.origin,
      cookieName: options.cookieName,
    });

  return { store, atproto, service, gateway };
}
