/**
 * [IMPORTANT] createAuth — single-call composition of AuthStore, AtprotoProvider,
 * and AuthService. Consumers call this with env-sourced options instead of
 * instantiating each piece and wiring the restricted-fetch allowlist themselves.
 */
import { AuthStore } from "./store.ts";
import { AuthService } from "./service.ts";
import { createAtprotoProvider } from "./atproto.ts";
import { createPdsHandleResolver } from "./atproto-resolver.ts";
import { OidcProvider } from "./oidc.ts";
import { restrictedFetch } from "./transport.ts";

export interface CreateAuthOptions {
  /** HTTPS in production, or loopback HTTP origin for isolated dev. */
  origin: string;
  /** Directory for the encrypted SQLite store. */
  storePath: string;
  /** 32-byte hex. Auto-generated and stored in `${storePath}/encryption.key` if absent. */
  encryptionKey?: string;
  /** Shown in OAuth client metadata. */
  clientName?: string;
  /** Session cookie name; defaults to "auth" (or "__Host-auth" over HTTPS). */
  cookieName?: string;
  /**
   * Local-dev origins to allow on HTTP. Required when `origin` is http://;
   * the library only accepts HTTP outbound calls to explicitly-allowed origins.
   * Public HTTPS is always permitted via the built-in SSRF-safe fetch.
   */
  pdsUrl?: string;
  plcUrl?: string;
  /**
   * OIDC providers (Idrettens ID, Vipps, BankID, ...). Served via dynamic
   * /auth/oidc/:providerId/{start,callback} routes in handleAuthRequest, and
   * surfaced in /auth/state's `providers` array.
   */
  oidcProviders?: OidcProvider[];
}

export interface AuthContext {
  store: AuthStore;
  atproto: ReturnType<typeof createAtprotoProvider>;
  service: AuthService;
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
    allowHttp,
    fetch,
    plcUrl: options.plcUrl,
    handleResolver,
  });
  const service = new AuthService({
    store,
    atproto,
    origin: options.origin,
    cookieName: options.cookieName,
    providers: options.oidcProviders,
  });

  return { store, atproto, service };
}
