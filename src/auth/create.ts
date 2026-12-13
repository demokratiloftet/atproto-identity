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
import { IdentityGateway } from "../identity/gateway.ts";
import type { Provisioner } from "../identity/types.ts";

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
  /**
   * When set, createAuth returns an IdentityGateway instead of a plain
   * AuthService — enabling OIDC-first onboarding with automatic AT account
   * provisioning. The Provisioner is app-supplied (e.g. HandleProvisioner
   * wrapping a PDS adapter). Gateway-specific routes
   * (/auth/gateway/confirm-identity, /auth/gateway/create-account) are then
   * served by handleAuthRequest.
   */
  provisioner?: Provisioner;
  /**
   * OIDC provider IDs that can be used as entry points for the onboarding
   * flow. Defaults to all configured `oidcProviders` when `provisioner` is
   * set. Ignored when `provisioner` is absent.
   */
  entryProviders?: string[];
}

export interface AuthContext {
  store: AuthStore;
  atproto: ReturnType<typeof createAtprotoProvider>;
  /**
   * `AuthService` (plain login) or `IdentityGateway` (login + onboarding)
   * depending on whether `provisioner` was supplied. IdentityGateway extends
   * AuthService; use `instanceof IdentityGateway` to access onboarding methods.
   */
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
  const common = {
    store,
    atproto,
    origin: options.origin,
    cookieName: options.cookieName,
    providers: options.oidcProviders,
  };
  const service = options.provisioner
    ? new IdentityGateway({
        ...common,
        provisioner: options.provisioner,
        entryProviders:
          options.entryProviders ??
          (options.oidcProviders ?? []).map((p) => p.definition.id),
      })
    : new AuthService(common);

  return { store, atproto, service };
}
