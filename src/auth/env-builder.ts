/**
 * buildAuth — env-driven factory for `createAuth`. Validates the env keys
 * every consumer app ends up checking and returns `undefined` when auth
 * should be disabled (APP_ORIGIN not set), so callers can short-circuit
 * with one check.
 *
 * Reads only:
 *   APP_ORIGIN           — required to enable auth; typically https://your-app
 *   AUTH_ENCRYPTION_KEY  — required when APP_ORIGIN is https:// (otherwise
 *                          auto-generated for dev convenience)
 *   AUTH_STORE_PATH      — default: ./private-auth-data
 *   PDS_URL, PLC_URL     — optional, forwarded to createAuth
 *
 * OIDC provider setup, provisioner setup and scope stay with the consumer
 * — those are provider-specific (Idrettens ID, Vipps, Feide, custom
 * org IdP) and we do not want the toolkit to lock any of them in.
 */
import {
  createAuth,
  type AuthContext,
  type OidcProviderConfig,
} from "./create.ts";
import type { Provisioner } from "../identity/types.ts";

export interface BuildAuthOptions {
  /**
   * Env source. In practice `process.env`; passed in so the library stays
   * testable and does not reach into the global.
   */
  env: Record<string, string | undefined>;
  /**
   * OIDC providers to expose. Consumers typically env-gate their own
   * providers and pass only the configured ones; buildAuth makes no
   * assumptions about which providers exist.
   */
  providers?: OidcProviderConfig[];
  /**
   * Account provisioner (e.g. `createPdsProvisioner`). Required if the app
   * wants OIDC-first sign-ups to auto-create AT accounts.
   */
  provisioner?: Provisioner;
  /**
   * AT Protocol OAuth scope. Defaults to `"atproto"` (identity only). Apps
   * that write records on the user's behalf must widen this — see createAuth
   * for guidance.
   */
  scope?: string;
  /**
   * Session cookie name; defaults to "auth" (or "__Host-auth" over HTTPS).
   */
  cookieName?: string;
}

/**
 * Build an `AuthContext` from env, or return `undefined` when
 * `APP_ORIGIN` is unset (the convention for "run without auth"). Throws
 * when env violates a universal safety rule (e.g. missing encryption key
 * in production).
 */
export function buildAuth(options: BuildAuthOptions): AuthContext | undefined {
  const { env, providers, provisioner, scope, cookieName } = options;

  const origin = env.APP_ORIGIN;
  if (!origin) return undefined;

  const encryptionKey = env.AUTH_ENCRYPTION_KEY;
  // atproto-identity auto-generates a key when env is unset. Fine in dev;
  // in prod the key must come from a secrets manager so sessions survive
  // container restarts / volume wipes.
  if (origin.startsWith("https://") && !encryptionKey) {
    throw new Error(
      "AUTH_ENCRYPTION_KEY is required when APP_ORIGIN is https://. " +
        "Generate with `openssl rand -hex 32` and inject via your secrets manager.",
    );
  }

  return createAuth({
    origin,
    storePath: env.AUTH_STORE_PATH ?? "./private-auth-data",
    encryptionKey,
    scope,
    cookieName,
    pdsUrl: env.PDS_URL,
    plcUrl: env.PLC_URL,
    providers,
    provisioner,
  });
}
