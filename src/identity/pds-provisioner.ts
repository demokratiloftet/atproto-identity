/**
 * [IMPORTANT] createPdsProvisioner — reusable PDS-backed Provisioner. Calls
 * `com.atproto.server.createAccount` on a configured PDS with an app-supplied
 * handle, generates a random internal password (never exposed; app relies on
 * OAuth for session auth), and synthesises an email when the app does not
 * supply one. Suitable for OIDC-first onboarding where the user never sees or
 * picks a handle.
 */
import { randomBytes } from "node:crypto";
import type { AccountInput, Provisioner } from "./types.ts";

export interface PdsProvisionerOptions {
  /** PDS base URL (e.g. http://127.0.0.1:2583 for sandbox). */
  pdsUrl: string;
  /** Handle domain. Sandbox: "test". Prod: your PDS-controlled domain. */
  handleDomain: string;
  /** PDS invite code, if required by the PDS. */
  inviteCode?: string;
  /**
   * Email suffix for the synthetic internal account email. Default:
   * `${handleDomain}.local`. Set to your app's internal domain if you want
   * emails to look consistent, or override `emailFor` entirely.
   */
  emailDomain?: string;
  /** Replace the default email generation. Receives the chosen handle. */
  emailFor?: (handle: string) => string;
}

function opaqueHandle(domain: string): string {
  return `u-${randomBytes(4).toString("hex")}.${domain}`;
}

export function createPdsProvisioner({
  pdsUrl,
  handleDomain,
  inviteCode,
  emailDomain,
  emailFor,
}: PdsProvisionerOptions): Provisioner {
  const makeEmail =
    emailFor ??
    ((handle: string) =>
      `${handle.split(".")[0]}@${emailDomain ?? `${handleDomain}.local`}`);
  return {
    domain: handleDomain,
    // Pre-suggest a handle so OIDC-first flows never need to prompt the user.
    suggest: () => [
      { domain: handleDomain, handle: opaqueHandle(handleDomain) },
    ],
    validate(input: unknown) {
      if (
        !input ||
        typeof input !== "object" ||
        !("handle" in input) ||
        typeof input.handle !== "string" ||
        !input.handle.endsWith(`.${handleDomain}`)
      )
        throw Object.assign(new Error("Invalid handle for this PDS."), {
          status: 400,
        });
    },
    async create({ handle }: AccountInput) {
      const email = makeEmail(handle);
      const password = randomBytes(32).toString("hex");
      const response = await fetch(
        `${pdsUrl}/xrpc/com.atproto.server.createAccount`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ handle, email, password, inviteCode }),
        },
      );
      if (!response.ok) {
        const detail = await response.text().catch(() => "");
        throw Object.assign(
          new Error(`PDS createAccount failed (${response.status}): ${detail}`),
          { status: 502, safeToRetry: response.status >= 500 },
        );
      }
      const body = (await response.json()) as { did: string; handle: string };
      return { did: body.did, handle: body.handle };
    },
  };
}
