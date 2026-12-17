/**
 * React hook that fetches `/auth/me` once on mount. Returns the signed-in
 * user's DID and grants, or `null` when not logged in / the fetch failed.
 *
 * Consumers pass the grants into `atproto-roles-client`'s `hasRole()` (or
 * equivalent) to drive conditional UI. Server-side authorization must still
 * re-check — this hook only tells the browser what to render.
 */
import { useEffect, useState } from "react";
import type { UserGrant } from "../auth/grants.ts";

export interface UserSession {
  did: string;
  grants: UserGrant[];
}

export interface UseSessionOptions {
  /** `/auth/me` by default. Override for a different mount path. */
  path?: string;
  /** Fetch impl; defaults to `globalThis.fetch`. Pass a custom one for tests
   *  or when calling across origins with credentials options. */
  fetch?: typeof fetch;
}

export function useSession({
  path = "/auth/me",
  fetch: fetchImpl = globalThis.fetch,
}: UseSessionOptions = {}): UserSession | null {
  const [session, setSession] = useState<UserSession | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetchImpl(path, { signal: controller.signal })
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((body: unknown) => {
        if (controller.signal.aborted) return;
        setSession(parseSession(body));
      })
      .catch(() => {
        if (!controller.signal.aborted) setSession(null);
      });
    return () => controller.abort();
  }, [path, fetchImpl]);

  return session;
}

/** Parse an `/auth/me` payload. Returns null for anything that does not look
 *  like a signed-in user; keeps only grants that match the UserGrant shape.
 *  Exported so tests can exercise the parser without a React runtime.
 *  @internal */
export function parseSession(body: unknown): UserSession | null {
  if (body === null || typeof body !== "object") return null;
  const b = body as { did?: unknown; grants?: unknown };
  if (typeof b.did !== "string") return null;
  const grants: UserGrant[] = Array.isArray(b.grants)
    ? b.grants.flatMap((g: unknown) => {
        if (g === null || typeof g !== "object") return [];
        const subject = (g as { subject?: unknown }).subject;
        const role = (g as { role?: unknown }).role;
        if (typeof subject !== "string" || typeof role !== "string") return [];
        const scope = (g as { scope?: unknown }).scope;
        const expiresAt = (g as { expiresAt?: unknown }).expiresAt;
        return [
          {
            subject,
            role,
            ...(typeof scope === "string" ? { scope } : {}),
            ...(typeof expiresAt === "string" ||
            typeof expiresAt === "number" ||
            expiresAt instanceof Date
              ? { expiresAt }
              : {}),
          },
        ];
      })
    : [];
  return { did: b.did, grants };
}
