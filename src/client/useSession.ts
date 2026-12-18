/**
 * React hook that fetches `/auth/me` once on mount. Returns the signed-in
 * user's DID, or `null` when not logged in / the fetch failed.
 *
 * For role grants, use `useGrants()` from `atproto-roles/client` against an
 * endpoint mounted with `createGrantsHandler()` from `atproto-roles/server`.
 * Identity handles login; roles belong in atproto-roles.
 */
import { useEffect, useState } from "react";

export interface UserSession {
  did: string;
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
 *  like a signed-in user.
 *  Exported so tests can exercise the parser without a React runtime.
 *  @internal */
export function parseSession(body: unknown): UserSession | null {
  if (body === null || typeof body !== "object") return null;
  const b = body as { did?: unknown };
  if (typeof b.did !== "string") return null;
  return { did: b.did };
}
