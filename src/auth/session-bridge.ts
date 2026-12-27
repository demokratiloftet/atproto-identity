/**
 * sessionFor — bridges an authenticated `AuthContext` to the structural
 * `Session` shape that atproto-client (and anything matching that shape)
 * consumes. Every app with both OAuth and an atproto-client writes this
 * same 4-line helper; expose it here so they stop.
 */
import type { AuthContext } from "./create.ts";

/**
 * Authenticated session an atproto-client-shaped consumer uses to sign PDS
 * requests. Structurally identical to atproto-client's own Session type —
 * declared here as a local duplicate so atproto-identity has no runtime
 * dependency on atproto-client.
 *
 * `fetchHandler` wins when both fields are set; `accessJwt` is ignored.
 */
export type Session = {
  did: string;
  accessJwt?: string;
  fetchHandler?: (path: string, init?: RequestInit) => Promise<Response>;
};

/**
 * Restore the user's AT OAuth session via the AuthContext's underlying
 * client and return it in the structural `Session` shape atproto-client
 * expects. `fetchHandler` carries DPoP, refresh and PDS routing — pass the
 * returned Session to `uploadBlob`, `rpc`, `publishPost`, etc.
 *
 * Throws whatever the underlying `restore` throws (typically "session not
 * found" for a stale DID).
 */
export async function sessionFor(
  auth: AuthContext,
  did: string,
): Promise<Session> {
  const oauth = await auth.atproto.client.restore(did);
  // fetchHandler is a method that reads `this`; bind it, since callers
  // invoke it on the returned Session, not on the OAuth session.
  return { did, fetchHandler: oauth.fetchHandler.bind(oauth) };
}
