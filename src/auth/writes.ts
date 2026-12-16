/**
 * [IMPORTANT] writeRecord — thin helper over `OAuthSession.fetchHandler` for
 * the common case of writing a single record on behalf of the logged-in user.
 * Keeps body construction, Content-Type and error handling in one place so
 * consumers do not repeat the same ~15 lines in every call site.
 *
 * Any consumer that needs raw PDS access can still reach
 * `auth.atproto.client.restore(did)` directly.
 */
import type { AuthContext } from "./create.ts";

export interface WriteRecordSpec {
  /** NSID of the collection (e.g. `no.demokratiloftet.post.message`). */
  collection: string;
  /** Record key. Caller is responsible for shape/uniqueness. */
  rkey: string;
  /** The record body. Include the `$type` field. */
  record: Record<string, unknown>;
}

export interface WriteRecordResult {
  /** `at://<did>/<collection>/<rkey>`, as returned by the PDS. */
  uri: string;
  /** Content-addressed hash of the record, as returned by the PDS. */
  cid: string;
}

/**
 * Write a record to the user's PDS repo via their OAuth session. Restores
 * the session from the auth store and calls `com.atproto.repo.putRecord`
 * through the OAuth client's DPoP-bound fetch handler.
 *
 * Throws on any non-2xx response with the status and raw body attached to
 * the message so callers can surface a meaningful error.
 */
export async function writeRecord(
  auth: AuthContext,
  did: string,
  spec: WriteRecordSpec,
): Promise<WriteRecordResult> {
  const session = await auth.atproto.client.restore(did);
  const body = JSON.stringify({
    repo: did,
    collection: spec.collection,
    rkey: spec.rkey,
    record: spec.record,
  });
  const response = await session.fetchHandler(
    "/xrpc/com.atproto.repo.putRecord",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    },
  );
  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    throw new Error(`PDS putRecord failed: ${response.status} ${detail}`);
  }
  const parsed = (await response.json()) as {
    uri: string;
    cid: string;
  };
  return { uri: parsed.uri, cid: parsed.cid };
}
