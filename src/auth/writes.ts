/**
 * [IMPORTANT] writeRecord / uploadBlob / deleteRecord — thin helpers over
 * `OAuthSession.fetchHandler` for the common cases of writing a record,
 * uploading a blob or deleting a record on behalf of the logged-in user. Keep
 * body construction, Content-Type and error handling in one place so consumers
 * do not repeat the same ~15 lines in every call site.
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

/** AT Protocol blob reference, as returned by `com.atproto.repo.uploadBlob`
 *  and as stored in records that attach a blob. */
export interface BlobRef {
  $type: "blob";
  ref: { $link: string };
  mimeType: string;
  size: number;
}

export interface UploadBlobResult {
  /** The blob reference. Embed as-is in a record field that expects a blob. */
  blob: BlobRef;
}

/**
 * Upload a blob to the user's PDS repo via their OAuth session. Restores
 * the session from the auth store and calls `com.atproto.repo.uploadBlob`
 * through the OAuth client's DPoP-bound fetch handler.
 *
 * Caller is responsible for size and mime-type constraints — these are
 * record-specific (defined by the lexicon of the record that will reference
 * the blob) and the PDS will reject anything outside its own limits. This
 * helper is lexicon-agnostic.
 *
 * Throws on any non-2xx response with the status and raw body attached to
 * the message so callers can surface a meaningful error.
 */
export async function uploadBlob(
  auth: AuthContext,
  did: string,
  bytes: Uint8Array,
  mimeType: string,
): Promise<UploadBlobResult> {
  const session = await auth.atproto.client.restore(did);
  const response = await session.fetchHandler(
    "/xrpc/com.atproto.repo.uploadBlob",
    {
      method: "POST",
      headers: { "Content-Type": mimeType },
      // Uint8Array is a valid BodyInit at runtime, but TypeScript's node
      // fetch types reject it directly; cast through BodyInit.
      body: bytes as unknown as BodyInit,
    },
  );
  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    throw new Error(`PDS uploadBlob failed: ${response.status} ${detail}`);
  }
  const parsed = (await response.json()) as { blob: BlobRef };
  return { blob: parsed.blob };
}

export interface DeleteRecordSpec {
  /** NSID of the collection (e.g. `no.demokratiloftet.post.message`). */
  collection: string;
  /** Record key to delete. */
  rkey: string;
}

/**
 * Delete a record from the user's PDS repo via their OAuth session. Restores
 * the session from the auth store and calls `com.atproto.repo.deleteRecord`
 * through the OAuth client's DPoP-bound fetch handler.
 *
 * The PDS treats deletion of an already-missing record as a success, so this
 * is safe to call again. Throws on any non-2xx response with the status and
 * raw body attached to the message so callers can surface a meaningful error.
 */
export async function deleteRecord(
  auth: AuthContext,
  did: string,
  spec: DeleteRecordSpec,
): Promise<void> {
  const session = await auth.atproto.client.restore(did);
  const body = JSON.stringify({
    repo: did,
    collection: spec.collection,
    rkey: spec.rkey,
  });
  const response = await session.fetchHandler(
    "/xrpc/com.atproto.repo.deleteRecord",
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
    },
  );
  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    throw new Error(`PDS deleteRecord failed: ${response.status} ${detail}`);
  }
}
