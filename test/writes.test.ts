import { test } from "node:test";
import assert from "node:assert/strict";
import { writeRecord, uploadBlob, deleteRecord } from "../src/auth/writes.ts";
import type { AuthContext } from "../src/index.ts";

/** Minimal AuthContext whose `client.restore()` returns a session with a
 *  caller-supplied `fetchHandler`. Enough for the write helpers. */
function mockAuth(
  fetchHandler: (path: string, init?: RequestInit) => Promise<Response>,
): AuthContext {
  return {
    atproto: {
      client: {
        restore: async () => ({ fetchHandler }),
      },
    },
  } as unknown as AuthContext;
}

test("writeRecord posts putRecord with the given spec and returns uri/cid", async () => {
  let capturedPath: string | undefined;
  let capturedInit: RequestInit | undefined;
  const auth = mockAuth(async (path, init) => {
    capturedPath = path;
    capturedInit = init;
    return Response.json({
      uri: "at://did:plc:abc/org.example.post/r1",
      cid: "bafyreicid",
    });
  });

  const result = await writeRecord(auth, "did:plc:abc", {
    collection: "org.example.post",
    rkey: "r1",
    record: { $type: "org.example.post", text: "hello" },
  });

  assert.equal(result.uri, "at://did:plc:abc/org.example.post/r1");
  assert.equal(result.cid, "bafyreicid");
  assert.equal(capturedPath, "/xrpc/com.atproto.repo.putRecord");
  assert.equal(capturedInit?.method, "POST");
  assert.deepEqual(JSON.parse(String(capturedInit?.body)), {
    repo: "did:plc:abc",
    collection: "org.example.post",
    rkey: "r1",
    record: { $type: "org.example.post", text: "hello" },
  });
});

test("writeRecord throws when the PDS returns a non-2xx response", async () => {
  const auth = mockAuth(
    async () => new Response("InvalidRecord", { status: 400 }),
  );

  await assert.rejects(
    writeRecord(auth, "did:plc:abc", {
      collection: "org.example.post",
      rkey: "r1",
      record: {},
    }),
    /putRecord failed: 400 InvalidRecord/,
  );
});

test("uploadBlob posts bytes with the given mime type and returns the blob ref", async () => {
  let capturedPath: string | undefined;
  let capturedInit: RequestInit | undefined;
  const auth = mockAuth(async (path, init) => {
    capturedPath = path;
    capturedInit = init;
    return Response.json({
      blob: {
        $type: "blob",
        ref: { $link: "bafblobcid" },
        mimeType: "image/png",
        size: 4,
      },
    });
  });

  const bytes = new Uint8Array([1, 2, 3, 4]);
  const result = await uploadBlob(auth, "did:plc:abc", bytes, "image/png");

  assert.equal(result.blob.$type, "blob");
  assert.equal(result.blob.ref.$link, "bafblobcid");
  assert.equal(result.blob.mimeType, "image/png");
  assert.equal(result.blob.size, 4);
  assert.equal(capturedPath, "/xrpc/com.atproto.repo.uploadBlob");
  assert.equal(capturedInit?.method, "POST");
  assert.equal(
    new Headers(capturedInit?.headers).get("Content-Type"),
    "image/png",
  );
  assert.deepEqual(capturedInit?.body, bytes);
});

test("uploadBlob throws when the PDS returns a non-2xx response", async () => {
  const auth = mockAuth(
    async () => new Response("BlobTooLarge", { status: 413 }),
  );

  await assert.rejects(
    uploadBlob(auth, "did:plc:abc", new Uint8Array(1), "image/png"),
    /uploadBlob failed: 413 BlobTooLarge/,
  );
});

test("deleteRecord posts deleteRecord with repo/collection/rkey", async () => {
  let capturedPath: string | undefined;
  let capturedInit: RequestInit | undefined;
  const auth = mockAuth(async (path, init) => {
    capturedPath = path;
    capturedInit = init;
    return new Response("{}", { status: 200 });
  });

  await deleteRecord(auth, "did:plc:abc", {
    collection: "org.example.post",
    rkey: "r1",
  });

  assert.equal(capturedPath, "/xrpc/com.atproto.repo.deleteRecord");
  assert.equal(capturedInit?.method, "POST");
  assert.deepEqual(JSON.parse(String(capturedInit?.body)), {
    repo: "did:plc:abc",
    collection: "org.example.post",
    rkey: "r1",
  });
});

test("deleteRecord throws when the PDS returns a non-2xx response", async () => {
  const auth = mockAuth(
    async () => new Response("InvalidRequest", { status: 400 }),
  );

  await assert.rejects(
    deleteRecord(auth, "did:plc:abc", {
      collection: "org.example.post",
      rkey: "r1",
    }),
    /deleteRecord failed: 400 InvalidRequest/,
  );
});
