import { test } from "node:test";
import assert from "node:assert/strict";
import { writeRecord } from "../src/auth/writes.ts";
import type { AuthContext } from "../src/index.ts";

/** Minimal AuthContext whose `client.restore()` returns a session with a
 *  caller-supplied `fetchHandler`. Enough for writeRecord's contract. */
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
