// Covers sessionFor — the 4-line bridge between AuthContext and the
// structural Session shape that atproto-client expects. The actual OAuth
// restore is faked via the AuthContext's atproto.client; the point of the
// test is to lock in that sessionFor returns { did, fetchHandler } with
// fetchHandler carried through verbatim.

import { test } from "node:test";
import assert from "node:assert/strict";
import { sessionFor } from "../src/auth/session-bridge.ts";
import type { AuthContext } from "../src/index.ts";

type MinimalRestore = {
  fetchHandler: (path: string, init?: RequestInit) => Promise<Response>;
};

function fakeAuth(restored: MinimalRestore): AuthContext {
  return {
    atproto: {
      client: {
        async restore(_did: string) {
          return restored as unknown as Awaited<
            ReturnType<AuthContext["atproto"]["client"]["restore"]>
          >;
        },
      },
    },
  } as unknown as AuthContext;
}

test("sessionFor returns { did, fetchHandler } carried from the restored OAuth session", async () => {
  const restoredFetch = async () => new Response("ok");
  const auth = fakeAuth({ fetchHandler: restoredFetch });
  const session = await sessionFor(auth, "did:plc:alice");
  assert.equal(session.did, "did:plc:alice");
  assert.equal(session.fetchHandler, restoredFetch);
  // Does not fabricate an accessJwt; fetchHandler is the sole auth channel.
  assert.equal(session.accessJwt, undefined);
});

test("sessionFor propagates errors from the underlying restore", async () => {
  const auth = {
    atproto: {
      client: {
        async restore() {
          throw new Error("Session not found");
        },
      },
    },
  } as unknown as AuthContext;
  await assert.rejects(
    sessionFor(auth, "did:plc:missing"),
    /Session not found/,
  );
});
