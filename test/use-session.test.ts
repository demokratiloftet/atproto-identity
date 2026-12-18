// Tests the parseSession function that backs the useSession React hook.
// Keeps React out of the test runtime: the hook itself is a thin wrapper
// around fetch + parseSession, and all the real logic lives in the parser.
// If the parser accepts a malformed payload, UI code downstream would run
// with a bad UserSession shape — this suite guards that boundary.

import { test } from "node:test";
import assert from "node:assert/strict";
import { parseSession } from "../src/client/useSession.ts";

test("parseSession returns null for non-object payloads", () => {
  assert.equal(parseSession(null), null);
  assert.equal(parseSession(undefined), null);
  assert.equal(parseSession("string"), null);
  assert.equal(parseSession(42), null);
  assert.equal(parseSession(true), null);
  assert.equal(parseSession([]), null);
});

test("parseSession returns null when did is missing or not a string", () => {
  assert.equal(parseSession({}), null);
  assert.equal(parseSession({ did: 42 }), null);
  assert.equal(parseSession({ did: null }), null);
});

test("parseSession accepts a minimal signed-in user", () => {
  assert.deepEqual(parseSession({ did: "did:plc:abc" }), {
    did: "did:plc:abc",
  });
});

test("parseSession ignores unknown top-level fields silently", () => {
  // A later server version may add more fields; the parser should not reject
  // the payload or leak those fields into UserSession.
  const parsed = parseSession({
    did: "did:plc:abc",
    nextThing: "value",
    maintenanceFlag: true,
  });
  assert.deepEqual(parsed, { did: "did:plc:abc" });
});
