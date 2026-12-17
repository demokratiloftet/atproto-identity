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
  assert.equal(parseSession({ grants: [] }), null);
});

test("parseSession accepts a minimal signed-in user with no grants", () => {
  assert.deepEqual(parseSession({ did: "did:plc:abc" }), {
    did: "did:plc:abc",
    grants: [],
  });
});

test("parseSession keeps well-formed grants and drops malformed ones", () => {
  const body = {
    did: "did:plc:abc",
    grants: [
      { subject: "did:plc:abc", role: "arrangor" },
      { subject: "did:plc:abc", role: "trener", scope: "team-a" },
      { subject: 42, role: "spiller" }, // bad subject type
      { role: "coach" }, // missing subject
      "not an object", // not an object
      null,
      { subject: "did:plc:abc" }, // missing role
    ],
  };
  const parsed = parseSession(body);
  assert.deepEqual(parsed, {
    did: "did:plc:abc",
    grants: [
      { subject: "did:plc:abc", role: "arrangor" },
      { subject: "did:plc:abc", role: "trener", scope: "team-a" },
    ],
  });
});

test("parseSession preserves optional expiresAt in several shapes", () => {
  const now = Date.now();
  const nowDate = new Date(now);
  const body = {
    did: "did:plc:abc",
    grants: [
      { subject: "did:plc:abc", role: "r1", expiresAt: "2027-01-15T00:00:00Z" },
      { subject: "did:plc:abc", role: "r2", expiresAt: now },
      { subject: "did:plc:abc", role: "r3", expiresAt: nowDate },
      { subject: "did:plc:abc", role: "r4", expiresAt: {} }, // bad — dropped
    ],
  };
  const grants = parseSession(body)!.grants;
  assert.equal(grants.length, 4);
  assert.equal(grants[0]!.expiresAt, "2027-01-15T00:00:00Z");
  assert.equal(grants[1]!.expiresAt, now);
  assert.equal(grants[2]!.expiresAt, nowDate);
  assert.equal("expiresAt" in grants[3]!, false);
});

test("parseSession returns empty grants when grants is missing or not an array", () => {
  assert.deepEqual(parseSession({ did: "did:plc:abc", grants: "nope" }), {
    did: "did:plc:abc",
    grants: [],
  });
  assert.deepEqual(parseSession({ did: "did:plc:abc", grants: null }), {
    did: "did:plc:abc",
    grants: [],
  });
  assert.deepEqual(parseSession({ did: "did:plc:abc" }), {
    did: "did:plc:abc",
    grants: [],
  });
});

test("parseSession ignores unknown top-level fields silently", () => {
  // A later server version may add more fields; the parser should not reject
  // the payload or leak those fields into UserSession.
  const parsed = parseSession({
    did: "did:plc:abc",
    grants: [],
    nextThing: "value",
    maintenanceFlag: true,
  });
  assert.deepEqual(parsed, { did: "did:plc:abc", grants: [] });
});
