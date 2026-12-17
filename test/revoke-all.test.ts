// Covers revokeAll(did) and revokeAllSelf(req, res). revokeAll is the
// operator-facing primitive used for security incidents and GDPR erasure;
// revokeAllSelf is the user-facing "log me out of all devices" flow served
// via POST /auth/revoke-all. Both go through the epoch mechanism — bump the
// server-side epoch for the DID and every existing cookie stops validating
// at the next request.

import { test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { AuthStore, random, hash } from "../src/auth/store.ts";
import { AuthService } from "../src/auth/service.ts";
import type { AtprotoProvider } from "../src/auth/types.ts";
import { TestResponse, testSession } from "./helpers.ts";
import { createAuth, handleAuthRequest } from "../src/index.ts";

const origin = "http://127.0.0.1:3000";
const did = "did:plc:alice";

function setup(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "loftet-revoke-"));
  const store = new AuthStore(dir);
  t.after(() => {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  });
  let revokeCalls = 0;
  const client: AtprotoProvider["client"] = {
    callback: async () => ({
      session: { did, signOut: async () => {} },
      state: "flow",
    }),
    restore: async () => testSession(did),
    revoke: async () => {
      revokeCalls++;
    },
    authorize: async () => new URL("http://127.0.0.1:2583/oauth/authorize"),
  };
  const auth = new AuthService({
    store,
    atproto: { client },
    providers: [],
    origin,
  });
  // Seed a signed-in session for alice.
  const token = random();
  const key = hash(token);
  const req = { headers: { cookie: `auth=${token}` } };
  const res = new TestResponse();
  store.set("browser", key, { did, loginAt: Date.now(), epoch: "v1" });
  store.set("epoch", did, { value: "v1" });
  store.set("at-session", did, { token: "sensitive-test-token" });
  return {
    store,
    auth,
    req,
    res,
    revokeCalls: () => revokeCalls,
  };
}

test("revokeAll deletes epoch and at-session for the DID, and calls PDS revoke", async (t) => {
  const { store, auth, revokeCalls } = setup(t);
  assert.ok(store.get("epoch", did), "pre: epoch exists");
  assert.ok(store.get("at-session", did), "pre: at-session exists");
  await auth.revokeAll(did);
  assert.equal(store.get("epoch", did), undefined, "epoch deleted");
  assert.equal(store.get("at-session", did), undefined, "at-session deleted");
  assert.equal(revokeCalls(), 1, "PDS revoke called once");
});

test("revokeAll invalidates existing cookies via epoch bump", async (t) => {
  const { store, auth, req } = setup(t);
  // The seeded browser session currently validates.
  assert.ok(auth.current(req), "pre: session is valid");
  await auth.revokeAll(did);
  // Same cookie, same browser entry — but epoch mismatch now.
  assert.equal(auth.current(req), undefined, "session no longer validates");
});

test("revokeAll is idempotent — safe to call for a DID with no active sessions", async (t) => {
  const { store, auth } = setup(t);
  // First revoke clears state.
  await auth.revokeAll(did);
  // Second revoke should not throw.
  await auth.revokeAll(did);
  assert.equal(store.get("epoch", did), undefined);
});

test("revokeAll writes a 'revoke-all' audit entry", async (t) => {
  const { store, auth } = setup(t);
  await auth.revokeAll(did);
  const rows = store.db
    .prepare(
      "SELECT did, action, provider FROM audit WHERE did=? ORDER BY id DESC LIMIT 1",
    )
    .all(did);
  assert.equal(rows.length, 1);
  assert.equal(rows[0]!.action, "revoke-all");
  assert.equal(rows[0]!.provider, null);
});

test("revokeAll survives a PDS revoke failure — local invalidation still takes effect", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "loftet-revoke-fail-"));
  const store = new AuthStore(dir);
  t.after(() => {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const client: AtprotoProvider["client"] = {
    callback: async () => ({
      session: { did, signOut: async () => {} },
      state: "flow",
    }),
    restore: async () => testSession(did),
    revoke: async () => {
      throw new Error("PDS unreachable");
    },
    authorize: async () => new URL("http://127.0.0.1:2583/oauth/authorize"),
  };
  const auth = new AuthService({
    store,
    atproto: { client },
    providers: [],
    origin,
  });
  store.set("epoch", did, { value: "v1" });
  store.set("at-session", did, { token: "x" });
  // Must not throw — local state matters more than PDS acknowledgement.
  await auth.revokeAll(did);
  assert.equal(store.get("epoch", did), undefined);
  assert.equal(store.get("at-session", did), undefined);
});

test("revokeAllSelf requires a signed-in user", async (t) => {
  const { auth } = setup(t);
  const anon = { headers: {} };
  await assert.rejects(
    auth.revokeAllSelf(anon, new TestResponse()),
    /Sign in with AT Protocol first/,
  );
});

test("revokeAllSelf clears the browser cookie on the response", async (t) => {
  const { auth, req, res } = setup(t);
  await auth.revokeAllSelf(req, res);
  const setCookie = res.getHeader("set-cookie");
  assert.ok(setCookie, "set-cookie header must be set");
  const value = Array.isArray(setCookie)
    ? setCookie.join(";")
    : String(setCookie);
  // The cookie is cleared by setting an empty value with Max-Age=0.
  assert.match(value, /auth=/);
  assert.match(value, /Max-Age=0/);
});

// Integration test: POST /auth/revoke-all via handleAuthRequest.
test("POST /auth/revoke-all returns 401 without a session", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "loftet-revoke-http-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const ctx = createAuth({ origin, storePath: dir });
  const server = createServer(async (req, res) => {
    const handled = await handleAuthRequest(ctx, req, res);
    if (!handled) {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const { port } = server.address() as { port: number };
  t.after(() => new Promise<void>((r) => server.close(() => r())));
  const response = await fetch(`http://127.0.0.1:${port}/auth/revoke-all`, {
    method: "POST",
  });
  assert.equal(response.status, 401);
});
