// Covers AuthStore.queryAuditLog. The audit table is already written to by
// link/unlink/logout/revoke-all; this suite verifies the read-side used by
// admin consoles and incident-response tooling. A regression here (wrong
// filter, missing LIMIT, incorrect order) would silently break the one tool
// operators reach for after something goes wrong, so filter composition and
// bounds are both exercised.

import { test, type TestContext } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuthStore } from "../src/auth/store.ts";

function newStore(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "loftet-audit-"));
  const store = new AuthStore(dir);
  t.after(() => {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  });
  return store;
}

test("queryAuditLog returns rows in reverse-chronological order", (t) => {
  const store = newStore(t);
  store.audit("did:plc:a", null, "logout");
  store.audit("did:plc:b", "demo", "login-linked");
  store.audit("did:plc:a", null, "revoke-all");
  const rows = store.queryAuditLog();
  assert.equal(rows.length, 3);
  // Most recent first — id DESC matches insertion order with autoincrement.
  assert.equal(rows[0]!.action, "revoke-all");
  assert.equal(rows[1]!.action, "login-linked");
  assert.equal(rows[2]!.action, "logout");
});

test("queryAuditLog filters by did", (t) => {
  const store = newStore(t);
  store.audit("did:plc:a", null, "logout");
  store.audit("did:plc:b", null, "logout");
  store.audit("did:plc:a", null, "revoke-all");
  const rows = store.queryAuditLog({ did: "did:plc:a" });
  assert.equal(rows.length, 2);
  assert.ok(rows.every((r) => r.did === "did:plc:a"));
});

test("queryAuditLog filters by action", (t) => {
  const store = newStore(t);
  store.audit("did:plc:a", null, "logout");
  store.audit("did:plc:b", "demo", "login-linked");
  store.audit("did:plc:c", null, "logout");
  const rows = store.queryAuditLog({ action: "logout" });
  assert.equal(rows.length, 2);
  assert.ok(rows.every((r) => r.action === "logout"));
});

test("queryAuditLog filters by time window (from inclusive, to exclusive)", (t) => {
  const store = newStore(t);
  const base = Date.now();
  // Overwrite `at` directly so we have deterministic times instead of
  // relying on Date.now() calls interleaving within the test.
  store.audit("did:plc:a", null, "early");
  store.audit("did:plc:a", null, "middle");
  store.audit("did:plc:a", null, "late");
  store.db
    .prepare("UPDATE audit SET at = ? WHERE action = 'early'")
    .run(base - 2000);
  store.db
    .prepare("UPDATE audit SET at = ? WHERE action = 'middle'")
    .run(base - 1000);
  store.db.prepare("UPDATE audit SET at = ? WHERE action = 'late'").run(base);

  // from inclusive, to exclusive → only "middle" (at = base - 1000)
  const rows = store.queryAuditLog({ from: base - 1500, to: base });
  assert.equal(rows.length, 1);
  assert.equal(rows[0]!.action, "middle");
});

test("queryAuditLog combines filters with AND", (t) => {
  const store = newStore(t);
  store.audit("did:plc:a", null, "logout");
  store.audit("did:plc:a", null, "revoke-all");
  store.audit("did:plc:b", null, "logout");
  const rows = store.queryAuditLog({ did: "did:plc:a", action: "logout" });
  assert.equal(rows.length, 1);
  assert.equal(rows[0]!.did, "did:plc:a");
  assert.equal(rows[0]!.action, "logout");
});

test("queryAuditLog defaults to a bounded limit of 100", (t) => {
  const store = newStore(t);
  for (let i = 0; i < 150; i++) store.audit("did:plc:x", null, "login-linked");
  const rows = store.queryAuditLog();
  assert.equal(rows.length, 100);
});

test("queryAuditLog clamps a caller-provided limit to [1, 1000]", (t) => {
  const store = newStore(t);
  for (let i = 0; i < 20; i++) store.audit("did:plc:x", null, "login-linked");
  assert.equal(store.queryAuditLog({ limit: 0 }).length, 1);
  assert.equal(store.queryAuditLog({ limit: -5 }).length, 1);
  assert.equal(store.queryAuditLog({ limit: 1_000_000 }).length, 20);
  assert.equal(store.queryAuditLog({ limit: 5 }).length, 5);
});

test("queryAuditLog preserves provider=null for actions without a provider", (t) => {
  const store = newStore(t);
  store.audit("did:plc:a", null, "revoke-all");
  store.audit("did:plc:a", "demo", "login-linked");
  const rows = store.queryAuditLog();
  const revoke = rows.find((r) => r.action === "revoke-all")!;
  const login = rows.find((r) => r.action === "login-linked")!;
  assert.equal(revoke.provider, null);
  assert.equal(login.provider, "demo");
});

test("queryAuditLog returns an empty array when no rows match", (t) => {
  const store = newStore(t);
  store.audit("did:plc:a", null, "logout");
  assert.deepEqual(store.queryAuditLog({ did: "did:plc:missing" }), []);
});
