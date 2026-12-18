// Covers buildAuth — the env-driven factory that assembles AuthContext
// without the consumer rewriting the same env parsing + HTTPS/key safety
// check. Returns undefined when APP_ORIGIN is unset (the convention for
// "run without auth"); throws when a production-only safety rule is
// violated.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildAuth } from "../src/auth/env-builder.ts";
import { AuthService } from "../src/auth/service.ts";

function withTempStore(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), "loftet-env-build-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const hexKey = "a".repeat(64);

test("buildAuth returns undefined when APP_ORIGIN is unset", () => {
  assert.equal(buildAuth({ env: {} }), undefined);
  assert.equal(buildAuth({ env: { APP_ORIGIN: "" } }), undefined);
});

test("buildAuth returns an AuthContext for an http loopback origin without requiring a key", (t) => {
  const result = buildAuth({
    env: {
      APP_ORIGIN: "http://127.0.0.1:3000",
      AUTH_STORE_PATH: withTempStore(t),
    },
  });
  assert.ok(result, "expected an AuthContext for http origin");
  assert.ok(result.service instanceof AuthService);
});

test("buildAuth throws when APP_ORIGIN is https:// but AUTH_ENCRYPTION_KEY is missing", (t) => {
  assert.throws(
    () =>
      buildAuth({
        env: {
          APP_ORIGIN: "https://app.example",
          AUTH_STORE_PATH: withTempStore(t),
        },
      }),
    /AUTH_ENCRYPTION_KEY is required/,
  );
});

test("buildAuth accepts https:// origin when AUTH_ENCRYPTION_KEY is set", (t) => {
  const result = buildAuth({
    env: {
      APP_ORIGIN: "https://app.example",
      AUTH_ENCRYPTION_KEY: hexKey,
      AUTH_STORE_PATH: withTempStore(t),
    },
  });
  assert.ok(result);
});

test("buildAuth forwards scope and providers through to createAuth", (t) => {
  const result = buildAuth({
    env: {
      APP_ORIGIN: "http://127.0.0.1:3000",
      AUTH_STORE_PATH: withTempStore(t),
    },
    scope: "atproto transition:generic",
    providers: [
      {
        id: "demo",
        label: "Demo",
        issuer: "https://issuer.example",
        clientId: "demo-client",
        clientAuth: "none",
        scopes: "openid profile email",
      },
    ],
  });
  assert.ok(result);
  assert.equal(result.atproto.metadata.scope, "atproto transition:generic");
  // Providers configured → gateway is wired up.
  assert.ok(result.gateway, "expected gateway when providers are configured");
});

test("buildAuth defaults storePath to ./private-auth-data when AUTH_STORE_PATH is unset", (t) => {
  // Use a cwd-scoped temp dir as the working directory for this test so the
  // default path does not pollute the repo root.
  const dir = withTempStore(t);
  const prevCwd = process.cwd();
  process.chdir(dir);
  t.after(() => process.chdir(prevCwd));
  const result = buildAuth({
    env: { APP_ORIGIN: "http://127.0.0.1:3000" },
  });
  assert.ok(result);
});
