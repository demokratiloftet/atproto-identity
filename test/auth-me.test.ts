import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { createAuth, handleAuthRequest } from "../src/index.ts";
import type { GrantsSource } from "../src/auth/grants.ts";

function withTempStore(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), "loftet-auth-me-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Start an http server that forwards /auth/* to handleAuthRequest and fall
 *  through for anything else. Returns the origin + close(). */
async function startServer(
  t: { after: (fn: () => void) => void },
  options: { grantsSource?: GrantsSource } = {},
) {
  const ctx = createAuth({
    origin: "http://127.0.0.1:3000",
    storePath: withTempStore(t),
  });
  const server = createServer(async (req, res) => {
    const handled = await handleAuthRequest(ctx, req, res, {
      grantsSource: options.grantsSource,
    });
    if (!handled) {
      res.writeHead(404);
      res.end();
    }
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", () => r()));
  const { port } = server.address() as { port: number };
  t.after(() => new Promise<void>((r) => server.close(() => r())));
  return `http://127.0.0.1:${port}`;
}

test("/auth/me returns did=null and empty grants when not signed in", async (t) => {
  const origin = await startServer(t);
  const r = await fetch(`${origin}/auth/me`);
  assert.equal(r.status, 200);
  assert.deepEqual(await r.json(), { did: null, grants: [] });
});

test("/auth/me returns empty grants when no grantsSource is configured", async (t) => {
  // We cannot easily simulate a signed-in session without going through the
  // full OAuth flow; the "did=null + empty grants" path above already covers
  // the empty grantsSource branch for the unauthenticated case. This test
  // documents that grantsSource is optional and defaults to [].
  const origin = await startServer(t);
  const r = await fetch(`${origin}/auth/me`);
  const body = (await r.json()) as { did: unknown; grants: unknown };
  assert.equal(body.did, null);
  assert.deepEqual(body.grants, []);
});

test("grantsSource is not invoked for anonymous requests", async (t) => {
  let calls = 0;
  const origin = await startServer(t, {
    grantsSource: () => {
      calls += 1;
      return [];
    },
  });
  await fetch(`${origin}/auth/me`);
  assert.equal(calls, 0, "grantsSource should not run without a session");
});

test("/auth/me is served under /auth/ and does not short-circuit other handlers", async (t) => {
  const origin = await startServer(t);
  // Unknown /auth/ path gets a 405 from handleAuthRequest (route table miss).
  const unknown = await fetch(`${origin}/auth/not-a-route`);
  assert.equal(unknown.status, 405);
  // Non-/auth path falls through to the server's own handler (404).
  const other = await fetch(`${origin}/other`);
  assert.equal(other.status, 404);
});

// Keep import noise down: these are only to prove the public API compiles.
void (null as unknown as IncomingMessage);
void (null as unknown as ServerResponse);
