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

function withTempStore(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), "loftet-auth-me-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

/** Start an http server that forwards /auth/* to handleAuthRequest and falls
 *  through for anything else. Returns the origin. */
async function startServer(t: { after: (fn: () => void) => void }) {
  const ctx = createAuth({
    origin: "http://127.0.0.1:3000",
    storePath: withTempStore(t),
  });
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
  return `http://127.0.0.1:${port}`;
}

test("/auth/me returns did=null when not signed in", async (t) => {
  const origin = await startServer(t);
  const r = await fetch(`${origin}/auth/me`);
  assert.equal(r.status, 200);
  assert.deepEqual(await r.json(), { did: null });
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
