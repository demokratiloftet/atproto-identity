// Covers the `rateLimiter` hook on handleAuthRequest. The hook runs before
// route dispatch and can throw to block the request; the thrown error's
// `.status` becomes the HTTP status. Login, OAuth callback and state are the
// sensitive endpoints — without this hook, every consumer would need to wire
// their own 429 path, and a misconfigured deploy would leave `/auth/*`
// unlimited.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { createAuth, handleAuthRequest } from "../src/index.ts";
import type { IncomingMessage } from "node:http";

function withTempStore(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), "loftet-ratelimit-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

async function startServer(
  t: { after: (fn: () => void) => void },
  rateLimiter: (req: IncomingMessage) => void | Promise<void>,
) {
  const ctx = createAuth({
    origin: "http://127.0.0.1:3000",
    storePath: withTempStore(t),
  });
  const server = createServer(async (req, res) => {
    const handled = await handleAuthRequest(ctx, req, res, { rateLimiter });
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

test("rateLimiter is called with the incoming request", async (t) => {
  const calls: Array<{ method: string; url: string }> = [];
  const origin = await startServer(t, (req) => {
    calls.push({ method: req.method ?? "", url: req.url ?? "" });
  });
  await fetch(`${origin}/auth/me`);
  await fetch(`${origin}/auth/state`);
  assert.equal(calls.length, 2);
  assert.equal(calls[0]!.method, "GET");
  assert.equal(calls[0]!.url, "/auth/me");
  assert.equal(calls[1]!.url, "/auth/state");
});

test("rateLimiter throwing with status 429 returns 429 to the caller", async (t) => {
  const origin = await startServer(t, () => {
    throw Object.assign(new Error("Too many requests"), { status: 429 });
  });
  const response = await fetch(`${origin}/auth/me`);
  assert.equal(response.status, 429);
  assert.deepEqual(await response.json(), { error: "Too many requests" });
});

test("rateLimiter is not called for paths outside /auth/*", async (t) => {
  let called = 0;
  const origin = await startServer(t, () => {
    called++;
  });
  // Non-auth paths fall through handleAuthRequest and return our 404.
  const response = await fetch(`${origin}/api/anything`);
  assert.equal(response.status, 404);
  assert.equal(called, 0);
});

test("rateLimiter async throw with custom status is honoured", async (t) => {
  const origin = await startServer(t, async () => {
    // async throw — the handler awaits the hook.
    throw Object.assign(new Error("Service unavailable"), { status: 503 });
  });
  const response = await fetch(`${origin}/auth/me`);
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { error: "Service unavailable" });
});

test("rateLimiter that returns normally lets the request proceed", async (t) => {
  const origin = await startServer(t, () => {
    // Allow everything.
  });
  // /auth/me on an unauthenticated request returns did:null, status 200.
  const response = await fetch(`${origin}/auth/me`);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { did: null, grants: [] });
});

test("rateLimiter runs before OIDC dispatch — blocks before provider lookup", async (t) => {
  const origin = await startServer(t, () => {
    throw Object.assign(new Error("Blocked"), { status: 429 });
  });
  // /auth/oidc/* would normally 404 on a missing provider; rate-limit short
  // -circuits that so a brute-force cannot probe provider IDs either.
  const response = await fetch(`${origin}/auth/oidc/nonexistent/start`, {
    method: "POST",
  });
  assert.equal(response.status, 429);
});
