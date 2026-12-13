import { test } from "node:test";
import assert from "node:assert/strict";
import { createPdsProvisioner } from "../src/index.ts";

type FetchCall = { url: string; init: RequestInit };

function mockFetch(
  responder: (
    call: FetchCall,
  ) =>
    | { status: number; body: unknown }
    | Promise<{ status: number; body: unknown }>,
) {
  const calls: FetchCall[] = [];
  const original = globalThis.fetch;
  globalThis.fetch = (async (
    input: string | URL | Request,
    init?: RequestInit,
  ) => {
    const call = { url: String(input), init: init ?? {} };
    calls.push(call);
    const { status, body } = await responder(call);
    return new Response(
      typeof body === "string" ? body : JSON.stringify(body),
      {
        status,
        headers: { "Content-Type": "application/json" },
      },
    );
  }) as typeof fetch;
  return {
    calls,
    restore: () => {
      globalThis.fetch = original;
    },
  };
}

test("createPdsProvisioner.suggest returns a handle in the configured domain", () => {
  const p = createPdsProvisioner({
    pdsUrl: "http://127.0.0.1:2583",
    handleDomain: "test",
  });
  const [s] = p.suggest!({ provider: "x" });
  assert.equal(s.domain, "test");
  assert.match(s.handle, /^u-[a-f0-9]{8}\.test$/);
});

test("createPdsProvisioner.validate rejects handles outside the domain", () => {
  const p = createPdsProvisioner({
    pdsUrl: "http://127.0.0.1:2583",
    handleDomain: "pilot.example",
  });
  assert.throws(() => p.validate({ handle: "alice.other" }), /Invalid handle/);
  assert.throws(() => p.validate({}), /Invalid handle/);
  assert.throws(() => p.validate(null), /Invalid handle/);
  // Accepts valid handle without throwing.
  p.validate({ handle: "alice.pilot.example" });
});

test("createPdsProvisioner.create POSTs createAccount and returns did+handle", async () => {
  const mock = mockFetch(() => ({
    status: 200,
    body: { did: "did:plc:alice", handle: "u-abc.test" },
  }));
  try {
    const p = createPdsProvisioner({
      pdsUrl: "http://127.0.0.1:2583",
      handleDomain: "test",
    });
    const result = await p.create({ handle: "u-abc.test" });
    assert.deepEqual(result, { did: "did:plc:alice", handle: "u-abc.test" });
    assert.equal(mock.calls.length, 1);
    assert.equal(
      mock.calls[0].url,
      "http://127.0.0.1:2583/xrpc/com.atproto.server.createAccount",
    );
    assert.equal(mock.calls[0].init.method, "POST");
    const body = JSON.parse(mock.calls[0].init.body as string);
    assert.equal(body.handle, "u-abc.test");
    assert.equal(body.email, "u-abc@test.local");
    assert.equal(typeof body.password, "string");
    assert.equal(body.password.length, 64); // 32 bytes hex
  } finally {
    mock.restore();
  }
});

test("createPdsProvisioner.create marks 5xx errors as safeToRetry", async () => {
  const mock = mockFetch(() => ({ status: 503, body: "upstream down" }));
  try {
    const p = createPdsProvisioner({
      pdsUrl: "http://127.0.0.1:2583",
      handleDomain: "test",
    });
    await assert.rejects(
      p.create({ handle: "u-abc.test" }),
      (e: Error & { safeToRetry?: boolean; status?: number }) => {
        assert.equal(e.safeToRetry, true);
        assert.equal(e.status, 502);
        return /createAccount failed \(503\)/.test(e.message);
      },
    );
  } finally {
    mock.restore();
  }
});

test("createPdsProvisioner.create does not mark 4xx errors as safeToRetry", async () => {
  const mock = mockFetch(() => ({ status: 409, body: "handle taken" }));
  try {
    const p = createPdsProvisioner({
      pdsUrl: "http://127.0.0.1:2583",
      handleDomain: "test",
    });
    await assert.rejects(
      p.create({ handle: "u-abc.test" }),
      (e: Error & { safeToRetry?: boolean }) => {
        assert.equal(e.safeToRetry, false);
        return true;
      },
    );
  } finally {
    mock.restore();
  }
});

test("createPdsProvisioner.create uses emailFor override when provided", async () => {
  const mock = mockFetch(() => ({
    status: 200,
    body: { did: "did:plc:x", handle: "alice.test" },
  }));
  try {
    const p = createPdsProvisioner({
      pdsUrl: "http://127.0.0.1:2583",
      handleDomain: "test",
      emailFor: (h) => `${h}@override.example`,
    });
    await p.create({ handle: "alice.test" });
    const body = JSON.parse(mock.calls[0].init.body as string);
    assert.equal(body.email, "alice.test@override.example");
  } finally {
    mock.restore();
  }
});

test("createPdsProvisioner.create passes inviteCode when set", async () => {
  const mock = mockFetch(() => ({
    status: 200,
    body: { did: "did:plc:x", handle: "alice.test" },
  }));
  try {
    const p = createPdsProvisioner({
      pdsUrl: "http://127.0.0.1:2583",
      handleDomain: "test",
      inviteCode: "invite-123",
    });
    await p.create({ handle: "alice.test" });
    const body = JSON.parse(mock.calls[0].init.body as string);
    assert.equal(body.inviteCode, "invite-123");
  } finally {
    mock.restore();
  }
});
