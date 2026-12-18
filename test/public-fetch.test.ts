// SSRF regression tests for publicFetch. Every case here must REJECT — if any
// starts passing, a URL that could point at internal infrastructure has become
// fetchable from the auth code paths (OIDC discovery, JWKS, token exchange,
// DID resolution). That is the LOFT-271-class failure mode we are guarding.
//
// These tests exercise the real network layer (no mocks). They are reliable
// because the rejections happen pre-connection in @atproto-labs/fetch-node,
// so there is no outbound traffic and no flakiness from external services.

import { test } from "node:test";
import assert from "node:assert/strict";
import { publicFetch } from "../src/auth/public-transport.ts";

test("publicFetch: rejects http:// scheme (allowHttp is false in prod)", async () => {
  // Even a known-public host must be rejected over http. HTTPS is mandatory
  // for every downstream endpoint publicFetch hits.
  await assert.rejects(publicFetch("http://example.com/"));
});

test("publicFetch: rejects IPv4 loopback — 127.0.0.1", async () => {
  await assert.rejects(publicFetch("https://127.0.0.1/"));
});

test("publicFetch: rejects IPv4 loopback on arbitrary port — 127.0.0.1:2583", async () => {
  // The dev PDS listens here. Fetching it from publicFetch would be the
  // exact SSRF a malicious OIDC discovery doc would try to pull off.
  await assert.rejects(publicFetch("https://127.0.0.1:2583/"));
});

test("publicFetch: rejects IPv6 loopback — ::1", async () => {
  await assert.rejects(publicFetch("https://[::1]/"));
});

test("publicFetch: rejects unspecified address — 0.0.0.0", async () => {
  await assert.rejects(publicFetch("https://0.0.0.0/"));
});

test("publicFetch: rejects RFC 1918 private IPv4 — 10.0.0.1", async () => {
  await assert.rejects(publicFetch("https://10.0.0.1/"));
});

test("publicFetch: rejects RFC 1918 private IPv4 — 172.16.0.1", async () => {
  await assert.rejects(publicFetch("https://172.16.0.1/"));
});

test("publicFetch: rejects RFC 1918 private IPv4 — 192.168.0.1", async () => {
  await assert.rejects(publicFetch("https://192.168.0.1/"));
});

test("publicFetch: rejects link-local IPv4 — 169.254.169.254 (cloud metadata)", async () => {
  // AWS, GCP, Azure and others expose instance metadata here. A bypass of
  // this check would leak cloud credentials from a production VPS.
  await assert.rejects(publicFetch("https://169.254.169.254/"));
});

test("publicFetch: rejects link-local IPv6 — fe80::1", async () => {
  await assert.rejects(publicFetch("https://[fe80::1]/"));
});

test("publicFetch: rejects IPv4-mapped IPv6 private — ::ffff:10.0.0.1", async () => {
  // v4-in-v6 is a classic bypass trick: the host string looks IPv6 but the
  // underlying address is private. The protection must see through it.
  await assert.rejects(publicFetch("https://[::ffff:10.0.0.1]/"));
});

test("publicFetch: rejects IPv4-mapped IPv6 loopback — ::ffff:127.0.0.1", async () => {
  await assert.rejects(publicFetch("https://[::ffff:127.0.0.1]/"));
});

test("publicFetch: rejects file:// scheme", async () => {
  await assert.rejects(publicFetch("file:///etc/passwd"));
});

test("publicFetch: rejects embedded credentials — user:pass@host", async () => {
  // Credentials in the URL smuggle a real request past URL-based allowlists
  // on consumers that filter by host string rather than parsed origin.
  await assert.rejects(publicFetch("https://attacker:pwd@127.0.0.1/"));
});

test("publicFetch: rejects malformed URL", async () => {
  await assert.rejects(publicFetch("not a url"));
});
