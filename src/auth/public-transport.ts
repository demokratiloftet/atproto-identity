/**
 * [IMPORTANT] publicFetch — the SSRF-safe fetch used for every outbound
 * network call in production: OIDC discovery, token exchange, DID resolution,
 * PDS calls. ~15 lines of config wrapping @atproto-labs/fetch-node. Verify
 * ssrfProtection, allowHttp, and timeout values are correct.
 */
import { safeFetchWrap } from "@atproto-labs/fetch-node";
import type { Fetch } from "./types.ts";

// Use the SDK ecosystem's connection-time DNS/IP checks, including redirects.
// Keep this separate from restrictedFetch, which protects isolated deployments.
const request = safeFetchWrap({
  ssrfProtection: true,
  allowHttp: false,
  allowCustomPort: true,
  responseMaxSize: 2 * 1024 * 1024,
  timeout: 10000,
});

export const publicFetch: Fetch = (input, init) =>
  // Spread init FIRST so our safe defaults win: a caller cannot accidentally
  // pass redirect: "follow" and bypass the SSRF-safe no-redirect policy.
  request(input, { ...init, redirect: "error" });
