/**
 * [DEV-ONLY — skip in review]
 * restrictedFetch — origin-rewriting HTTP proxy used by the local sandbox so
 * the OAuth client can see http://pds.test while actually reaching 127.0.0.1
 * (preserving Host so JWT audience / DPoP htu match). Not used in production —
 * production uses publicFetch (SSRF-safe, HTTPS-only).
 */
import type { Fetch } from "./types.ts";
import http from "node:http";

// Rewrites origin for isolated HTTP dev while preserving the Host header so
// JWT audience and DPoP htu match the original URL. Native fetch cannot
// override Host, so the rewrite path falls back to http.request.
export function restrictedFetch(
  routes: Record<string, string>,
  fetchImpl: Fetch = fetch,
): Fetch {
  const allowed = new Map(Object.entries(routes));
  return async (input, init = {}) => {
    const request = new Request(input, init);
    const original = new URL(request.url);
    const target = allowed.get(original.origin);
    if (!target || original.username || original.password)
      throw new Error("Auth network destination is not allowed");
    const destination = new URL(original.pathname + original.search, target);
    const signal = AbortSignal.any([
      request.signal,
      AbortSignal.timeout(10000),
    ]);
    if (destination.origin === original.origin)
      return fetchImpl(request, { redirect: "error", signal });
    if (original.protocol !== "http:" || destination.protocol !== "http:")
      throw new Error(
        "Origin rewriting is only supported for isolated HTTP development",
      );
    const body = ["GET", "HEAD"].includes(request.method)
      ? undefined
      : Buffer.from(await request.arrayBuffer());
    return new Promise<Response>((resolve, reject) => {
      const headers = Object.fromEntries(request.headers);
      headers.host = original.host;
      if (body) headers["content-length"] = String(body.length);
      const outgoing = http.request(
        destination,
        { method: request.method, headers, signal },
        (incoming) => {
          const chunks: Buffer[] = [];
          incoming.on("data", (c) => chunks.push(c));
          incoming.on("error", reject);
          incoming.on("end", () =>
            resolve(
              new Response(Buffer.concat(chunks), {
                status: incoming.statusCode ?? 502,
                headers: new Headers(
                  incoming.headers as Record<string, string>,
                ),
              }),
            ),
          );
        },
      );
      outgoing.on("error", reject);
      outgoing.end(body);
    });
  };
}

export { publicFetch } from "./public-transport.ts";
