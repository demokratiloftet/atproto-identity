/**
 * [IMPORTANT] handleAuthRequest — Node http(s) request handler for the standard
 * /auth/* endpoints. Returns true when the request matched an auth route and
 * was handled (including errors); false when the caller should continue its
 * own routing. Consumers wire this in once instead of hand-rolling body
 * parsing, route dispatch, and error mapping.
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import type { AuthService } from "./service.ts";
import { IdentityGateway } from "../identity/gateway.ts";
import type { GrantsSource } from "./grants.ts";

const JSON_BODY_LIMIT = 64 * 1024;

export interface AuthRoutes {
  service: AuthService;
  atproto: { metadata: object };
}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > JSON_BODY_LIMIT)
      throw Object.assign(new Error("Payload too large"), { status: 413 });
    chunks.push(chunk as Buffer);
  }
  if (!size) return {};
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw Object.assign(new Error("Invalid JSON"), { status: 400 });
  }
}

function writeJson(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(body));
}

function writeError(res: ServerResponse, e: unknown) {
  const status =
    e && typeof e === "object" && "status" in e && typeof e.status === "number"
      ? e.status
      : 500;
  writeJson(res, status, {
    error: e instanceof Error && e.message ? e.message : "Request failed",
  });
}

interface HandlerArgs {
  ctx: AuthRoutes;
  req: IncomingMessage;
  res: ServerResponse;
  url: URL;
  redirectTo: string;
  grantsSource?: GrantsSource;
}

type Handler = (args: HandlerArgs) => Promise<void> | void;

const routes: Record<string, Handler> = {
  "GET /auth/client-metadata.json": ({ ctx, res }) =>
    writeJson(res, 200, ctx.atproto.metadata),

  "GET /auth/state": ({ ctx, req, res }) =>
    writeJson(res, 200, ctx.service.state(req)),

  "GET /auth/me": async ({ ctx, req, res, grantsSource }) => {
    const session = ctx.service.current(req);
    const did = session?.did ?? null;
    const grants =
      did && grantsSource ? await Promise.resolve(grantsSource(did)) : [];
    writeJson(res, 200, { did, grants });
  },

  "POST /auth/atproto/start": async ({ ctx, req, res }) => {
    const body = (await readJsonBody(req)) as { identifier?: unknown };
    const result = await ctx.service.startAtproto(req, res, body?.identifier);
    writeJson(res, 200, result);
  },

  "GET /auth/atproto/callback": async ({ ctx, req, res, url, redirectTo }) => {
    await ctx.service.finishAtproto(req, res, url);
    res.writeHead(302, { Location: redirectTo });
    res.end();
  },

  "POST /auth/logout": async ({ ctx, req, res }) => {
    await ctx.service.logout(req, res);
    writeJson(res, 200, { ok: true });
  },

  // Self-service "log me out of all devices". Requires an authenticated
  // session; revokes every session for the caller's DID and clears the
  // current cookie. Operator-initiated revocation (security incident, GDPR
  // response) uses `authService.revokeAll(did)` directly and attaches its
  // own authorization check.
  "POST /auth/revoke-all": async ({ ctx, req, res }) => {
    await ctx.service.revokeAllSelf(req, res);
    writeJson(res, 200, { ok: true });
  },

  // Gateway-only routes. Listed here so devs get a clear 404 instead of a
  // silent fall-through when createAuth was called without a provisioner.
  "POST /auth/gateway/confirm-identity": ({ ctx, req, res }) =>
    writeJson(res, 200, requireGateway(ctx).confirmIdentity(req, res)),

  "POST /auth/gateway/create-account": async ({ ctx, req, res }) => {
    const body = await readJsonBody(req);
    writeJson(
      res,
      200,
      await requireGateway(ctx).createIdentityAccount(req, body),
    );
  },
};

function requireGateway(ctx: AuthRoutes): IdentityGateway {
  if (!(ctx.service instanceof IdentityGateway))
    throw Object.assign(new Error("Account provisioning is not enabled."), {
      status: 404,
    });
  return ctx.service;
}

// Dynamic OIDC routes, one pair per configured IdentityProvider:
//   POST /auth/oidc/:providerId/start
//   GET  /auth/oidc/:providerId/callback
const OIDC_PATH = /^\/auth\/oidc\/([a-z][a-z0-9-]{0,40})\/(start|callback)$/;

export interface HandleAuthRequestOptions {
  /** Where OIDC/AT OAuth callbacks redirect after a successful finish. */
  redirectTo?: string;
  /** Called by `GET /auth/me` to produce the signed-in user's role grants.
   *  Omit to have `/auth/me` always return an empty grants array. */
  grantsSource?: GrantsSource;
  /**
   * Called before each matched `/auth/*` request is dispatched. Throw to
   * block the request — the thrown error's `.status` becomes the HTTP
   * status. Use 429 for "too many requests":
   *
   *     rateLimiter: (req) => {
   *       if (overLimit(req.socket.remoteAddress))
   *         throw Object.assign(new Error("Too many requests"), { status: 429 });
   *     }
   *
   * Return (or resolve) to allow. The hook runs for every `/auth/*` path,
   * including OIDC callbacks — scope with `req.url` / `req.method` as the
   * caller sees fit. `/auth/*` endpoints handle unauthenticated input
   * (login, OAuth callback, state), so brute-force and bot-storm
   * mitigation belongs here rather than in each consumer.
   */
  rateLimiter?: (req: IncomingMessage) => void | Promise<void>;
}

export async function handleAuthRequest(
  ctx: AuthRoutes,
  req: IncomingMessage,
  res: ServerResponse,
  {
    redirectTo = "/",
    grantsSource,
    rateLimiter,
  }: HandleAuthRequestOptions = {},
): Promise<boolean> {
  const url = new URL(req.url ?? "/", "http://localhost");
  if (!url.pathname.startsWith("/auth/")) return false;

  if (rateLimiter) {
    try {
      await rateLimiter(req);
    } catch (e) {
      writeError(res, e);
      return true;
    }
  }

  const oidc = OIDC_PATH.exec(url.pathname);
  if (oidc) {
    const [, providerId, action] = oidc;
    const method = req.method ?? "GET";
    const expected = action === "start" ? "POST" : "GET";
    if (method !== expected) {
      res.setHeader("Allow", expected);
      writeJson(res, 405, { error: "Method not allowed" });
      return true;
    }
    const gateway = requireGateway(ctx);
    try {
      if (action === "start") {
        writeJson(res, 200, await gateway.startIdentity(req, res, providerId));
      } else {
        await gateway.finishIdentity(req, res, providerId, url);
        res.writeHead(302, { Location: redirectTo });
        res.end();
      }
    } catch (e) {
      writeError(res, e);
    }
    return true;
  }

  const handler = routes[`${req.method ?? "GET"} ${url.pathname}`];
  if (!handler) {
    res.setHeader("Allow", "GET, POST");
    writeJson(res, 405, { error: "Method not allowed" });
    return true;
  }
  try {
    await handler({ ctx, req, res, url, redirectTo, grantsSource });
  } catch (e) {
    writeError(res, e);
  }
  return true;
}
