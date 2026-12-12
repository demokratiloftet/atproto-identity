/**
 * [CRITICAL] AuthService — the main orchestrator for AT Protocol sign-in.
 * Owns the session cookie, browser-session binding, AT OAuth start/finish,
 * session rotation, and the "link another identity" flow. Bug here =
 * session hijack or wrong-user binding.
 */
import { type AuthStore, hash, random } from "./store.ts";
import type {
  AuthRequest,
  AuthResponse,
  AtprotoProvider,
  IdentityProvider,
  AuthenticatedSession,
  StoredFlow,
} from "./types.ts";

const FLOW_TTL = 10 * 60000;
const SESSION_TTL = 8 * 3600000;
const FRESH = 15 * 60000;

const fail = (message: string, status = 400) =>
  Object.assign(new Error(message), { status });

export interface AuthServiceOptions<
  A extends AtprotoProvider = AtprotoProvider,
> {
  store: AuthStore;
  atproto: A;
  providers?: IdentityProvider[];
  origin: string;
  /** Short identifier for the session cookie. Allowed: [a-z0-9-]{1,32}. */
  cookieName?: string;
}
export class AuthService<A extends AtprotoProvider = AtprotoProvider> {
  store: AuthStore;
  atproto: A;
  providers: Map<string, IdentityProvider>;
  origin: string;
  cookieName: string;
  constructor({
    store,
    atproto,
    providers = [],
    origin,
    cookieName = "auth",
  }: AuthServiceOptions<A>) {
    this.store = store;
    this.atproto = atproto;
    this.providers = new Map(providers.map((p) => [p.definition.id, p]));
    this.origin = origin;
    if (!/^[a-z0-9-]{1,32}$/.test(cookieName))
      throw new Error("cookieName must match [a-z0-9-]{1,32}");
    this.cookieName = origin.startsWith("https:")
      ? `__Host-${cookieName}`
      : cookieName;
  }
  token(req: AuthRequest) {
    const cookies = (req.headers.cookie || "").split(";").map((s) => {
      const trimmed = s.trim(),
        eq = trimmed.indexOf("=");
      return eq < 0
        ? [trimmed, ""]
        : [trimmed.slice(0, eq), trimmed.slice(eq + 1)];
    });
    const value = cookies.find(([name]) => name === this.cookieName)?.[1];
    return /^[a-f0-9]{64}$/.test(value || "") ? value : undefined;
  }
  cookie(res: AuthResponse, token: string, ttl = SESSION_TTL) {
    const secure = this.origin.startsWith("https:") ? "; Secure" : "";
    const cookie = `${this.cookieName}=${token}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.floor(ttl / 1000)}${secure}`;
    const prior = res.getHeader("set-cookie");
    const existing = Array.isArray(prior)
      ? prior
      : prior
        ? [String(prior)]
        : [];
    res.setHeader("set-cookie", [...existing, cookie]);
  }
  browser(req: AuthRequest, res: AuthResponse) {
    let token = this.token(req);
    let session = token ? this.store.get("browser", hash(token)) : undefined;
    if (!token || !session) {
      token = random();
      session = {};
      this.store.set("browser", hash(token), session, SESSION_TTL);
      this.cookie(res, token);
    }
    return { token, key: hash(token), session };
  }
  current(req: AuthRequest): AuthenticatedSession | undefined {
    const token = this.token(req);
    if (!token) return undefined;
    const session = this.store.get("browser", hash(token));
    if (!session?.did || typeof session.loginAt !== "number" || !session.epoch)
      return undefined;
    const currentEpoch = this.store.get("epoch", session.did)?.value;
    if (session.epoch !== currentEpoch) return undefined;
    if (!this.store.get("at-session", session.did)) return undefined;
    return {
      ...session,
      did: session.did,
      loginAt: session.loginAt,
      epoch: session.epoch,
      key: hash(token),
    };
  }
  requireUser(req: AuthRequest, { fresh = false } = {}) {
    const user = this.current(req);
    if (!user) throw fail("Sign in with AT Protocol first.", 401);
    if (fresh && Date.now() - user.loginAt > FRESH)
      throw fail(
        "Sign in with AT Protocol again before changing account links.",
        401,
      );
    return user;
  }
  state(req: AuthRequest) {
    const user = this.current(req),
      token = this.token(req);
    const pending = token ? this.store.get("pending", hash(token)) : undefined;
    return {
      local: this.origin.startsWith("http://127.0.0.1:"),
      user: user ? { did: user.did, loginAt: user.loginAt } : null,
      providers: [...this.providers.values()].map((p) => ({
        id: p.definition.id,
        label: p.definition.label,
        demo: p.definition.demo === true,
      })),
      links: user
        ? this.store.listLinks(user.did).map((l) => ({
            provider: l.provider,
            linkedAt: l.linkedAt,
            displayName: l.displayName || `Account …${l.subject.slice(-6)}`,
          }))
        : [],
      pending:
        user && pending?.did === user.did
          ? {
              provider: pending.provider,
              displayName:
                pending.identity.displayName ||
                `Account …${pending.identity.subject.slice(-6)}`,
              issuer: pending.identity.issuer,
            }
          : null,
    };
  }
  loginContext(req: AuthRequest) {
    return { expectedDid: this.current(req)?.did };
  }
  async startAtproto(req: AuthRequest, res: AuthResponse, identifier: unknown) {
    if (
      typeof identifier !== "string" ||
      identifier.length > 2048 ||
      !identifier.trim()
    )
      throw fail("Enter a handle, DID, or account provider URL.");
    const browser = this.browser(req, res),
      id = random();
    this.store.set(
      "flow",
      id,
      { browser: browser.key, purpose: "login", ...this.loginContext(req) },
      FLOW_TTL,
    );
    try {
      const url = await this.atproto.client.authorize(identifier.trim(), {
        state: id,
        prompt: "login",
      });
      return { url: String(url) };
    } catch (e) {
      this.store.del("flow", id);
      throw e;
    }
  }
  async finishAtproto(req: AuthRequest, res: AuthResponse, url: URL) {
    this.checkParams(url);
    const token = this.token(req);
    const binding = token ? hash(token) : undefined;
    const sdkState = this.store.get("at-state", url.searchParams.get("state"));
    const flow = sdkState?.appState
      ? this.store.take(
          "flow",
          sdkState.appState,
          (f) =>
            f.browser === binding &&
            f.purpose === "login" &&
            !!this.store.get("browser", binding),
        )
      : undefined;
    if (!flow || !binding)
      throw fail("Sign-in expired or was started in a different browser.");
    const { session } = await this.atproto.client.callback(url.searchParams);
    if (!this.store.get("browser", binding)) {
      await session.signOut();
      throw fail("Sign-in was cancelled.");
    }
    if (flow.expectedDid && flow.expectedDid !== session.did) {
      await session.signOut();
      throw fail("Sign out before switching AT Protocol account.");
    }
    return this.acceptAtproto(req, res, session, binding);
  }
  acceptAtproto(
    _req: AuthRequest,
    res: AuthResponse,
    session: { did: string },
    binding: string,
  ) {
    const epoch = this.store.get("epoch", session.did)?.value || random(),
      next = random();
    this.store.set("epoch", session.did, { value: epoch });
    this.store.del("browser", binding);
    this.store.del("pending", binding);
    this.store.set(
      "browser",
      hash(next),
      { did: session.did, loginAt: Date.now(), epoch },
      SESSION_TTL,
    );
    this.store.addAccount(session.did);
    this.store.audit(session.did, null, "login");
    this.cookie(res, next);
    return session.did;
  }
  // OIDC sign-in for an identity already linked to an AT account. Does not
  // provision or onboard new accounts — use IdentityGateway for that. Returns
  // 404 from finishIdentity if the verified OIDC subject is not linked.
  async startIdentity(req: AuthRequest, res: AuthResponse, providerId: string) {
    if (this.current(req))
      throw fail("Sign out before starting a new sign-in.");
    const provider = this.providers.get(providerId);
    if (!provider) throw fail("Provider is not configured.", 404);
    const browser = this.browser(req, res),
      state = random();
    const base: StoredFlow = {
      browser: browser.key,
      purpose: "identity-login",
      provider: providerId,
      state,
    };
    this.store.set("flow", state, base, FLOW_TTL);
    try {
      const request = await provider.start(state);
      this.store.set(
        "flow",
        state,
        { ...base, verifier: request.verifier, nonce: request.nonce },
        FLOW_TTL,
      );
      return { url: request.url };
    } catch (e) {
      this.store.del("flow", state);
      throw e;
    }
  }
  async finishIdentity(
    req: AuthRequest,
    res: AuthResponse,
    providerId: string,
    url: URL,
  ) {
    this.checkParams(url);
    const token = this.token(req),
      binding = token ? hash(token) : undefined;
    const provider = this.providers.get(providerId);
    if (!provider) throw fail("Unknown provider.");
    const flow = this.store.take(
      "flow",
      url.searchParams.get("state"),
      (f) =>
        f.purpose === "identity-login" &&
        f.browser === binding &&
        f.provider === providerId &&
        !!this.store.get("browser", binding),
    );
    if (!flow || !binding || !flow.state || !flow.verifier || !flow.nonce)
      throw fail("Sign-in expired or belongs to a different browser.");
    const identity = await provider.callback(url, {
      state: flow.state,
      verifier: flow.verifier,
      nonce: flow.nonce,
    });
    if (!this.store.get("browser", binding))
      throw fail("Sign-in was cancelled.");
    if (identity.issuer !== provider.definition.issuer || !identity.subject)
      throw fail("Invalid identity.");
    const linked = this.store.loginIdentity(identity);
    if (!linked) throw fail("No account linked to this identity.", 404);
    const session = await this.atproto.client.restore(linked.did);
    if (
      session.did !== linked.did ||
      !this.store.get("browser", binding) ||
      this.store.loginIdentity(identity)?.did !== linked.did
    )
      throw fail("Sign-in changed.");
    return this.acceptAtproto(req, res, session, binding);
  }
  async startLink(req: AuthRequest, providerId: string) {
    const user = this.requireUser(req, { fresh: true }),
      provider = this.providers.get(providerId);
    if (!provider) throw fail("Provider is not configured.", 404);
    if (this.store.listLinks(user.did).some((l) => l.provider === providerId))
      throw fail(
        "Remove the existing link before connecting another account.",
        409,
      );
    const state = random(),
      request = await provider.start(state);
    this.store.del("pending", user.key);
    this.store.set(
      "flow",
      state,
      {
        browser: user.key,
        did: user.did,
        purpose: "link",
        provider: providerId,
        state,
        verifier: request.verifier,
        nonce: request.nonce,
      },
      FLOW_TTL,
    );
    return { url: request.url };
  }
  async finishLink(req: AuthRequest, providerId: string, url: URL) {
    this.checkParams(url);
    const user = this.requireUser(req, { fresh: true }),
      provider = this.providers.get(providerId);
    if (!provider) throw fail("Unknown provider.");
    const flow = this.store.take(
      "flow",
      url.searchParams.get("state"),
      (f) =>
        f.purpose === "link" &&
        f.browser === user.key &&
        f.did === user.did &&
        f.provider === providerId,
    );
    if (!flow || !flow.state || !flow.verifier || !flow.nonce)
      throw fail("Account link expired or belongs to a different session.");
    const identity = await provider.callback(url, {
      state: flow.state,
      verifier: flow.verifier,
      nonce: flow.nonce,
    });
    // Logout/account change during network requests must invalidate the result.
    if (this.requireUser(req, { fresh: true }).key !== user.key)
      throw fail("Sign-in changed.");
    this.store.set(
      "pending",
      user.key,
      { did: user.did, provider: providerId, identity },
      FLOW_TTL,
    );
  }
  confirmLink(req: AuthRequest) {
    const user = this.requireUser(req, { fresh: true });
    const pending = this.store.get("pending", user.key);
    if (!pending || pending.did !== user.did)
      throw fail("No pending account link.");
    this.store.link(user.did, pending.provider, pending.identity);
    this.store.del("pending", user.key);
    return { ok: true };
  }
  cancelLink(req: AuthRequest) {
    const user = this.requireUser(req);
    this.store.del("pending", user.key);
    return { ok: true };
  }
  unlink(req: AuthRequest, provider: string) {
    const user = this.requireUser(req, { fresh: true });
    this.store.unlink(user.did, provider);
    return { ok: true };
  }
  async logout(req: AuthRequest, res: AuthResponse) {
    const user = this.current(req),
      token = this.token(req);
    if (token) {
      this.store.del("browser", hash(token));
      this.store.del("pending", hash(token));
    }
    this.cookie(res, "", 0);
    if (user) {
      this.store.del("epoch", user.did);
      try {
        await this.atproto.client.revoke(user.did);
      } catch {
        /* Local logout still takes effect when PDS is down. */
      }
      this.store.del("at-session", user.did);
      this.store.audit(user.did, null, "logout");
    }
    return { ok: true };
  }
  async oauthSession(req: AuthRequest) {
    const user = this.requireUser(req);
    return this.atproto.client.restore(user.did);
  }
  checkParams(url: URL) {
    for (const name of new Set(url.searchParams.keys()))
      if (url.searchParams.getAll(name).length !== 1)
        throw fail("Duplicate OAuth parameter.");
    const state = url.searchParams.get("state");
    if (!state || state.length > 512) throw fail("Invalid OAuth state.");
  }
}
