/**
 * [CRITICAL] IdentityGateway extends AuthService with the OIDC-first
 * onboarding flow: organisation OIDC login first (Vipps / BankID / Idrettens
 * ID), then AT OAuth to restore or provision an AT account, then permanent
 * link. Most-branching file in the library — multiple TOCTOU checkpoints
 * after each await. Bug here = wrong AT account linked to wrong identity.
 */
import { isAtprotoDid } from "@atproto/did";
import { accountInput } from "./types.ts";
import type {
  AuthRequest,
  AuthResponse,
  AtprotoProvider,
  StoredFlow,
} from "../auth/types.ts";
import { AuthService, type AuthServiceOptions } from "../auth/service.ts";
import { hash, random } from "../auth/store.ts";
import type { Provisioner } from "./types.ts";
export interface IdentityGatewayOptions<
  A extends AtprotoProvider = AtprotoProvider,
> extends AuthServiceOptions<A> {
  provisioner?: Provisioner;
  entryProviders?: string[];
}
const TTL = 10 * 60000;
const fail = (message: string, status = 400) =>
  Object.assign(new Error(message), { status });
// One process. OIDC identities come exclusively from the configured provider.
export class IdentityGateway<
  A extends AtprotoProvider = AtprotoProvider,
> extends AuthService<A> {
  provisioner?: Provisioner;
  entryProviders: Set<string>;
  constructor(options: IdentityGatewayOptions<A>) {
    super(options);
    this.provisioner = options.provisioner;
    // Default: all configured providers are valid entry points. Supply
    // `entryProviders` explicitly only to restrict which providers can
    // initiate sign-in (e.g. limit onboarding to a single federation).
    this.entryProviders = new Set(
      options.entryProviders ??
        (options.providers ?? []).map((p) => p.definition.id),
    );
  }
  onboarding(req: AuthRequest) {
    const token = this.token(req),
      session = token ? this.store.get("browser", hash(token)) : undefined;
    return session?.onboarding && session.onboarding.expires > Date.now()
      ? session.onboarding
      : undefined;
  }
  requireOnboarding(req: AuthRequest) {
    const value = this.onboarding(req);
    if (!value) throw fail("Sign in with the organisation again.", 401);
    return value;
  }
  // Pending or completed account-creation record for this organisation identity.
  signupFor(identity: { issuer: string; subject: string }) {
    return this.store.get("identity-signup", this.store.identityKey(identity));
  }
  state(req: AuthRequest) {
    const state = super.state(req),
      entry = this.onboarding(req);
    const signup = entry && this.signupFor(entry.identity);
    return {
      ...state,
      entryProviders: state.providers.filter((p) =>
        this.entryProviders.has(p.id),
      ),
      onboarding: entry
        ? {
            provider: entry.provider,
            displayName:
              entry.identity.displayName || "Your organisation account",
            candidateDid: entry.candidateDid,
            expectedHandle: signup?.handle,
            expectedDid: entry.expectedDid || signup?.did,
            canCreate:
              !!this.provisioner &&
              (!this.provisioner.choices ||
                this.provisioner.choices({ provider: entry.provider }).length >
                  0) &&
              !entry.expectedDid &&
              !signup,
            suggestions: entry.suggestions || [],
            handleChoices:
              this.provisioner?.choices?.({ provider: entry.provider }) || [],
            domain: this.provisioner?.domain,
            needsReview:
              signup?.status === "creating" ||
              signup?.status === "needs-review",
          }
        : null,
    };
  }
  async startIdentity(req: AuthRequest, res: AuthResponse, providerId: string) {
    if (this.current(req))
      throw fail("Sign out before starting a new sign-in.");
    const provider = this.providers.get(providerId);
    if (!provider || !this.entryProviders.has(providerId))
      throw fail("Sign-in is not configured for this provider.");
    // New cookie also invalidates older pending login attempts in this browser.
    const prior = this.token(req);
    if (prior) this.store.del("browser", hash(prior));
    const token = random(),
      binding = hash(token),
      state = random();
    this.store.set("browser", binding, {}, TTL);
    this.cookie(res, token, TTL);
    const flow: StoredFlow = {
      browser: binding,
      purpose: "identity-login",
      provider: providerId,
      state,
    };
    this.store.set("flow", state, flow, TTL);
    try {
      const request = await provider.start(state);
      if (!this.store.get("browser", binding))
        throw fail("Sign-in was cancelled.");
      this.store.set(
        "flow",
        state,
        { ...flow, verifier: request.verifier, nonce: request.nonce },
        TTL,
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
    const purpose = this.store.get(
      "flow",
      url.searchParams.get("state"),
    )?.purpose;
    if (purpose !== "identity-login")
      return this.finishLink(req, providerId, url);
    const token = this.token(req),
      binding = token && hash(token),
      provider = this.providers.get(providerId);
    if (!provider || !this.entryProviders.has(providerId))
      throw fail("Unknown sign-in provider.");
    const flow = this.store.take(
      "flow",
      url.searchParams.get("state"),
      (f) =>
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
    if (linked) {
      try {
        const session = await this.atproto.client.restore(linked.did);
        if (
          session.did !== linked.did ||
          !this.store.get("browser", binding) ||
          this.store.loginIdentity(identity)?.did !== linked.did
        )
          throw fail("Sign-in changed.");
        return super.acceptAtproto(req, res, session, binding);
      } catch {
        /* Expired/revoked AT authorization requires a fresh OAuth flow. */
      }
    }
    if (!this.store.get("browser", binding))
      throw fail("Sign-in was cancelled.");
    const next = random();
    this.store.del("browser", binding);
    this.store.set(
      "browser",
      hash(next),
      {
        onboarding: {
          provider: providerId,
          identity,
          suggestions:
            this.provisioner?.suggest?.({ provider: providerId }) || [],
          expectedDid: linked?.did,
          expires: Date.now() + TTL,
        },
      },
      TTL,
    );
    this.cookie(res, next, TTL);
  }
  loginContext(req: AuthRequest) {
    const entry = this.onboarding(req);
    if (!entry) return super.loginContext(req);
    const signup = this.signupFor(entry.identity);
    if (signup && signup.status !== "created")
      throw fail("Account creation must be reviewed by an administrator.", 409);
    return { expectedDid: entry.expectedDid || signup?.did };
  }
  async startAtproto(req: AuthRequest, res: AuthResponse, handle: unknown) {
    const expected = this.onboarding(req) && this.loginContext(req).expectedDid;
    return super.startAtproto(req, res, expected || handle);
  }
  acceptAtproto(
    req: AuthRequest,
    res: AuthResponse,
    session: { did: string },
    binding: string,
  ) {
    const original = this.store.get("browser", binding),
      entry = original?.onboarding;
    if (!entry) return super.acceptAtproto(req, res, session, binding);
    if (entry.expires <= Date.now())
      throw fail("Organisation sign-in expired.");
    const linked = this.store.loginIdentity(entry.identity),
      signup = this.signupFor(entry.identity);
    const expected = linked?.did || entry.expectedDid || signup?.did;
    if (expected && expected !== session.did)
      throw fail("This identity is linked to a different AT account.", 409);
    const next = random();
    this.store.del("browser", binding);
    this.store.set(
      "browser",
      hash(next),
      { onboarding: { ...entry, candidateDid: session.did } },
      entry.expires - Date.now(),
    );
    this.cookie(res, next, entry.expires - Date.now());
    return session.did;
  }
  confirmIdentity(req: AuthRequest, res: AuthResponse) {
    const entry = this.requireOnboarding(req),
      did = entry.candidateDid;
    if (!did || !this.store.get("at-session", did))
      throw fail("Confirm the AT account first.");
    try {
      this.store.link(did, entry.provider, entry.identity, { login: true });
    } catch {
      throw fail(
        "Account or identity is already linked. No accounts were merged.",
        409,
      );
    }
    const token = this.token(req);
    if (!token) throw fail("Sign-in was cancelled.");
    return { did: super.acceptAtproto(req, res, { did }, hash(token)) };
  }
  async createIdentityAccount(req: AuthRequest, rawInput: unknown) {
    const input = accountInput(rawInput);
    const entry = this.requireOnboarding(req);
    if (!this.provisioner) throw fail("Account creation is not enabled.");
    if (
      entry.expectedDid ||
      entry.candidateDid ||
      this.store.loginIdentity(entry.identity)
    )
      throw fail("Use the linked account.");
    const key = this.store.identityKey(entry.identity);
    if (this.store.get("identity-signup", key))
      throw fail(
        "Account creation is already in progress. Continue with the account or contact an administrator.",
        409,
      );
    const context = { provider: entry.provider };
    this.provisioner.validate(input, context);
    const handle = input.handle.toLowerCase();
    if (this.store.get("identity-handle", handle))
      throw fail("Handle is already reserved. Choose another.", 409);
    const normalizedInput = { ...input, handle };
    // No await between checking and reserving: this store supports one process.
    this.store.set("identity-handle", handle, { identityKey: key });
    this.store.set("identity-signup", key, {
      status: "creating",
      handle: input.handle,
    });
    try {
      const account = await this.provisioner.create(normalizedInput, context);
      if (
        typeof account?.did !== "string" ||
        !isAtprotoDid(account.did) ||
        account.handle !== handle
      )
        throw fail("Unexpected provisioned account");
      this.store.set("identity-signup", key, {
        status: "created",
        did: account.did,
        handle: account.handle,
      });
      return { handle: account.handle };
    } catch (error) {
      if (
        error &&
        typeof error === "object" &&
        "safeToRetry" in error &&
        error.safeToRetry === true
      ) {
        this.store.del("identity-signup", key);
        this.store.del("identity-handle", handle);
        throw error;
      }
      this.store.set("identity-signup", key, {
        status: "needs-review",
        handle: input.handle,
      });
      throw fail(
        "Result is uncertain. Contact an administrator before retrying.",
        409,
      );
    }
  }
}
