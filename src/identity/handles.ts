/**
 * [IMPORTANT] HandleProvisioner — namespace policy around app-supplied account
 * creation. Decides whether a requested handle (e.g. alice.example.no) is
 * allowed in one of this app's namespaces, enforces reserved names and the
 * .test TLD gate. Structural validation delegated to @atproto/syntax; policy
 * lives here. Bug = user gets an invalid or unintended handle.
 */
import type {
  AccountInput,
  Namespace,
  ProvisionContext,
  Provisioner,
} from "./types.ts";
import { randomBytes } from "node:crypto";
import {
  ensureValidHandle,
  isValidTld,
  normalizeHandle,
} from "@atproto/syntax";

const reserved = new Set([
  "admin",
  "www",
  "mail",
  "api",
  "support",
  "root",
  "moderator",
]);
const fail = (message: string) =>
  Object.assign(new Error(message), { status: 400 });

// @atproto/syntax enforces RFC-compliant structure and all DISALLOWED_TLDS
// except `.test`, which we gate behind allowTest for isolated development.
function structurallyValid(handle: string, allowTest: boolean): boolean {
  try {
    ensureValidHandle(handle);
  } catch {
    return false;
  }
  return isValidTld(handle) && (allowTest || !handle.endsWith(".test"));
}

// Domain ownership and DNS/PDS setup are operator responsibilities. This class
// authorizes names; it never interprets an OIDC login as proof of domain control.
export class HandleProvisioner implements Provisioner {
  namespaces: Array<{
    domain: string;
    providers: Set<string>;
    adapter: Provisioner;
  }>;
  constructor({
    namespaces,
    allowTest = false,
  }: {
    namespaces: Namespace[];
    allowTest?: boolean;
  }) {
    const seen = new Set();
    this.namespaces = namespaces.map(({ domain, providers, adapter }) => {
      if (typeof domain !== "string") throw fail("Domain required");
      domain = domain.toLowerCase();
      // Single-label `test` is a dev-only escape hatch; otherwise require a
      // structurally valid domain with at least two labels.
      const isTestEscape = allowTest && domain === "test";
      if (
        (!isTestEscape && !structurallyValid(domain, allowTest)) ||
        domain.length > 180 ||
        seen.has(domain)
      )
        throw fail("Invalid or duplicate handle domain");
      if (
        !Array.isArray(providers) ||
        !providers.length ||
        providers.some((p) => typeof p !== "string" || !p)
      )
        throw fail("Explicit providers required");
      if (
        typeof adapter?.validate !== "function" ||
        typeof adapter?.create !== "function"
      )
        throw fail("Provisioning adapter required");
      seen.add(domain);
      return { domain, providers: new Set(providers), adapter };
    });
  }
  choices({ provider }: ProvisionContext) {
    return this.namespaces
      .filter((n) => n.providers.has(provider))
      .map((n) => ({ domain: n.domain }));
  }
  namespace(handle: unknown, { provider }: Partial<ProvisionContext> = {}) {
    if (typeof handle !== "string") throw fail("Choose a handle.");
    const normalized = normalizeHandle(handle);
    // Exact domain match prevents suffix spoofing; structurallyValid covers
    // label shape and TLD policy via @atproto/syntax.
    const dot = normalized.indexOf("."),
      name = normalized.slice(0, Math.max(dot, 0)),
      domain = normalized.slice(dot + 1);
    const ns = this.namespaces.find(
      (n) => n.domain === domain && n.providers.has(provider ?? ""),
    );
    if (
      !ns ||
      !structurallyValid(normalized, true) ||
      reserved.has(name) ||
      normalized.length > 244
    )
      throw fail("Handle or domain is not allowed for this sign-in.");
    return ns;
  }
  suggest({ provider }: ProvisionContext) {
    // No names, email addresses or organisation identifiers in public handles.
    return this.choices({ provider }).map(({ domain }) => ({
      domain,
      handle: `enroll-${randomBytes(5).toString("hex")}.${domain}`,
    }));
  }
  validate(input: unknown, context?: ProvisionContext): void {
    if (
      !input ||
      typeof input !== "object" ||
      !("handle" in input) ||
      typeof input.handle !== "string"
    )
      throw fail("Choose a handle.");
    const ns = this.namespace(input.handle, context);
    ns.adapter.validate({ ...input, handle: input.handle.toLowerCase() });
  }
  async create(input: AccountInput, context?: ProvisionContext) {
    this.validate(input, context);
    const ns = this.namespace(input.handle, context);
    return ns.adapter.create({ ...input, handle: input.handle.toLowerCase() });
  }
}
