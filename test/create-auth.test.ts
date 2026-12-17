import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  AuthService,
  IdentityGateway,
  createAuth,
  type OidcProviderConfig,
  type Provisioner,
} from "../src/index.ts";
import { publicFetch } from "../src/auth/public-transport.ts";

function withTempStore(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), "loftet-createauth-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

const fakeProvisioner: Provisioner = {
  domain: "test",
  validate: () => {},
  create: async ({ handle }) => ({ did: "did:plc:fixture", handle }),
};

const oidcConfig: OidcProviderConfig = {
  id: "demo",
  label: "Demo",
  issuer: "https://issuer.example",
  clientId: "demo-client",
  clientAuth: "none",
  scopes: "openid profile email",
};

test("createAuth returns AuthService when no OIDC providers are configured", (t) => {
  const { service } = createAuth({
    origin: "http://127.0.0.1:3000",
    storePath: withTempStore(t),
  });
  assert.equal(service instanceof AuthService, true);
  assert.equal(service instanceof IdentityGateway, false);
});

test("createAuth returns IdentityGateway when OIDC providers are configured", (t) => {
  const { service } = createAuth({
    origin: "http://127.0.0.1:3000",
    storePath: withTempStore(t),
    providers: [oidcConfig],
  });
  assert.equal(service instanceof IdentityGateway, true);
});

test("createAuth wires a provisioner onto the gateway when supplied", (t) => {
  const { service } = createAuth({
    origin: "http://127.0.0.1:3000",
    storePath: withTempStore(t),
    providers: [oidcConfig],
    provisioner: fakeProvisioner,
  });
  const gateway = service as IdentityGateway;
  assert.equal(gateway.provisioner, fakeProvisioner);
});

test("createAuth defaults entry providers to all configured OIDC providers", (t) => {
  const { service } = createAuth({
    origin: "http://127.0.0.1:3000",
    storePath: withTempStore(t),
    providers: [oidcConfig, { ...oidcConfig, id: "other" }],
  });
  const gateway = service as IdentityGateway;
  assert.deepEqual([...gateway.entryProviders].sort(), ["demo", "other"]);
});

test("createAuth propagates OAuth scope to the AT Protocol client metadata", (t) => {
  const { atproto } = createAuth({
    origin: "http://127.0.0.1:3000",
    storePath: withTempStore(t),
    scope: "atproto repo:no.demokratiloftet.post.message?action=*",
  });
  assert.equal(
    atproto.metadata.scope,
    "atproto repo:no.demokratiloftet.post.message?action=*",
  );
});

test("createAuth defaults OAuth scope to 'atproto' when none is given", (t) => {
  const { atproto } = createAuth({
    origin: "http://127.0.0.1:3000",
    storePath: withTempStore(t),
  });
  assert.equal(atproto.metadata.scope, "atproto");
});

test("createAuth wires OIDC providers with the SSRF-safe publicFetch in prod", (t) => {
  // HTTPS origin → the dev-only restrictedFetch is not injected, so OIDC
  // providers must receive publicFetch by default. Without it, a compromised
  // discovery document could point at an internal IP and trigger SSRF.
  const { gateway } = createAuth({
    origin: "https://app.example",
    storePath: withTempStore(t),
    providers: [oidcConfig],
  });
  const provider = gateway?.providers.get("demo");
  assert.ok(provider);
  assert.equal(
    (provider as { fetch: unknown }).fetch,
    publicFetch,
    "OIDC provider must default to publicFetch in prod",
  );
});
