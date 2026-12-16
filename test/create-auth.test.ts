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
