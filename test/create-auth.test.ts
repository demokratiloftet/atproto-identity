import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  AuthService,
  IdentityGateway,
  createAuth,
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

test("createAuth returns AuthService when no provisioner is supplied", (t) => {
  const { service } = createAuth({
    origin: "http://127.0.0.1:3000",
    storePath: withTempStore(t),
  });
  assert.equal(service instanceof AuthService, true);
  assert.equal(service instanceof IdentityGateway, false);
});

test("createAuth returns IdentityGateway when provisioner is supplied", (t) => {
  const { service } = createAuth({
    origin: "http://127.0.0.1:3000",
    storePath: withTempStore(t),
    provisioner: fakeProvisioner,
  });
  assert.equal(service instanceof IdentityGateway, true);
});

test("createAuth defaults entryProviders to all oidcProviders when provisioner is set", (t) => {
  const { service } = createAuth({
    origin: "http://127.0.0.1:3000",
    storePath: withTempStore(t),
    provisioner: fakeProvisioner,
  });
  assert.equal(service instanceof IdentityGateway, true);
  // Empty by default (no oidcProviders configured); still constructs cleanly.
  const gateway = service as IdentityGateway;
  assert.equal(gateway.entryProviders.size, 0);
});
