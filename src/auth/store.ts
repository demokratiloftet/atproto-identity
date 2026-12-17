/**
 * [CRITICAL] AuthStore — encrypted SQLite persistence. Every secret the
 * library remembers between requests (sessions, OAuth tokens, identity links,
 * audit log) lives here, AES-256-GCM encrypted with per-row AAD binding.
 * Bug here = data compromise or wrong identity binding.
 */
import type { StoredRecords, VerifiedIdentity } from "./types.ts";
import { DatabaseSync } from "node:sqlite";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  hkdfSync,
  randomBytes,
} from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";

// AES-GCM frame layout: [12-byte IV][16-byte auth tag][ciphertext].
const IV_LENGTH = 12;
const TAG_LENGTH = 16;

const SCHEMA = `
  PRAGMA journal_mode=WAL;
  PRAGMA foreign_keys=ON;
  PRAGMA busy_timeout=5000;

  CREATE TABLE IF NOT EXISTS kv (
    namespace TEXT NOT NULL,
    key       TEXT NOT NULL,
    value     TEXT NOT NULL,
    expires   INTEGER NOT NULL,
    PRIMARY KEY(namespace, key)
  );

  CREATE TABLE IF NOT EXISTS accounts (
    did     TEXT PRIMARY KEY,
    created INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS links (
    did           TEXT NOT NULL,
    provider      TEXT NOT NULL,
    identity_hash TEXT UNIQUE NOT NULL,
    value         TEXT NOT NULL,
    PRIMARY KEY(did, provider)
  );

  CREATE TABLE IF NOT EXISTS identity_logins (
    identity_hash TEXT PRIMARY KEY,
    did           TEXT UNIQUE NOT NULL
  );

  CREATE TABLE IF NOT EXISTS audit (
    id       INTEGER PRIMARY KEY,
    did      TEXT NOT NULL,
    provider TEXT,
    action   TEXT NOT NULL,
    at       INTEGER NOT NULL
  );
`;

export const hash = (value: string) =>
  createHash("sha256").update(value).digest("hex");
export const random = () => randomBytes(32).toString("hex");

// Loads a 32-byte master key from env, or reads/creates one in the data dir.
// Subkeys are derived from it via HKDF; the master is never used directly for
// any cryptographic operation.
function loadMasterKey(directory: string, secret: string | undefined): Buffer {
  if (secret) {
    if (!/^[a-f0-9]{64}$/i.test(secret))
      throw new Error("AUTH_ENCRYPTION_KEY must be 32 bytes encoded as hex");
    return Buffer.from(secret, "hex");
  }
  const keyfile = join(directory, "encryption.key");
  try {
    return readFileSync(keyfile);
  } catch (e) {
    if (!(e instanceof Error) || !("code" in e) || e.code !== "ENOENT") throw e;
    const key = randomBytes(32);
    writeFileSync(keyfile, key, { mode: 0o600, flag: "wx" });
    return key;
  }
}

// HKDF-SHA256 derives a 32-byte subkey bound to `info`. Domain-separated:
// subkeys with different info strings are cryptographically unrelated.
function deriveSubkey(master: Buffer, info: string): Buffer {
  return Buffer.from(hkdfSync("sha256", master, "", info, 32));
}
export class AuthStore {
  encKey: Buffer;
  macKey: Buffer;
  db: DatabaseSync;
  constructor(directory: string, secret?: string) {
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    const master = loadMasterKey(directory, secret);
    if (master.length !== 32) throw new Error("Invalid auth encryption key");
    // Separate subkeys per cryptographic purpose; key material is never shared.
    this.encKey = deriveSubkey(master, "atproto-identity/aes-gcm");
    this.macKey = deriveSubkey(master, "atproto-identity/identity-hmac");

    const dbfile = join(directory, "auth.sqlite");
    // Pre-create with explicit mode so the file never exists with default
    // umask perms, even briefly. Ignore if it already exists.
    try {
      writeFileSync(dbfile, "", { mode: 0o600, flag: "wx" });
    } catch (e) {
      if (!(e instanceof Error) || !("code" in e) || e.code !== "EEXIST")
        throw e;
    }
    this.db = new DatabaseSync(dbfile);
    chmodSync(dbfile, 0o600);
    this.db.exec(SCHEMA);

    // Prune expired rows; probe the key by reading a known marker, writing it
    // on first run so a wrong key will fail on next open.
    this.db.prepare("DELETE FROM kv WHERE expires < ?").run(Date.now());
    if (!this.get("meta", "key-check"))
      this.set("meta", "key-check", { ok: true });
  }
  encrypt(value: unknown, context: string) {
    const iv = randomBytes(IV_LENGTH);
    const cipher = createCipheriv("aes-256-gcm", this.encKey, iv);
    cipher.setAAD(Buffer.from(context));
    const ciphertext = Buffer.concat([
      cipher.update(JSON.stringify(value), "utf8"),
      cipher.final(),
    ]);
    return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString(
      "base64",
    );
  }
  decrypt(value: string, context: string): unknown {
    const data = Buffer.from(value, "base64");
    if (data.length < IV_LENGTH + TAG_LENGTH)
      throw new Error("Malformed ciphertext");
    const iv = data.subarray(0, IV_LENGTH);
    const tag = data.subarray(IV_LENGTH, IV_LENGTH + TAG_LENGTH);
    const ciphertext = data.subarray(IV_LENGTH + TAG_LENGTH);
    const decipher = createDecipheriv("aes-256-gcm", this.encKey, iv);
    decipher.setAAD(Buffer.from(context));
    decipher.setAuthTag(tag);
    return JSON.parse(
      Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString(
        "utf8",
      ),
    );
  }
  set<N extends string>(
    ns: N,
    key: string,
    value: N extends keyof StoredRecords ? StoredRecords[N] : unknown,
    ttl = 3650 * 86400000,
  ) {
    this.db
      .prepare(
        "INSERT INTO kv VALUES(?,?,?,?) ON CONFLICT(namespace,key) DO UPDATE SET value=excluded.value,expires=excluded.expires",
      )
      .run(ns, key, this.encrypt(value, `${ns}:${key}`), Date.now() + ttl);
  }
  get<K extends keyof StoredRecords>(
    ns: K,
    key: string | null | undefined,
  ): StoredRecords[K] | undefined;
  get<T = unknown>(ns: string, key: string | null | undefined): T | undefined;
  get<T = unknown>(ns: string, key: string | null | undefined): T | undefined {
    if (!key) return undefined;
    const row = this.db
      .prepare("SELECT value,expires FROM kv WHERE namespace=? AND key=?")
      .get(ns, key);
    if (!row) return undefined;
    if (typeof row.expires !== "number" || typeof row.value !== "string")
      throw new Error("Invalid stored auth row");
    if (row.expires <= Date.now()) {
      this.del(ns, key);
      return undefined;
    }
    // Only authenticated, application-owned encrypted values cross this persistence boundary.
    return this.decrypt(row.value, `${ns}:${key}`) as T;
  }
  del(ns: string, key: string | null | undefined) {
    if (!key) return;
    this.db.prepare("DELETE FROM kv WHERE namespace=? AND key=?").run(ns, key);
  }
  take<K extends keyof StoredRecords>(
    ns: K,
    key: string | null | undefined,
    predicate: (value: StoredRecords[K]) => boolean = () => true,
  ) {
    // Synchronous SQLite operations are atomic within this single-process adapter.
    const value = this.get(ns, key);
    if (!value || !predicate(value)) return undefined;
    this.del(ns, key);
    return value;
  }
  adapter<T>(ns: string, ttl?: number) {
    return {
      get: async (key: string) => this.get<T>(ns, key),
      set: async (key: string, value: T) => this.set(ns, key, value, ttl),
      del: async (key: string) => this.del(ns, key),
    };
  }
  addAccount(did: string) {
    this.db
      .prepare("INSERT OR IGNORE INTO accounts VALUES(?,?)")
      .run(did, Date.now());
  }
  accounts() {
    return this.db
      .prepare("SELECT did FROM accounts")
      .all()
      .map((r) => {
        if (typeof r.did !== "string") throw new Error("Invalid account row");
        return r.did;
      });
  }
  listLinks(did: string) {
    return this.db
      .prepare("SELECT provider,value FROM links WHERE did=?")
      .all(did)
      .map((r) => {
        if (typeof r.provider !== "string" || typeof r.value !== "string")
          throw new Error("Invalid link row");
        return {
          provider: r.provider,
          ...(this.decrypt(
            r.value,
            `link:${did}:${r.provider}`,
          ) as VerifiedIdentity),
        };
      });
  }
  identityKey(identity: Pick<VerifiedIdentity, "issuer" | "subject">) {
    return createHmac("sha256", this.macKey)
      .update(JSON.stringify([identity.issuer, identity.subject]))
      .digest("hex");
  }
  loginIdentity(identity: VerifiedIdentity) {
    const row = this.db
      .prepare(
        "SELECT l.did,l.provider FROM identity_logins i JOIN links l ON l.identity_hash=i.identity_hash AND l.did=i.did WHERE i.identity_hash=?",
      )
      .get(this.identityKey(identity));
    if (!row) return undefined;
    if (typeof row.did !== "string" || typeof row.provider !== "string")
      throw new Error("Invalid identity row");
    return { did: row.did, provider: row.provider };
  }
  link(
    did: string,
    provider: string,
    identity: VerifiedIdentity,
    { login = false } = {},
  ) {
    const digest = this.identityKey(identity);
    const existing = this.db
      .prepare(
        "SELECT did,provider,identity_hash FROM links WHERE identity_hash=? OR (did=? AND provider=?)",
      )
      .all(digest, did, provider);
    // The login path tolerates re-linking the exact same identity (idempotent
    // sign-in). Any other overlap means a collision and must be rejected.
    const sameRow =
      existing.length === 1 &&
      existing[0].did === did &&
      existing[0].provider === provider &&
      existing[0].identity_hash === digest;
    if (existing.length && !(login && sameRow))
      throw Object.assign(
        new Error(
          "Identity is already linked. Remove an existing link first; accounts are never merged automatically.",
        ),
        { status: 409 },
      );
    this.db.exec("BEGIN IMMEDIATE");
    try {
      if (!existing.length)
        this.db
          .prepare("INSERT INTO links VALUES(?,?,?,?)")
          .run(
            did,
            provider,
            digest,
            this.encrypt(identity, `link:${did}:${provider}`),
          );
      if (login)
        this.db
          .prepare(
            "INSERT INTO identity_logins VALUES(?,?) ON CONFLICT(identity_hash) DO NOTHING",
          )
          .run(digest, did);
      this.audit(did, provider, login ? "login-linked" : "linked");
      this.db.exec("COMMIT");
    } catch (e) {
      this.db.exec("ROLLBACK");
      throw e;
    }
  }
  unlink(did: string, provider: string) {
    this.db
      .prepare(
        "DELETE FROM identity_logins WHERE did=? AND identity_hash IN (SELECT identity_hash FROM links WHERE did=? AND provider=?)",
      )
      .run(did, did, provider);
    this.db
      .prepare("DELETE FROM links WHERE did=? AND provider=?")
      .run(did, provider);
    this.audit(did, provider, "unlinked");
  }
  audit(did: string, provider: string | null, action: string) {
    this.db
      .prepare("INSERT INTO audit(did,provider,action,at) VALUES(?,?,?,?)")
      .run(did, provider, action, Date.now());
  }
  /**
   * Query the audit log. Returns rows ordered by most-recent first, bounded
   * by `limit` (default 100, max 1000 so a mis-set filter cannot pull the
   * full table into memory). All filter fields are optional and combined
   * with AND. Returned objects are plain data — no lazy getters, safe to
   * JSON-serialize.
   *
   * This is an admin / incident-response primitive. The library does not
   * authenticate the caller; consumers must gate access to this method
   * (role check in an admin route, CLI tool running under restricted shell,
   * etc.) before exposing results.
   */
  queryAuditLog(query: AuditQuery = {}): AuditEntry[] {
    const { did, action, from, to, limit: rawLimit = 100 } = query;
    const limit = Math.max(1, Math.min(1000, Math.floor(rawLimit)));
    const clauses: string[] = [];
    const args: Array<string | number> = [];
    if (did !== undefined) {
      clauses.push("did = ?");
      args.push(did);
    }
    if (action !== undefined) {
      clauses.push("action = ?");
      args.push(action);
    }
    if (from !== undefined) {
      clauses.push("at >= ?");
      args.push(from);
    }
    if (to !== undefined) {
      clauses.push("at < ?");
      args.push(to);
    }
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    const sql = `SELECT id, did, provider, action, at FROM audit ${where} ORDER BY id DESC LIMIT ?`;
    const rows = this.db.prepare(sql).all(...args, limit);
    return rows.map((row) => {
      if (
        typeof row.id !== "number" ||
        typeof row.did !== "string" ||
        typeof row.action !== "string" ||
        typeof row.at !== "number" ||
        (row.provider !== null && typeof row.provider !== "string")
      )
        throw new Error("Invalid audit row");
      return {
        id: row.id,
        did: row.did,
        provider: row.provider as string | null,
        action: row.action,
        at: row.at,
      };
    });
  }
  close() {
    this.db.close();
  }
}

export interface AuditEntry {
  id: number;
  did: string;
  provider: string | null;
  action: string;
  /** Epoch milliseconds (UTC) when the action was recorded. */
  at: number;
}

export interface AuditQuery {
  /** Filter to a single DID. */
  did?: string;
  /** Filter to a single action string (e.g. "login-linked", "revoke-all"). */
  action?: string;
  /** Inclusive lower bound on `at` (epoch millis). */
  from?: number;
  /** Exclusive upper bound on `at` (epoch millis). */
  to?: number;
  /** Max rows. Default 100, clamped to [1, 1000]. */
  limit?: number;
}
