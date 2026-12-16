/**
 * Structural type for a role grant served via /auth/me. Matches the shape of
 * `RoleGrant` in `atproto-roles-client` so consumers can pipe a `grantsSource`
 * through either library without conversion. The field semantics (expiry,
 * scope matching) are enforced by whoever calls `hasRole()` — this library
 * just serves whatever the `grantsSource` produces.
 */
export interface UserGrant {
  /** DID the grant is for. */
  subject: string;
  /** Role identifier, e.g. "arrangor". */
  role: string;
  /** Optional scope — "member of space X", "trener in club Y", etc. */
  scope?: string;
  /** Optional expiry as ISO string, Date, or epoch millis. */
  expiresAt?: string | Date | number;
}

/**
 * Called with the signed-in user's DID to produce their role grants. Return
 * an empty array for users with no grants. Consumers usually filter a static
 * mapping (pilot) or call `grantsFromAttestations` (production).
 */
export type GrantsSource = (did: string) => UserGrant[] | Promise<UserGrant[]>;
