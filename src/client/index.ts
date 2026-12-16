// Client entry (`atproto-identity/client`): React hooks for the browser.
// Must not import anything from Node-only server files.

export { useSession } from "./useSession.ts";
export type { UserSession, UseSessionOptions } from "./useSession.ts";
export type { UserGrant } from "../auth/grants.ts";
