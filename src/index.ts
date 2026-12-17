// Public API. Primary entry is `createAuth` + `handleAuthRequest`; everything
// else is exposed for apps that need to compose by hand or extend the library.
// Internal plumbing (AuthStore types, flow state, browser session) is
// deliberately not re-exported.

export { createAuth } from "./auth/create.ts";
export type {
  AuthContext,
  CreateAuthOptions,
  OidcProviderConfig,
} from "./auth/create.ts";

export { handleAuthRequest } from "./auth/server.ts";
export type { AuthRoutes, HandleAuthRequestOptions } from "./auth/server.ts";

export type { UserGrant, GrantsSource } from "./auth/grants.ts";

export { writeRecord, uploadBlob, deleteRecord } from "./auth/writes.ts";
export type {
  WriteRecordSpec,
  WriteRecordResult,
  UploadBlobResult,
  BlobRef,
  DeleteRecordSpec,
} from "./auth/writes.ts";

export { createPdsProvisioner } from "./identity/pds-provisioner.ts";
export type { PdsProvisionerOptions } from "./identity/pds-provisioner.ts";

// Types consumers read in their HTTP handlers or when returning service state.
export type {
  AuthRequest,
  AuthResponse,
  AuthenticatedSession,
  AtprotoSession,
  ClientAuthMethod,
  Fetch,
  VerifiedIdentity,
} from "./auth/types.ts";

export type { Provisioner, AccountInput } from "./identity/types.ts";

// Classes and advanced builders for apps that bypass `createAuth`.
export { AuthService } from "./auth/service.ts";
export { IdentityGateway } from "./identity/gateway.ts";
export { OidcProvider } from "./auth/oidc.ts";
export { HandleProvisioner } from "./identity/handles.ts";
export { AuthStore, hash, random } from "./auth/store.ts";
export { restrictedFetch } from "./auth/transport.ts";
export { publicFetch } from "./auth/public-transport.ts";
export {
  atprotoClientMetadata,
  createAtprotoProvider,
  createPdsHandleResolver,
} from "./auth/atproto.ts";
export type {
  AtprotoMetadataOptions,
  AtprotoProviderOptions,
} from "./auth/atproto.ts";
export type { AuthServiceOptions } from "./auth/service.ts";
export type { IdentityGatewayOptions } from "./identity/gateway.ts";
