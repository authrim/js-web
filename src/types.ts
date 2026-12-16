/**
 * Authrim SDK Unified Type Definitions
 *
 * BetterAuth-style API with { data, error } response pattern
 */

import type {
  FlowRuntimeView,
  FlowRuntimeInput,
  FlowRuntimeCancelResponse,
  AuthorizationSnapshot,
  AuthorizationDecision,
  AuthorizationBatchResult,
  PermissionInput,
  SecurityProfile,
  Session,
  User,
  SocialProvider,
  PasskeyLoginOptions,
  PasskeySignUpOptions,
  PasskeyRegisterOptions,
  PasskeyCredential,
  EmailCodeSendOptions,
  EmailCodeSendResult,
  EmailCodeVerifyOptions,
  SocialLoginOptions,
  DirectAuthLogoutOptions,
  NextAction,
  IDiagnosticLogger,
  StepUpActionResponse,
  StepUpCompleteRequest,
  StepUpIdempotentRequestOptions,
  StepUpRequestOptions,
  StepUpStartRequest,
  CustomerProfileDelegatedWriteOptions,
  CustomerProfileDelegatedWriteResponse,
  CustomerProfileElevationReadOptions,
  CustomerProfileElevationReadResponse,
  CustomerProfileUpdateInput,
  ListDevicesOptions,
  ListDevicesResponse,
  RenameDeviceOptions,
  RenameDeviceResponse,
  UnlinkDeviceOptions,
  UnlinkDeviceResponse,
  AuthrimWebSdkProfile,
} from "@authrim/core";
import type { DirectAuthTokenResponsePhase1 } from "./direct-auth/protocol.js";

// =============================================================================
// Configuration Types
// =============================================================================

/**
 * Storage type options
 */
export type StorageType = "memory" | "sessionStorage" | "localStorage";
export type BrowserPublicClientMode = "strict" | "cookie_fallback" | "legacy";
export type BrowserRefreshTokenPolicy = "disabled" | "dpop_bound";
export type WebSdkProfile = AuthrimWebSdkProfile;
export type ResolvedWebSdkProfile = Exclude<WebSdkProfile, "auto">;

/**
 * Storage options
 */
export interface StorageOptions {
  /** Storage key prefix (default: 'authrim') */
  prefix?: string;
  /**
   * Storage type (default: 'memory')
   *
   * - 'memory': Most secure, tab-scoped
   * - 'sessionStorage': Persists on reload, cleared on tab close
   * - 'localStorage': Persistent, requires XSS protection
   */
  storage?: StorageType;
}

/**
 * Diagnostic logging options for OIDF conformance testing
 */
export interface DiagnosticLoggingOptions {
  /**
   * Enable diagnostic logging
   *
   * When enabled, the SDK will log token validation steps, authentication
   * decisions, and other diagnostic information for OIDF conformance testing.
   */
  enabled: boolean;

  /**
   * Persist logs to localStorage across page reloads
   *
   * Default: false
   */
  persistToStorage?: boolean;

  /**
   * localStorage key prefix
   *
   * Default: 'authrim:diagnostic'
   */
  storageKeyPrefix?: string;

  /**
   * Maximum number of logs to collect
   *
   * Default: 1000
   */
  maxLogs?: number;

  /**
   * Resume existing diagnostic session from localStorage
   *
   * If true, loads existing diagnosticSessionId from localStorage.
   * If false, creates a new diagnosticSessionId.
   *
   * Default: false
   */
  resumeSession?: boolean;
}

/**
 * Authrim client configuration
 */
export interface AuthrimConfig {
  redirectUri?: string;
  scopes?: string[];
  resource?: string | string[];
  audience?: string;
  allowedOrigins?: string[];
  checkResource?: string;
  /** FAPI is executed by a confidential backend, never by browser code. */
  security?: SecurityProfile;
  /** Same-origin BFF endpoints. Defaults match @authrim/sveltekit session handlers. */
  serverSession?: {
    exchangeEndpoint?: string;
    sessionEndpoint?: string;
    logoutEndpoint?: string;
    loginEndpoint?: string;
    callbackEndpoint?: string;
    checkEndpoint?: string;
    /** Same-origin backend proxy for Step-Up, devices and delegated profile operations. */
    apiEndpoint?: string;
    /** Same-origin proxy base for the Flow Runtime API. */
    flowEndpoint?: string;
  };

  /** Authrim IdP URL */
  issuer: string;
  /** OAuth client ID */
  clientId: string;
  /** Tenant id used to scope browser DPoP key material when known. */
  tenantId?: string;
  /**
   * Enable OAuth/OIDC features (popup, silent auth, etc.)
   * When true, auth.oauth namespace becomes available
   */
  /** @deprecated OAuth is always available and initialized on use. */
  enableOAuth?: boolean;
  /**
   * Storage options
   *
   * Default: 'memory'
   * Reload persistence: 'sessionStorage' explicit opt-in
   * Long persistence: 'localStorage' explicit opt-in and requires XSS protection
   */
  storage?: StorageOptions;
  /**
   * Browser public client security mode.
   *
   * Custom browser SDK clients default to 'strict'. Hosted/built-in flows may
   * select 'cookie_fallback' at the integration boundary.
   */
  browserPublicClientMode?: BrowserPublicClientMode;
  /**
   * Browser refresh token issuance policy.
   *
   * Default: 'disabled'. Use 'dpop_bound' only when the browser can keep a
   * stable non-extractable DPoP key for this issuer + client_id.
   */
  browserRefreshTokenPolicy?: BrowserRefreshTokenPolicy;
  /**
   * Redirect URI for silent login (cross-domain SSO)
   *
   * Default: `${window.location.origin}/callback.html`
   *
   * This should be a page that calls `auth.oauth.handleSilentCallback()`
   */
  silentLoginRedirectUri?: string;
  /**
   * Diagnostic logging options for OIDF conformance testing
   *
   * When enabled, SDK will log detailed token validation steps and
   * authentication decisions. Logs can be exported for OIDF submission.
   */
  diagnosticLogging?: DiagnosticLoggingOptions;
  /**
   * Browser SDK session profile.
   *
   * - 'token': pure browser token profile with DPoP-bound OAuth/OIDC tokens.
   * - 'cookie': BFF/token-handler style calls using cookies and no browser token material.
   * - 'auto': reserved for framework adapters that can resolve the profile safely.
   *
   * Default: 'token' for @authrim/web. Framework packages may default to 'auto'.
   */
  profile?: WebSdkProfile;
  /**
   * Cookie profile CSRF integration.
   *
   * The SDK copies the double-submit cookie value into a header for
   * state-changing requests. Server adapters must issue and verify the token.
   */
  csrf?: {
    /** Default: 'authrim_csrf' */
    cookieName?: string;
    /** Default: 'X-Authrim-CSRF' */
    headerName?: string;
  };
}

// =============================================================================
// Response Types (Discriminated Union)
// =============================================================================

/**
 * Authrim error structure
 *
 * Standardized error format with AR code and metadata
 */
export interface AuthError {
  /** Authrim error code (AR000001 format) */
  code: string;
  /** OAuth 2.0 error code */
  error: string;
  /** Human-readable error message */
  message: string;
  /** Whether the operation can be retried */
  retryable: boolean;
  /** Error severity level */
  severity: "info" | "warn" | "error" | "critical";
  /** Internal debugging info (not for public API) */
  cause?: unknown;
  status?: number;
  errorUri?: string;
  retryAfterMs?: number;
  /** Runtime Flow recovery instructions returned by Authrim. */
  category?: string;
  action?: string;
  interactionId?: string;
  field?: string;
  problem?: string;
}

/**
 * AuthResponse - Discriminated Union for type-safe error handling
 *
 * Usage:
 * ```typescript
 * const { data, error } = await auth.passkey.login();
 * if (error) {
 *   console.error(error.message);
 *   return;
 * }
 * console.log('User:', data.user);
 * ```
 */
export type AuthResponse<T> =
  | { data: T; error: null }
  | { data: null; error: AuthError };

/**
 * Session data returned from authentication
 */
export interface AuthSessionData {
  session?: Session;
  user?: User;
  tokens?: DirectAuthTokenResponsePhase1;
  nextAction?: NextAction;
}

// =============================================================================
// Event Types
// =============================================================================

/**
 * Auth event names with prefix convention
 */
export type AuthEventName =
  | "session:changed"
  | "session:expired"
  | "auth:login"
  | "auth:logout"
  | "auth:error"
  | "token:refreshed";

/**
 * Event payloads for each event type
 */
export interface AuthOperationCorrelationOptions {
  /** Optional caller-supplied correlation ID echoed on the resulting `auth:login` event. */
  operationId?: string;
}

export interface AuthEventPayloads {
  "session:changed": { session: Session | null; user: User | null };
  "session:expired": { reason: "timeout" | "revoked" | "logout" };
  "auth:login": {
    session?: Session;
    user?: User;
    method: "passkey" | "emailCode" | "social" | "oauth";
    /** Monotonic client invalidation epoch at the time login succeeded. */
    generation?: number;
    /** Unique operation correlation ID for matching a specific login invocation to its event. */
    operationId?: string;
  };
  "auth:logout": { redirectUri?: string };
  "auth:error": { error: AuthError };
  "token:refreshed": { expiresAt: number };
}

/**
 * Event handler type
 */
export type AuthEventHandler<E extends AuthEventName> = (
  payload: AuthEventPayloads[E],
) => void;

// =============================================================================
// Namespace Types
// =============================================================================

/**
 * Passkey namespace
 */
export interface PasskeyNamespace {
  /** Login with Passkey */
  login(
    options?: PasskeyLoginOptions & AuthOperationCorrelationOptions,
  ): Promise<AuthResponse<AuthSessionData>>;
  /** Sign up with Passkey (create account + register Passkey) */
  signUp(
    options: PasskeySignUpOptions & AuthOperationCorrelationOptions,
  ): Promise<AuthResponse<AuthSessionData>>;
  /** Register a Passkey to existing account (requires authentication) */
  register(
    options?: PasskeyRegisterOptions,
  ): Promise<AuthResponse<PasskeyCredential>>;
  /** Check if WebAuthn is supported */
  isSupported(): boolean;
  /** Check if conditional UI (autofill) is available */
  isConditionalUIAvailable(): Promise<boolean>;
  /** Cancel conditional UI (autofill) */
  cancelConditionalUI(): void;
}

/**
 * Email code namespace
 */
export interface EmailCodeNamespace {
  /** Send verification code to email */
  send(
    email: string,
    options?: EmailCodeSendOptions,
  ): Promise<AuthResponse<EmailCodeSendResult>>;
  /** Verify code and authenticate */
  verify(
    email: string,
    code: string,
    options?: EmailCodeVerifyOptions & AuthOperationCorrelationOptions,
  ): Promise<AuthResponse<AuthSessionData>>;
  /**
   * Pending attempt metadata; never exposes credentials. expiresAt is the code expiry in
   * `code` phase, or the recovery window expiry in `exchange` phase (not artifact validity).
   */
  getPendingVerification(email?: string): {
    email: string;
    attemptId: string;
    expiresAt: number;
    phase: "code" | "exchange";
  } | null;
  /** Whether the code or exchange recovery window is still active for this email. */
  hasPendingVerification(email: string): boolean;
  /** Seconds remaining in the current code or exchange recovery window. */
  getRemainingTime(email: string): number;
  /** Clear pending verification state */
  clearPendingVerification(email: string): Promise<void>;
}

export interface SocialLoginPopupCallOptions
  extends SocialLoginOptions,
    AuthOperationCorrelationOptions {
  mode?: "popup";
}

export interface SocialLoginRedirectCallOptions extends SocialLoginOptions {
  mode: "redirect";
}

export type SocialLoginCallOptions =
  | SocialLoginPopupCallOptions
  | SocialLoginRedirectCallOptions;

/**
 * Social login namespace
 */
export interface SocialNamespace {
  /** Login with social provider (defaults to popup; set `{ mode: 'redirect' }` for top-level redirect) */
  login(
    provider: SocialProvider,
    options?: SocialLoginPopupCallOptions,
  ): Promise<AuthResponse<AuthSessionData>>;
  login(
    provider: SocialProvider,
    options: SocialLoginRedirectCallOptions,
  ): Promise<AuthResponse<null>>;
  login(
    provider: SocialProvider,
    options?: SocialLoginCallOptions,
  ): Promise<AuthResponse<AuthSessionData | null>>;
  /** Login with social provider (popup) */
  loginWithPopup(
    provider: SocialProvider,
    options?: SocialLoginOptions & AuthOperationCorrelationOptions,
  ): Promise<AuthResponse<AuthSessionData>>;
  /** Login with social provider (redirect) */
  loginWithRedirect(
    provider: SocialProvider,
    options?: SocialLoginOptions,
  ): Promise<void>;
  /** Handle callback from social provider (defaults to `window.location.href` when `url` is omitted) */
  handleCallback(
    url?: string,
    options?: AuthOperationCorrelationOptions,
  ): Promise<AuthResponse<AuthSessionData>>;
  /** Check if current URL has callback parameters */
  hasCallbackParams(): boolean;
  /** Get supported providers */
  getSupportedProviders(): SocialProvider[];
}

/**
 * Session namespace
 */
export interface SessionNamespace {
  /** Get current session */
  get(): Promise<AuthResponse<AuthSessionData | null>>;
  /** Validate session */
  validate(): Promise<AuthResponse<boolean>>;
  /** Get current user */
  getUser(): Promise<AuthResponse<User | null>>;
  /** Refresh session */
  refresh(): Promise<AuthResponse<AuthSessionData | null>>;
  /** Check if user is authenticated */
  isAuthenticated(): Promise<AuthResponse<boolean>>;
  /** Clear session cache */
  clearCache(): void;
  /** Get storage key for the current session (advanced use) */
  getStorageKey(): string;
}

/**
 * Handoff verification response from server
 */
export interface HandoffVerifyOptions {
  /**
   * Request optional response extensions.
   *
   * Wire format is exactly `include=session,user`.
   */
  include?: "session,user";
  /**
   * DPoP proof JWT for the handoff verify request.
   *
   * Phase 1 handoff JSON token path requires DPoP.
   */
  dpopProof?: string;
}

export interface HandoffVerifyResponse {
  token_type: "Bearer" | "DPoP";
  access_token: string;
  expires_in: number;
  session?: {
    id: string;
    userId: string;
    createdAt: string;
    expiresAt: string;
  };
  user?: {
    id: string;
    email: string | null;
    name: string | null;
    emailVerified: boolean;
  };
}

/**
 * Handoff namespace for Smart Handoff SSO
 *
 * Security notes:
 * - State parameter is validated against handoff-specific sessionStorage namespace
 * - CSRF boundary: AS-RP handoff token exchange
 * - PKCE is NOT required (AS handles OAuth flow internally)
 */
export interface HandoffNamespace {
  /**
   * Verify handoff token and get RP access token
   *
   * This is a low-level method that only verifies the token.
   * Use verifyAndSave() for most use cases.
   *
   * @param handoffToken - Handoff token from URL parameter
   * @param state - State parameter for CSRF protection
   * @param clientId - OAuth client ID
   * @param options - DPoP proof and optional `include=session,user` extension
   * @returns Pure token response by default; session/user only when included
   * @throws {AuthrimError} HANDOFF_VERIFICATION_FAILED - Token verification failed
   * @throws {AuthrimError} HANDOFF_STATE_MISMATCH - State mismatch (CSRF attack)
   */
  verify(
    handoffToken: string,
    state: string,
    clientId: string,
    options?: HandoffVerifyOptions,
  ): Promise<AuthResponse<HandoffVerifyResponse>>;

  /**
   * Verify handoff token and save to storage (convenience method)
   *
   * This is a convenience method that:
   * 1. Verifies the handoff token with state validation
   * 2. Saves access token through the configured SessionAuthImpl storage policy
   * 3. Cleans up handoff-specific sessionStorage
   * 4. Emits auth:login event
   *
   * @param handoffToken - Handoff token from URL parameter
   * @param state - State parameter for CSRF protection
   * @param options - DPoP proof for the request
   * @returns Session, user data, and expiration timestamp
   * @throws {AuthrimError} HANDOFF_VERIFICATION_FAILED - Token verification failed
   * @throws {AuthrimError} HANDOFF_STATE_MISMATCH - State mismatch (CSRF attack)
   */
  verifyAndSave(
    handoffToken: string,
    state: string,
    options?: HandoffVerifyOptions,
  ): Promise<AuthResponse<{ session: Session; user: User; expiresAt: Date }>>;
}

export interface StepUpNamespace {
  start(
    request: StepUpStartRequest,
    options?: StepUpRequestOptions,
  ): Promise<AuthResponse<StepUpActionResponse>>;
  getAction(
    actionId: string,
    options?: StepUpRequestOptions,
  ): Promise<AuthResponse<StepUpActionResponse>>;
  complete<Input = unknown>(
    actionId: string,
    request: StepUpCompleteRequest<Input>,
    options?: StepUpIdempotentRequestOptions,
  ): Promise<AuthResponse<StepUpActionResponse>>;
  resend(
    actionId: string,
    options?: StepUpIdempotentRequestOptions,
  ): Promise<AuthResponse<StepUpActionResponse>>;
  cancel(
    actionId: string,
    options?: StepUpRequestOptions,
  ): Promise<AuthResponse<StepUpActionResponse>>;
}

export interface CustomerProfilesNamespace {
  getWithElevationGrant(
    subjectUserId: string,
    options: CustomerProfileElevationReadOptions,
  ): Promise<AuthResponse<CustomerProfileElevationReadResponse>>;
  updateDelegated(
    subjectUserId: string,
    input: CustomerProfileUpdateInput,
    options: CustomerProfileDelegatedWriteOptions,
  ): Promise<AuthResponse<CustomerProfileDelegatedWriteResponse>>;
}

export type BrowserListDevicesOptions = Omit<
  ListDevicesOptions,
  "accessToken"
> & {
  accessToken?: string;
};
export type BrowserRenameDeviceOptions = Omit<
  RenameDeviceOptions,
  "accessToken"
> & {
  accessToken?: string;
};
export type BrowserUnlinkDeviceOptions = Omit<
  UnlinkDeviceOptions,
  "accessToken"
> & {
  accessToken?: string;
};

export interface DevicesNamespace {
  list(
    options?: BrowserListDevicesOptions,
  ): Promise<AuthResponse<ListDevicesResponse>>;
  rename(
    deviceId: string,
    displayName: string,
    options?: BrowserRenameDeviceOptions,
  ): Promise<AuthResponse<RenameDeviceResponse>>;
  unlink(
    deviceId: string,
    options?: BrowserUnlinkDeviceOptions,
  ): Promise<AuthResponse<UnlinkDeviceResponse>>;
}

/**
 * Sign out options
 */
export interface SignOutOptions extends DirectAuthLogoutOptions {}

// =============================================================================
// OAuth Namespace Types (optional)
// =============================================================================

/**
 * OAuth authorization URL options
 */
export interface OAuthBuildAuthorizationUrlOptions {
  redirectUri?: string;
  scopes?: string[];
  resource?: string | string[];
  audience?: string;
  state?: string;
  nonce?: string;
  prompt?: "none" | "login" | "consent" | "select_account";
  loginHint?: string;
  maxAge?: number;
  acrValues?: string;
}

/**
 * OAuth authorization URL result
 *
 * Note: codeVerifier is managed internally by the SDK for security
 */
export interface OAuthAuthorizationUrlResult {
  url: string;
  state?: string;
  nonce?: string;
}

/**
 * OAuth silent auth options
 */
export interface OAuthSilentAuthOptions {
  redirectUri: string;
  timeoutMs?: number;
}

/**
 * OAuth popup login options
 */
export interface OAuthPopupLoginOptions extends AuthOperationCorrelationOptions {
  redirectUri?: string;
  scopes?: string[];
  popupFeatures?: {
    width?: number;
    height?: number;
  };
}

/**
 * OAuth token set
 */
export interface OAuthTokenSet {
  accessToken: string;
  idToken?: string;
  refreshToken?: string;
  tokenType: "Bearer" | "DPoP";
  expiresAt: number;
  scope?: string;
}

/**
 * Silent Login options for cross-domain SSO
 *
 * Works with Safari ITP and Chrome Third-Party Cookie Phaseout
 * by using top-level navigation instead of iframes.
 *
 * Uses /authorize?prompt=none&handoff=true for unified SSO experience.
 * Works for both Direct Auth (Passkey/EmailCode) and External IdP (Google/Apple).
 */
export interface TrySilentLoginOptions {
  /**
   * Behavior when IdP has no session (login_required error)
   *
   * - 'return': Return to original page (show login button, etc.)
   * - 'login': Show login screen for user authentication
   *
   * Default: 'return'
   */
  onLoginRequired?: "return" | "login";

  /**
   * Return URL (used for both success and return scenarios)
   * Default: current URL
   */
  returnTo?: string;

  /**
   * OAuth scopes (if additional scopes are needed)
   */
  scope?: string;
}

/**
 * Silent Login result (used in callback page)
 */
export type SilentLoginResult =
  | { status: "success" }
  | { status: "login_required" }
  | { status: "error"; error: string; errorDescription?: string };

/**
 * OAuth namespace (always available)
 */
export interface OAuthNamespace {
  /** Build OAuth authorization URL */
  buildAuthorizationUrl(
    options?: OAuthBuildAuthorizationUrlOptions,
  ): Promise<OAuthAuthorizationUrlResult>;
  /** Handle OAuth callback (explicit URL parameter) */
  handleCallback(
    url: string,
    options?: AuthOperationCorrelationOptions,
  ): Promise<AuthResponse<OAuthTokenSet>>;
  /** Silent authentication */
  silentAuth: {
    check(
      options: OAuthSilentAuthOptions,
    ): Promise<AuthResponse<OAuthTokenSet>>;
  };
  /** Popup authentication */
  popup: {
    login(
      options?: OAuthPopupLoginOptions,
    ): Promise<AuthResponse<OAuthTokenSet>>;
  };

  /**
   * Try silent SSO via top-level navigation (prompt=none)
   *
   * This function redirects to IdP and does not return.
   * Works with Safari ITP and Chrome Third-Party Cookie Phaseout.
   *
   * @returns Promise<never> - This function redirects and never returns
   */
  trySilentLogin(options?: TrySilentLoginOptions): Promise<never>;

  /**
   * Handle silent login callback
   *
   * Call this in your callback page. It handles both silent login
   * results and regular OAuth callbacks.
   *
   * @returns SilentLoginResult indicating the outcome
   */
  handleSilentCallback(): Promise<SilentLoginResult>;
}

// =============================================================================
// Standard Sign-In Types
// =============================================================================

export interface SignInRedirectOptions extends OAuthBuildAuthorizationUrlOptions {
  mode?: "redirect";
}

export interface SignInPopupOptions extends OAuthPopupLoginOptions {
  mode: "popup";
}

export type SignInOptions = SignInRedirectOptions | SignInPopupOptions;

/**
 * Standard Hosted Login entry point (symmetrical with `signOut()`).
 *
 * - `await auth.signIn()` — redirects to Hosted Login / Service Flow
 * - `await auth.signIn({ mode: 'popup' })` — opens Hosted Login in a popup
 */
export interface SignInFunction {
  (options?: SignInRedirectOptions): Promise<AuthResponse<null>>;
  (options: SignInPopupOptions): Promise<AuthResponse<OAuthTokenSet>>;
  (options?: SignInOptions): Promise<AuthResponse<null | OAuthTokenSet>>;
}

// =============================================================================
// Main Authrim Interface
// =============================================================================

/**
 * Base Authrim interface (without OAuth)
 */
export interface AuthrimBase {
  /** Service-assigned, server-verified Flow. Contract hashes and signatures stay internal. */
  flow: {
    start(options?: {
      kind?: "login" | "registration";
      locale?: string;
      authorizationChallengeId?: string;
    }): Promise<AuthResponse<FlowRuntimeView>>;
    get(): Promise<AuthResponse<FlowRuntimeView | null>>;
    emailCode: {
      send(
        email: string,
      ): Promise<AuthResponse<{ attemptId: string; expiresIn: number }>>;
      verify(
        attemptId: string,
        code: string,
      ): Promise<AuthResponse<FlowRuntimeView>>;
    };
    submit(input?: {
      selectedHandle?: string;
      input?: FlowRuntimeInput;
      /** The visit used to render the form, to reject an outdated form after navigation. */
      visitId?: string;
    }): Promise<AuthResponse<FlowRuntimeView>>;
    back(targetScreen: string): Promise<AuthResponse<FlowRuntimeView>>;
    cancel(): Promise<AuthResponse<FlowRuntimeCancelResponse>>;
  };
  handleCallback(
    url?: string,
    options?: AuthOperationCorrelationOptions,
  ): Promise<AuthResponse<OAuthTokenSet>>;
  authorization: {
    get(): Promise<AuthResponse<AuthorizationSnapshot | null>>;
    check(
      permission: PermissionInput,
    ): Promise<AuthResponse<AuthorizationDecision>>;
    checkBatch(
      permissions: readonly PermissionInput[],
      options?: { stopOnDeny?: boolean },
    ): Promise<AuthResponse<AuthorizationBatchResult>>;
  };

  // Direct Auth namespaces
  passkey: PasskeyNamespace;
  emailCode: EmailCodeNamespace;
  social: SocialNamespace;
  session: SessionNamespace;
  handoff: HandoffNamespace;
  stepUp: StepUpNamespace;
  customerProfiles: CustomerProfilesNamespace;
  devices: DevicesNamespace;

  // Standard Hosted Login entry point
  signIn: SignInFunction;

  // Utility
  fetch(
    input: RequestInfo | URL,
    init?: AuthrimFetchOptions,
  ): Promise<Response>;
  signOut(options?: SignOutOptions): Promise<AuthResponse<null>>;
  signOutApplicationGroup(
    options?: Omit<SignOutOptions, "logoutScope">,
  ): Promise<AuthResponse<null>>;
  signOutAll(
    options?: Omit<SignOutOptions, "logoutScope">,
  ): Promise<AuthResponse<null>>;
  setDiagnosticLogger?(logger: IDiagnosticLogger | null): void;

  // Event system
  on<E extends AuthEventName>(
    event: E,
    handler: AuthEventHandler<E>,
  ): () => void;

  /** Resolved session profile ('token' | 'cookie') of this client instance. */
  readonly profile?: ResolvedWebSdkProfile;
  /** Monotonic client authentication invalidation epoch. */
  getAuthGeneration?(): number;
  /** Release browser listeners, timers, and settle any in-flight popup/iframe authentication. */
  destroy?(): void;
}

export interface AuthrimFetchOptions extends RequestInit {
  /** Override the configured profile for this request. */
  profile?: Exclude<WebSdkProfile, "auto">;
  /** Explicit access token for token profile requests. Defaults to the SDK session token. */
  accessToken?: string;
  /** Override cookie profile CSRF token. Set false to suppress automatic CSRF header attachment. */
  csrfToken?: string | false;
}

/**
 * Authrim interface with OAuth (when enableOAuth: true)
 */
export interface AuthrimWithOAuth extends AuthrimBase {
  oauth: OAuthNamespace;
}

/**
 * Authrim client type
 *
 * OAuth is available for every configuration; enableOAuth is deprecated.
 */
export type Authrim<T extends AuthrimConfig = AuthrimConfig> =
  T extends AuthrimConfig ? AuthrimWithOAuth : never;

// =============================================================================
// Re-export types from core
// =============================================================================

export type {
  Session,
  User,
  SocialProvider,
  PasskeyLoginOptions,
  PasskeySignUpOptions,
  PasskeyRegisterOptions,
  PasskeyCredential,
  EmailCodeSendOptions,
  EmailCodeSendResult,
  EmailCodeVerifyOptions,
  SocialLoginOptions,
  DirectAuthLogoutScope,
  DirectAuthLogoutOptions,
  NextAction,
  StepUpAcceptableMethods,
  StepUpActionResponse,
  StepUpCompleteRequest,
  StepUpFailureBody,
  StepUpIdempotentRequestOptions,
  StepUpNextAction,
  StepUpRequestOptions,
  StepUpRequirement,
  StepUpResendResponse,
  StepUpStartRequest,
  CustomerProfileDelegatedWriteOptions,
  CustomerProfileDelegatedWriteResponse,
  CustomerProfileElevationReadOptions,
  CustomerProfileElevationReadResponse,
  CustomerProfileUpdateInput,
  CustomerProfileView,
  DeviceInventoryItem,
  DeviceUnlinkResult,
  ListDevicesResponse,
  RenameDeviceResponse,
  UnlinkDeviceResponse,
} from "@authrim/core";
