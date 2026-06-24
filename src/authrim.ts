/**
 * Authrim SDK Main Entry Point
 *
 * BetterAuth-style unified API for browser authentication
 */

import type {
  PasskeyLoginOptions,
  PasskeySignUpOptions,
  PasskeyRegisterOptions,
  EmailCodeSendOptions,
  EmailCodeVerifyOptions,
  SocialLoginOptions,
  SocialProvider,
  SilentLoginStateData,
  IDiagnosticLogger,
} from "@authrim/core";

import {
  createDiagnosticLogger,
  loadDiagnosticSessionId,
} from "./debug/diagnostic-logger.js";

import type {
  AuthrimConfig,
  Authrim,
  AuthrimBase,
  AuthrimWithOAuth,
  AuthEventName,
  AuthEventHandler,
  AuthEventPayloads,
  PasskeyNamespace,
  EmailCodeNamespace,
  SocialNamespace,
  SessionNamespace,
  HandoffNamespace,
  DevicesNamespace,
  SignOutOptions,
  OAuthNamespace,
  AuthResponse,
  AuthSessionData,
  TrySilentLoginOptions,
  SilentLoginResult,
  BrowserPublicClientMode,
  AuthrimFetchOptions,
  WebSdkProfile,
} from "./types.js";

import {
  authResultToResponse,
  wrapWithAuthResponse,
  success,
  failureFromParams,
} from "./response.js";

import { createShortcuts } from "./shortcuts.js";

import { PasskeyAuthImpl } from "./direct-auth/passkey.js";
import { EmailCodeAuthImpl } from "./direct-auth/email-code.js";
import { SocialAuthImpl } from "./direct-auth/social.js";
import { SessionAuthImpl } from "./direct-auth/session.js";
import { HandoffAuthImpl } from "./direct-auth/handoff.js";

import { BrowserHttpClient } from "./providers/http.js";
import { BrowserCryptoProvider } from "./providers/crypto.js";
import {
  createBrowserStorage,
  type BrowserStorageOptions,
} from "./providers/storage.js";

// OAuth-related imports (optional)
import {
  AuthrimError,
  CustomerProfileClient,
  DPoPManager,
  DeviceInventoryClient,
  StepUpClient,
  createAuthrimClient,
  type TokenSet,
} from "@authrim/core";
import { IframeSilentAuth } from "./auth/iframe-silent-auth.js";
import { PopupAuth } from "./auth/popup-auth.js";

/**
 * Event emitter for auth events
 */
class AuthEventEmitter {
  private handlers: Map<AuthEventName, Set<AuthEventHandler<AuthEventName>>> =
    new Map();

  on<E extends AuthEventName>(
    event: E,
    handler: AuthEventHandler<E>,
  ): () => void {
    if (!this.handlers.has(event)) {
      this.handlers.set(event, new Set());
    }
    this.handlers.get(event)!.add(handler as AuthEventHandler<AuthEventName>);

    // Return unsubscribe function
    return () => {
      this.handlers
        .get(event)
        ?.delete(handler as AuthEventHandler<AuthEventName>);
    };
  }

  emit<E extends AuthEventName>(event: E, payload: AuthEventPayloads[E]): void {
    const eventHandlers = this.handlers.get(event);
    if (eventHandlers) {
      for (const handler of eventHandlers) {
        try {
          (handler as AuthEventHandler<E>)(payload);
        } catch (error) {
          console.error(`Error in event handler for ${event}:`, error);
        }
      }
    }
  }
}

/**
 * Create Authrim client
 *
 * Main entry point for @authrim/web
 *
 * @param config - Client configuration
 * @returns Initialized Authrim client
 *
 * @example
 * ```typescript
 * // Basic usage (Direct Auth only)
 * const auth = await createAuthrim({
 *   issuer: 'https://auth.example.com',
 *   clientId: 'your-client-id',
 * });
 *
 * // Passkey login
 * const { data, error } = await auth.passkey.login();
 * if (error) {
 *   console.error(error.message);
 *   return;
 * }
 * console.log('User:', data.user);
 *
 * // With OAuth features
 * const authWithOAuth = await createAuthrim({
 *   issuer: 'https://auth.example.com',
 *   clientId: 'your-client-id',
 *   enableOAuth: true,
 * });
 *
 * // OAuth popup login
 * const { data, error } = await authWithOAuth.oauth.popup.login();
 * ```
 */
export async function createAuthrim<T extends AuthrimConfig>(
  config: T,
): Promise<Authrim<T>> {
  // Initialize providers
  const http = new BrowserHttpClient();
  const crypto = new BrowserCryptoProvider({
    issuer: config.issuer,
    clientId: config.clientId,
    tenantId: config.tenantId,
  });
  const webSdkProfile = resolveWebSdkProfile(config);
  const dpopManager = new DPoPManager(crypto, { algorithm: "ES256" });
  const useDPoPTokenRequests = shouldUseDPoPTokenRequests(config);
  const storageOptions: BrowserStorageOptions = config.storage ?? {};
  const storage = createBrowserStorage(storageOptions);

  // Initialize event emitter
  const emitter = new AuthEventEmitter();

  // Create session manager (shared by all auth methods)
  const sessionManager = new SessionAuthImpl({
    issuer: config.issuer,
    clientId: config.clientId,
    http,
    tokenStorage:
      config.storage?.storage === "sessionStorage"
        ? "sessionStorage"
        : "memory",
    tokenRequestDPoP: useDPoPTokenRequests
      ? {
          required: true,
          async generateProof(nonce?: string) {
            await dpopManager.initialize();
            return dpopManager.generateProof(
              "POST",
              `${config.issuer.replace(/\/$/, "")}/token`,
              {
                nonce,
              },
            );
          },
          handleNonce(nonce: string) {
            dpopManager.handleNonceResponse(nonce);
          },
        }
      : undefined,
  });

  // Token exchange callback
  const exchangeToken = async (
    authCode: string,
    codeVerifier: string,
    providerId?: string,
  ) => {
    return sessionManager.exchangeToken(
      authCode,
      codeVerifier,
      config.browserRefreshTokenPolicy === "dpop_bound",
      providerId,
    );
  };

  // Create Direct Auth implementations
  const passkeyImpl = new PasskeyAuthImpl({
    issuer: config.issuer,
    clientId: config.clientId,
    http,
    crypto,
    exchangeToken,
  });

  const emailCodeImpl = new EmailCodeAuthImpl({
    issuer: config.issuer,
    clientId: config.clientId,
    http,
    crypto,
    exchangeToken,
  });

  const socialImpl = new SocialAuthImpl({
    issuer: config.issuer,
    clientId: config.clientId,
    crypto,
    storage,
    exchangeToken,
  });

  // Create Handoff implementation
  const handoffImpl = new HandoffAuthImpl(
    config.issuer,
    config.clientId,
    http,
    (accessToken) => sessionManager.setAccessToken(accessToken),
  );

  // ==========================================================================
  // Passkey Namespace
  // ==========================================================================

  const passkey: PasskeyNamespace = {
    async login(options?: PasskeyLoginOptions) {
      const result = await passkeyImpl.login(options);
      const response = authResultToResponse(result);
      if (response.data?.session && response.data?.user) {
        emitter.emit("auth:login", {
          session: response.data.session,
          user: response.data.user,
          method: "passkey",
        });
      }
      return response;
    },

    async signUp(options: PasskeySignUpOptions) {
      const result = await passkeyImpl.signUp(options);
      const response = authResultToResponse(result);
      if (response.data?.session && response.data?.user) {
        emitter.emit("auth:login", {
          session: response.data.session,
          user: response.data.user,
          method: "passkey",
        });
      }
      return response;
    },

    async register(options?: PasskeyRegisterOptions) {
      return wrapWithAuthResponse(
        () => passkeyImpl.register(options),
        "AR003000",
      );
    },

    isSupported() {
      return passkeyImpl.isSupported();
    },

    isConditionalUIAvailable() {
      return passkeyImpl.isConditionalUIAvailable();
    },

    cancelConditionalUI() {
      passkeyImpl.cancelConditionalUI();
    },
  };

  // ==========================================================================
  // Email Code Namespace
  // ==========================================================================

  const emailCode: EmailCodeNamespace = {
    async send(email: string, options?: EmailCodeSendOptions) {
      return wrapWithAuthResponse(
        async () => emailCodeImpl.send(email, options),
        "AR002000",
      );
    },

    async verify(
      email: string,
      code: string,
      options?: EmailCodeVerifyOptions,
    ) {
      const result = await emailCodeImpl.verify(email, code, options);
      const response = authResultToResponse(result);
      if (response.data?.session && response.data?.user) {
        emitter.emit("auth:login", {
          session: response.data.session,
          user: response.data.user,
          method: "emailCode",
        });
      }
      return response;
    },

    hasPendingVerification(email: string) {
      return emailCodeImpl.hasPendingVerification(email);
    },

    getRemainingTime(email: string) {
      return emailCodeImpl.getRemainingTime(email);
    },

    clearPendingVerification(email: string) {
      emailCodeImpl.clearPendingVerification(email);
    },
  };

  // ==========================================================================
  // Social Namespace
  // ==========================================================================

  const social: SocialNamespace = {
    async loginWithPopup(
      provider: SocialProvider,
      options?: SocialLoginOptions,
    ) {
      const result = await socialImpl.loginWithPopup(provider, options);
      const response = authResultToResponse(result);
      if (response.data?.session && response.data?.user) {
        emitter.emit("auth:login", {
          session: response.data.session,
          user: response.data.user,
          method: "social",
        });
      }
      return response;
    },

    async loginWithRedirect(
      provider: SocialProvider,
      options?: SocialLoginOptions,
    ) {
      await socialImpl.loginWithRedirect(provider, options);
    },

    async handleCallback() {
      const result = await socialImpl.handleCallback();
      const response = authResultToResponse(result);
      if (response.data?.session && response.data?.user) {
        emitter.emit("auth:login", {
          session: response.data.session,
          user: response.data.user,
          method: "social",
        });
      }
      return response;
    },

    hasCallbackParams() {
      return socialImpl.hasCallbackParams();
    },

    getSupportedProviders() {
      return socialImpl.getSupportedProviders();
    },
  };

  // ==========================================================================
  // Session Namespace
  // ==========================================================================

  const session: SessionNamespace = {
    async get(): Promise<AuthResponse<AuthSessionData | null>> {
      const sessionData = await sessionManager.get();
      if (!sessionData) {
        return success(null);
      }

      const user = await sessionManager.getUser();
      if (!user) {
        return success(null);
      }

      return success({
        session: sessionData,
        user,
      });
    },

    validate() {
      return sessionManager.validate();
    },

    getUser() {
      return sessionManager.getUser();
    },

    refresh() {
      return sessionManager.refresh();
    },

    isAuthenticated() {
      return sessionManager.isAuthenticated();
    },

    clearCache() {
      sessionManager.clearCache();
    },

    getStorageKey() {
      return sessionManager.getStorageKey();
    },
  };

  // ==========================================================================
  // Handoff Namespace
  // ==========================================================================

  const handoff: HandoffNamespace = {
    async verify(
      handoffToken: string,
      state: string,
      clientId: string,
      options,
    ) {
      return handoffImpl.verifyToken(handoffToken, state, clientId, options);
    },

    async verifyAndSave(handoffToken: string, state: string, options) {
      const result = await handoffImpl.verifyAndSave(
        handoffToken,
        state,
        options,
      );

      // Emit auth:login event (handled at authrim.ts level, not in impl)
      emitter.emit("auth:login", {
        session: result.session,
        user: result.user,
        method: "social", // Handoff is considered social login for now
      });

      return result;
    },
  };

  // ==========================================================================
  // Sign Out
  // ==========================================================================

  async function signOut(options?: SignOutOptions): Promise<void> {
    // Clear session first
    await sessionManager.logout(options);
    await crypto.clearDPoPKeyPair();

    // Emit logout event after clearing session
    emitter.emit("auth:logout", { redirectUri: options?.redirectUri });
  }

  async function signOutApplicationGroup(
    options?: Omit<SignOutOptions, "logoutScope">,
  ): Promise<void> {
    await signOut({ ...options, logoutScope: "group" });
  }

  async function signOutAll(
    options?: Omit<SignOutOptions, "logoutScope">,
  ): Promise<void> {
    await signOut({ ...options, logoutScope: "global" });
  }

  // ==========================================================================
  // Event System
  // ==========================================================================

  function on<E extends AuthEventName>(
    event: E,
    handler: AuthEventHandler<E>,
  ): () => void {
    return emitter.on(event, handler);
  }

  const stepUpClient = new StepUpClient({
    issuer: config.issuer,
    http,
  });
  const customerProfiles = new CustomerProfileClient({
    issuer: config.issuer,
    http,
  });
  const deviceInventoryClient = new DeviceInventoryClient({
    issuer: config.issuer,
    http,
  });
  const devices: DevicesNamespace = {
    list(options) {
      return deviceInventoryClient.list({
        ...(options ?? {}),
        accessToken: resolveDeviceInventoryAccessToken(
          sessionManager,
          options?.accessToken,
        ),
      });
    },
    rename(deviceId, displayName, options) {
      return deviceInventoryClient.rename(deviceId, displayName, {
        ...(options ?? {}),
        accessToken: resolveDeviceInventoryAccessToken(
          sessionManager,
          options?.accessToken,
        ),
      });
    },
    async unlink(deviceId, options) {
      const result = await deviceInventoryClient.unlink(deviceId, {
        ...(options ?? {}),
        accessToken: resolveDeviceInventoryAccessToken(
          sessionManager,
          options?.accessToken,
        ),
      });
      if (result.device_unlink_result.signed_out_required) {
        await crypto.clearDPoPKeyPair();
      }
      return result;
    },
  };

  async function authFetch(
    input: RequestInfo | URL,
    init: AuthrimFetchOptions = {},
  ): Promise<Response> {
    const requestProfile = init.profile ?? webSdkProfile;
    const { profile: _profile, accessToken, csrfToken, ...requestInit } = init;

    if (requestProfile === "cookie") {
      return globalThis.fetch(input, {
        ...requestInit,
        headers: withCookieProfileCsrfHeaders(
          requestInit.headers,
          requestInit.method,
          config.csrf,
          csrfToken,
        ),
        credentials: requestInit.credentials ?? "include",
      });
    }

    const token = accessToken ?? sessionManager.getToken();
    if (!token) {
      throw new AuthrimError(
        "no_tokens",
        "authrim.fetch() with profile='token' requires an authenticated session or explicit accessToken",
      );
    }

    const response = await fetchWithDPoP(
      input,
      requestInit,
      token,
      dpopManager,
    );
    const method =
      requestInit.method ?? (input instanceof Request ? input.method : "GET");
    if (
      response.status !== 401 ||
      accessToken ||
      !isReplayAllowed(method, requestInit.headers, input)
    ) {
      return response;
    }

    const refreshedAccessToken = await sessionManager.refreshAccessToken();
    if (!refreshedAccessToken) {
      return response;
    }

    return fetchWithDPoP(input, requestInit, refreshedAccessToken, dpopManager);
  }

  // ==========================================================================
  // Base Client
  // ==========================================================================

  const baseClient: AuthrimBase = {
    passkey,
    emailCode,
    social,
    session,
    handoff,
    stepUp: stepUpClient,
    customerProfiles,
    devices,
    fetch: authFetch,
    signIn: createShortcuts.signIn(passkey, social),
    signUp: createShortcuts.signUp(passkey),
    signOut,
    signOutApplicationGroup,
    signOutAll,
    on,
    setDiagnosticLogger(logger: IDiagnosticLogger | null) {
      sessionManager.setDiagnosticLogger(logger);
      passkeyImpl.setDiagnosticLogger(logger);
      emailCodeImpl.setDiagnosticLogger(logger);
      socialImpl.setDiagnosticLogger(logger);
      handoffImpl.setDiagnosticLogger(logger);
    },
  };

  // ==========================================================================
  // OAuth Namespace (optional)
  // ==========================================================================

  if (config.enableOAuth) {
    const oauthNamespace = await createOAuthNamespace(config, emitter);

    const clientWithOAuth: AuthrimWithOAuth = {
      ...baseClient,
      oauth: oauthNamespace,
    };

    return clientWithOAuth as Authrim<T>;
  }

  return baseClient as Authrim<T>;
}

function resolveDeviceInventoryAccessToken(
  sessionManager: SessionAuthImpl,
  explicitAccessToken?: string,
): string {
  const token = explicitAccessToken ?? sessionManager.getToken();
  if (!token) {
    throw new AuthrimError(
      "invalid_request",
      "Device inventory requests require an authenticated session or explicit accessToken",
    );
  }
  return token;
}

async function fetchWithDPoP(
  input: RequestInfo | URL,
  init: RequestInit,
  accessToken: string,
  dpopManager: DPoPManager,
): Promise<Response> {
  await dpopManager.initialize();
  const method =
    init.method ?? (input instanceof Request ? input.method : "GET");

  const send = async (nonce?: string) => {
    const uri = toAbsoluteRequestUrl(input);
    const accessTokenHash =
      await dpopManager.calculateAccessTokenHash(accessToken);
    const proof = await dpopManager.generateProof(method, uri, {
      accessTokenHash,
      nonce,
    });
    const headers = new Headers(
      init.headers ?? (input instanceof Request ? input.headers : undefined),
    );
    headers.set("Authorization", `DPoP ${accessToken}`);
    headers.set("DPoP", proof);

    return globalThis.fetch(input, {
      ...init,
      method,
      headers,
    });
  };

  const response = await send();
  const nonce = getDPoPNonce(response);
  if (
    response.status === 401 &&
    nonce &&
    isReplayAllowed(method, init.headers, input)
  ) {
    dpopManager.handleNonceResponse(nonce);
    const retryResponse = await send(nonce);
    await throwIfDPoPBindingError(retryResponse);
    return retryResponse;
  }
  await throwIfDPoPBindingError(response);
  return response;
}

async function throwIfDPoPBindingError(response: Response): Promise<void> {
  if (response.status < 400) {
    return;
  }

  const error = await readOAuthErrorResponse(response);
  if (!error || !isDPoPBindingError(error.error)) {
    return;
  }

  throw new AuthrimError(error.error, error.error_description ?? error.error, {
    errorUri: error.error_uri,
    details: {
      originalError: error.error,
    },
  });
}

async function readOAuthErrorResponse(response: Response): Promise<{
  error: string;
  error_description?: string;
  error_uri?: string;
} | null> {
  const contentType = response.headers.get("Content-Type") ?? "";
  if (!contentType.toLowerCase().includes("application/json")) {
    return null;
  }

  try {
    const payload = (await response.clone().json()) as {
      error?: unknown;
      error_description?: unknown;
      error_uri?: unknown;
    };
    if (typeof payload.error !== "string") {
      return null;
    }
    return {
      error: payload.error,
      error_description:
        typeof payload.error_description === "string"
          ? payload.error_description
          : undefined,
      error_uri:
        typeof payload.error_uri === "string" ? payload.error_uri : undefined,
    };
  } catch {
    return null;
  }
}

function isDPoPBindingError(
  error: string,
): error is
  | "dpop_nonce_required"
  | "dpop_replay_rejected"
  | "token_binding_failed" {
  return (
    error === "dpop_nonce_required" ||
    error === "dpop_replay_rejected" ||
    error === "token_binding_failed"
  );
}

function isReplayAllowed(
  method: string,
  headers: HeadersInit | undefined,
  input: RequestInfo | URL,
): boolean {
  const normalizedMethod = method.toUpperCase();
  if (["GET", "HEAD", "OPTIONS"].includes(normalizedMethod)) {
    return true;
  }

  const replayHeaders = new Headers(
    headers ?? (input instanceof Request ? input.headers : undefined),
  );
  return replayHeaders.has("Idempotency-Key");
}

function getDPoPNonce(response: Response): string | null {
  const nonce = response.headers.get("DPoP-Nonce");
  if (nonce) {
    return nonce;
  }

  const challenge = response.headers.get("WWW-Authenticate");
  if (!challenge?.includes("use_dpop_nonce")) {
    return null;
  }
  const match = /dpop_nonce="([^"]+)"/i.exec(challenge);
  return match?.[1] ?? null;
}

function toAbsoluteRequestUrl(input: RequestInfo | URL): string {
  const value =
    typeof input === "string"
      ? input
      : input instanceof URL
        ? input.toString()
        : input.url;
  try {
    return new URL(value, globalThis.location?.href).toString();
  } catch {
    return value;
  }
}

/**
 * Create OAuth namespace (internal)
 */
async function createOAuthNamespace(
  config: AuthrimConfig,
  emitter: AuthEventEmitter,
): Promise<OAuthNamespace> {
  const http = new BrowserHttpClient();
  const crypto = new BrowserCryptoProvider({
    issuer: config.issuer,
    clientId: config.clientId,
    tenantId: config.tenantId,
  });
  const storageOptions: BrowserStorageOptions = config.storage ?? {};
  const storage = createBrowserStorage(storageOptions);

  // Fetch public client configuration from server
  // This includes client-specific settings like login_ui_url
  const { fetchClientConfig } = await import("./utils/client-config.js");
  const clientConfig = await fetchClientConfig(config.issuer, config.clientId);

  if (clientConfig) {
    console.debug("[Authrim] Client configuration loaded:", {
      client_id: clientConfig.client_id,
      client_name: clientConfig.client_name,
      login_ui_url: clientConfig.login_ui_url,
    });
  }

  // Create core OAuth client
  const resolvedProfile = resolveWebSdkProfile(config);
  const browserPublicClientMode = resolveBrowserPublicClientMode(config);
  const useDPoPTokenRequests = shouldUseDPoPTokenRequests(config);
  const coreClient = await createAuthrimClient({
    issuer: config.issuer,
    clientId: config.clientId,
    http,
    crypto,
    storage,
    dpop: {
      tokenRequests: useDPoPTokenRequests,
      algorithm: "ES256",
    },
  });

  // Set up diagnostic logging if enabled
  if (config.diagnosticLogging?.enabled) {
    const diagnosticOptions = config.diagnosticLogging;

    // Load existing sessionId if resumeSession is true
    const existingSessionId = diagnosticOptions.resumeSession
      ? loadDiagnosticSessionId(diagnosticOptions.storageKeyPrefix)
      : null;

    // Create diagnostic logger
    const diagnosticLogger = createDiagnosticLogger({
      enabled: true,
      persistToStorage: diagnosticOptions.persistToStorage,
      storageKeyPrefix: diagnosticOptions.storageKeyPrefix,
      maxLogs: diagnosticOptions.maxLogs,
      sessionId: existingSessionId ?? undefined,
    });

    // Set diagnostic logger on core client
    if (diagnosticLogger) {
      coreClient.setDiagnosticLogger(diagnosticLogger);
    }
  }

  const silentAuth = new IframeSilentAuth(coreClient);
  const popupAuth = new PopupAuth(coreClient);

  return {
    async buildAuthorizationUrl(options) {
      const result = await coreClient.buildAuthorizationUrl({
        redirectUri: options.redirectUri,
        scope: options.scopes?.join(" "),
        prompt: options.prompt,
        loginHint: options.loginHint,
        maxAge: options.maxAge,
        acrValues: options.acrValues,
        exposeState: true,
      });

      return {
        url: result.url,
        state: result.state,
        nonce: result.nonce,
      };
    },

    async handleCallback(url: string) {
      try {
        if (resolvedProfile === "cookie") {
          throw cookieProfileTokenExchangeError();
        }
        await ensureBrowserDPoPPreflight(
          crypto,
          browserPublicClientMode,
          useDPoPTokenRequests,
        );
        const tokens = await coreClient.handleCallback(url);
        return success(tokenSetToResponse(tokens));
      } catch (error) {
        return failureFromParams({
          code: "AR005001",
          error: "oauth_callback_error",
          message:
            error instanceof Error ? error.message : "OAuth callback failed",
          retryable: false,
          severity: "error",
          cause: error,
        });
      }
    },

    silentAuth: {
      async check(options) {
        try {
          if (resolvedProfile === "cookie") {
            throw cookieProfileTokenExchangeError();
          }
          await ensureBrowserDPoPPreflight(
            crypto,
            browserPublicClientMode,
            useDPoPTokenRequests,
          );
          const result = await silentAuth.check({
            redirectUri: options.redirectUri,
            timeout: options.timeoutMs,
          });

          if (!result.success) {
            const errorMessage =
              result.error instanceof Error
                ? result.error.message
                : typeof result.error === "string"
                  ? result.error
                  : "Silent authentication failed";

            return failureFromParams({
              code: "AR005002",
              error: "silent_auth_failed",
              message: errorMessage,
              retryable: false,
              severity: "warn",
            });
          }

          if (!result.tokens) {
            return failureFromParams({
              code: "AR005003",
              error: "no_tokens",
              message: "Silent authentication completed but no tokens received",
              retryable: false,
              severity: "error",
            });
          }

          return success(tokenSetToResponse(result.tokens));
        } catch (error) {
          return failureFromParams({
            code: "AR005002",
            error: "silent_auth_error",
            message:
              error instanceof Error
                ? error.message
                : "Silent authentication failed",
            retryable: false,
            severity: "error",
            cause: error,
          });
        }
      },
    },

    popup: {
      async login(options) {
        try {
          if (resolvedProfile === "cookie") {
            throw cookieProfileTokenExchangeError();
          }
          await ensureBrowserDPoPPreflight(
            crypto,
            browserPublicClientMode,
            useDPoPTokenRequests,
          );
          const tokens = await popupAuth.login({
            redirectUri: options?.redirectUri,
            scope: options?.scopes?.join(" "),
            width: options?.popupFeatures?.width,
            height: options?.popupFeatures?.height,
          });

          emitter.emit("token:refreshed", {
            session: {
              id: "oauth-session",
              userId: "unknown",
              createdAt: new Date().toISOString(),
              expiresAt: new Date(tokens.expiresAt * 1000).toISOString(),
            },
          });

          return success(tokenSetToResponse(tokens));
        } catch (error) {
          return failureFromParams({
            code: "AR005004",
            error: "popup_login_error",
            message:
              error instanceof Error ? error.message : "Popup login failed",
            retryable: false,
            severity: "error",
            cause: error,
          });
        }
      },
    },

    /**
     * Try silent SSO via top-level navigation (prompt=none)
     *
     * Safari ITP / Chrome Third-Party Cookie Phaseout compatible.
     * This function redirects to IdP and does not return.
     *
     * Uses /authorize?prompt=none&handoff=true for unified SSO experience.
     * Works for both Direct Auth (Passkey/EmailCode) and External IdP (Google/Apple).
     */
    async trySilentLogin(options?: TrySilentLoginOptions): Promise<never> {
      const onLoginRequired = options?.onLoginRequired ?? "return";
      const returnTo = options?.returnTo ?? window.location.href;

      // Security: Open redirect prevention
      if (!isSafeReturnTo(returnTo)) {
        throw new Error("returnTo must be same origin");
      }

      // 1. Build authorization URL with handoff=true.
      // The OAuth state must remain the core client's transaction state.
      const result = await coreClient.buildAuthorizationUrl({
        redirectUri:
          config.silentLoginRedirectUri ??
          `${window.location.origin}/callback.html`,
        scope: options?.scope,
        prompt: "none",
        exposeState: true,
      });
      if (!result.state) {
        throw new Error("OAuth state was not generated");
      }

      // Add handoff=true parameter for Session Token Handoff SSO
      const url = new URL(result.url);
      url.searchParams.set("handoff", "true");

      // 2. Save silent login state data keyed by the OAuth transaction state.
      const stateData: SilentLoginStateData = {
        t: "sl",
        lr: onLoginRequired === "login" ? "l" : "r",
        rt: returnTo,
      };
      sessionStorage.setItem(
        `authrim:silent_login:${result.state}`,
        JSON.stringify(stateData),
      );

      // 3. Redirect to authorization endpoint
      window.location.href = url.toString();
      throw new Error("unreachable");
    },

    /**
     * Handle silent login callback
     *
     * Call this in your callback page. Handles both silent login
     * results and regular OAuth callbacks.
     */
    async handleSilentCallback(): Promise<SilentLoginResult> {
      const params = new URLSearchParams(window.location.search);
      const error = params.get("error");
      const stateParam = params.get("state");

      if (!stateParam) {
        return { status: "error", error: "missing_state" };
      }

      // Retrieve SilentLoginStateData from sessionStorage
      const stateDataKey = `authrim:silent_login:${stateParam}`;
      const stateDataStr = sessionStorage.getItem(stateDataKey);

      if (!stateDataStr) {
        // Not a silent login callback (no matching state in sessionStorage)
        return { status: "error", error: "not_silent_login" };
      }

      // Parse and validate state data
      let stateData: SilentLoginStateData;
      try {
        const parsed = JSON.parse(stateDataStr) as Record<string, unknown>;
        if (
          parsed.t !== "sl" ||
          typeof parsed.lr !== "string" ||
          (parsed.lr !== "l" && parsed.lr !== "r") ||
          typeof parsed.rt !== "string"
        ) {
          throw new Error("Invalid state data structure");
        }
        stateData = {
          t: "sl",
          lr: parsed.lr as "l" | "r",
          rt: parsed.rt,
        };
      } catch {
        // Invalid state data, remove and return error
        sessionStorage.removeItem(stateDataKey);
        return { status: "error", error: "invalid_state_data" };
      }

      // Immediately remove from sessionStorage to prevent replay attacks
      sessionStorage.removeItem(stateDataKey);

      const returnTo = stateData.rt;
      const onLoginRequired = stateData.lr === "l" ? "login" : "return";

      // Security: Open redirect prevention
      if (!isSafeReturnTo(returnTo)) {
        return { status: "error", error: "invalid_return_to" };
      }

      // Handle login_required error (IdP has no session)
      if (error === "login_required") {
        if (onLoginRequired === "login") {
          // Redirect to login screen (without prompt=none)
          // Use exposeState: true to get SDK-generated state
          const loginResult = await coreClient.buildAuthorizationUrl({
            redirectUri:
              config.silentLoginRedirectUri ??
              `${window.location.origin}/callback.html`,
            exposeState: true,
          });

          // Save SilentLoginStateData for after login (lr: 'r' to return after login)
          if (loginResult.state) {
            const loginStateData: SilentLoginStateData = {
              t: "sl",
              lr: "r", // After login, return to returnTo
              rt: returnTo,
            };
            sessionStorage.setItem(
              `authrim:silent_login:${loginResult.state}`,
              JSON.stringify(loginStateData),
            );
          }

          window.location.href = loginResult.url;
          return { status: "login_required" };
        } else {
          // Return to original page with error
          const returnUrl = new URL(returnTo);
          returnUrl.searchParams.set("sso_error", "login_required");
          window.location.href = returnUrl.toString();
          return { status: "login_required" };
        }
      }

      // Handle other errors
      if (error) {
        const errorDescription = params.get("error_description");
        const returnUrl = new URL(returnTo);
        returnUrl.searchParams.set("sso_error", error);
        if (errorDescription) {
          returnUrl.searchParams.set("sso_error_description", errorDescription);
        }
        window.location.href = returnUrl.toString();
        return {
          status: "error",
          error,
          errorDescription: errorDescription ?? undefined,
        };
      }

      // Success: Exchange code for tokens
      const code = params.get("code");
      if (code) {
        try {
          if (resolvedProfile === "cookie") {
            throw cookieProfileTokenExchangeError();
          }
          await ensureBrowserDPoPPreflight(
            crypto,
            browserPublicClientMode,
            useDPoPTokenRequests,
          );
          await coreClient.handleCallback(window.location.href);
          // Clear sso_attempted flag on success
          sessionStorage.removeItem("sso_attempted");
          window.location.href = returnTo;
          return { status: "success" };
        } catch (e) {
          const errorMessage =
            e instanceof Error ? e.message : "Token exchange failed";
          const returnUrl = new URL(returnTo);
          returnUrl.searchParams.set("sso_error", "token_error");
          returnUrl.searchParams.set("sso_error_description", errorMessage);
          window.location.href = returnUrl.toString();
          return {
            status: "error",
            error: "token_error",
            errorDescription: errorMessage,
          };
        }
      }

      return { status: "error", error: "unknown_error" };
    },
  };
}

type ResolvedWebSdkProfile = Exclude<WebSdkProfile, "auto">;

function cookieProfileTokenExchangeError(): AuthrimError {
  return new AuthrimError(
    "configuration_error",
    "profile='cookie' does not exchange OAuth codes for browser token material. Use the hosted cookie-session finalize path, or set profile='token' for DPoP-bound browser tokens.",
  );
}

function isStateChangingMethod(method?: string): boolean {
  const normalized = (method ?? "GET").toUpperCase();
  return !["GET", "HEAD", "OPTIONS", "TRACE"].includes(normalized);
}

function readCookieValue(name: string): string | null {
  if (typeof document === "undefined" || typeof document.cookie !== "string") {
    return null;
  }

  const prefix = `${encodeURIComponent(name)}=`;
  for (const part of document.cookie.split(";")) {
    const trimmed = part.trim();
    if (trimmed.startsWith(prefix)) {
      return decodeURIComponent(trimmed.slice(prefix.length));
    }
  }

  return null;
}

function withCookieProfileCsrfHeaders(
  headers: HeadersInit | undefined,
  method: string | undefined,
  csrfConfig: AuthrimConfig["csrf"] | undefined,
  csrfToken: string | false | undefined,
): HeadersInit | undefined {
  if (!isStateChangingMethod(method) || csrfToken === false) {
    return headers;
  }

  const token =
    csrfToken ?? readCookieValue(csrfConfig?.cookieName ?? "authrim_csrf");
  if (!token) {
    return headers;
  }

  const nextHeaders = new Headers(headers);
  nextHeaders.set(csrfConfig?.headerName ?? "X-Authrim-CSRF", token);
  return nextHeaders;
}

function resolveWebSdkProfile(config: AuthrimConfig): ResolvedWebSdkProfile {
  if (config.profile === "auto") {
    throw new AuthrimError(
      "configuration_error",
      "profile='auto' requires a framework adapter to resolve cookie vs token session mode safely. Use profile='token' or profile='cookie' in @authrim/web.",
    );
  }
  if (config.profile === "cookie" || config.profile === "token") {
    return config.profile;
  }
  return config.browserPublicClientMode === "cookie_fallback"
    ? "cookie"
    : "token";
}

function resolveBrowserPublicClientMode(
  config: AuthrimConfig,
): BrowserPublicClientMode {
  const profile = resolveWebSdkProfile(config);
  if (profile === "cookie") {
    return "cookie_fallback";
  }
  return "strict";
}

function shouldUseDPoPTokenRequests(config: AuthrimConfig): boolean {
  if (resolveWebSdkProfile(config) === "cookie") {
    return config.browserRefreshTokenPolicy === "dpop_bound";
  }
  const mode = resolveBrowserPublicClientMode(config);
  return mode === "strict" || config.browserRefreshTokenPolicy === "dpop_bound";
}

async function ensureBrowserDPoPPreflight(
  crypto: BrowserCryptoProvider,
  mode: BrowserPublicClientMode,
  dpopTokenRequests: boolean,
): Promise<void> {
  if (!dpopTokenRequests) {
    return;
  }

  const result = await crypto.preflightDPoPKeyPersistence("ES256");
  if (result.ok) {
    return;
  }

  const suffix = result.message ? `: ${result.message}` : "";
  const reason = result.reason ?? "unknown";
  if (mode === "cookie_fallback") {
    throw new Error(
      `Browser DPoP preflight failed (${reason})${suffix}; use the hosted cookie-only finalize path for this client.`,
    );
  }
  throw new Error(`Browser DPoP preflight failed (${reason})${suffix}`);
}

/**
 * Check if returnTo URL is safe (same origin)
 * Prevents open redirect attacks
 */
function isSafeReturnTo(url: string): boolean {
  try {
    const u = new URL(url, window.location.origin);
    return u.origin === window.location.origin;
  } catch {
    return false;
  }
}

/**
 * Convert internal TokenSet to OAuth response format
 */
function tokenSetToResponse(tokens: TokenSet): {
  accessToken: string;
  idToken?: string;
  refreshToken?: string;
  tokenType: "Bearer" | "DPoP";
  expiresAt: number;
  scope?: string;
} {
  return {
    accessToken: tokens.accessToken,
    idToken: tokens.idToken,
    refreshToken: tokens.refreshToken,
    tokenType: tokens.tokenType,
    expiresAt: tokens.expiresAt,
    scope: tokens.scope,
  };
}
