import type {
  AuthenticationOperationContext,
  DirectAuthExchangeRecovery,
  TokenOrSessionResult,
} from "./direct-auth/protocol.js";
/**
 * Authrim SDK Main Entry Point
 *
 * BetterAuth-style unified API for browser authentication
 */

import type {
  PasskeyRegisterOptions,
  EmailCodeSendOptions,
  SocialLoginOptions,
  SocialProvider,
  AuthResult,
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
  AuthEventName,
  AuthEventHandler,
  AuthEventPayloads,
  PasskeyNamespace,
  EmailCodeNamespace,
  SocialNamespace,
  SessionNamespace,
  HandoffNamespace,
  DevicesNamespace,
  StepUpNamespace,
  CustomerProfilesNamespace,
  SignInFunction,
  SignInOptions,
  SignOutOptions,
  SocialLoginCallOptions,
  OAuthNamespace,
  AuthResponse,
  AuthSessionData,
  TrySilentLoginOptions,
  SilentLoginResult,
  BrowserPublicClientMode,
  AuthrimFetchOptions,
  ResolvedWebSdkProfile,
} from "./types.js";

import {
  authResultToResponse,
  wrapWithAuthResponse,
  success,
  failureFromParams,
} from "./response.js";

import { PasskeyAuthImpl } from "./direct-auth/passkey.js";
import { EmailCodeAuthImpl } from "./direct-auth/email-code.js";
import { SocialAuthImpl } from "./direct-auth/social.js";
import { SessionAuthImpl } from "./direct-auth/session.js";
import { HandoffAuthImpl } from "./direct-auth/handoff.js";

import { createBrowserJwtVerifier } from "./providers/jwt.js";
import {
  BrowserHttpClient,
  type BrowserHttpOptions,
} from "./providers/http.js";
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
  type AuthrimClient,
  AuthorizationClient,
  normalizeAuthorizationClaims,
  assertNoBrowserTokenMaterial,
  FlowRuntimeClient,
  FlowRuntimeSession,
  PKCEHelper,
  type FlowAuthenticationContext,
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
      for (const handler of [...eventHandlers]) {
        try {
          const result: unknown = (handler as AuthEventHandler<E>)(payload);
          if (
            result &&
            typeof (result as PromiseLike<unknown>).then === "function"
          ) {
            void (result as PromiseLike<unknown>).then(
              undefined,
              (error: unknown) => {
                console.error(`Error in event handler for ${event}:`, error);
              },
            );
          }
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
  if (
    config.security &&
    !["standard", "fapi2", "fapi2-message-signing"].includes(config.security)
  )
    throw new AuthrimError("configuration_error", "Unknown security profile");
  // Initialize providers
  const http = new BrowserHttpClient();
  const crypto = new BrowserCryptoProvider({
    issuer: config.issuer,
    clientId: config.clientId,
    tenantId: config.tenantId,
  });
  const webSdkProfile = resolveWebSdkProfile(config);

  const useDPoPTokenRequests = shouldUseDPoPTokenRequests(config);
  const storageOptions: BrowserStorageOptions = config.storage ?? {};
  const storage = createBrowserStorage(storageOptions);
  const tenantPrefixSuffix = config.tenantId
    ? `:${encodeURIComponent(config.tenantId)}`
    : "";
  const transactionStorage = createBrowserStorage({
    storage: "sessionStorage",
    prefix: `${config.storage?.prefix ?? "authrim"}:transactions:${encodeURIComponent(config.issuer.replace(/\/+$/, ""))}:${encodeURIComponent(config.clientId)}${tenantPrefixSuffix}`,
  });
  const scopes =
    config.browserRefreshTokenPolicy === "dpop_bound"
      ? [
          ...new Set([
            ...(config.scopes ?? ["openid", "profile"]),
            "offline_access",
          ]),
        ]
      : config.scopes;

  if (config.browserPublicClientMode === "legacy")
    throw new AuthrimError(
      "configuration_error",
      "Legacy browser mode is no longer supported",
    );
  if (
    webSdkProfile === "cookie" &&
    config.browserRefreshTokenPolicy === "dpop_bound"
  )
    throw new AuthrimError(
      "configuration_error",
      "Cookie sessions keep refresh tokens on the server",
    );
  if (
    webSdkProfile === "token" &&
    config.security &&
    config.security !== "standard"
  )
    throw new AuthrimError(
      "configuration_error",
      "FAPI requires a confidential backend and profile=cookie",
    );
  const cookieSession =
    webSdkProfile === "cookie"
      ? {
          exchangeEndpoint:
            config.serverSession?.exchangeEndpoint ??
            "/authrim/session/exchange",
          sessionEndpoint:
            config.serverSession?.sessionEndpoint ?? "/authrim/session",
          logoutEndpoint:
            config.serverSession?.logoutEndpoint ?? "/authrim/session/logout",
        }
      : undefined;
  if (cookieSession)
    for (const endpoint of Object.values(cookieSession))
      assertSameOrigin(endpoint);
  const coreClient = await createAuthrimClient({
    issuer: config.issuer,
    clientId: config.clientId,
    tenantId: config.tenantId,
    http,
    crypto,
    storage,
    transactionStorage,
    redirectUri: config.redirectUri,
    scopes,
    resource: config.resource,
    audience: config.audience,
    allowedOrigins: config.allowedOrigins,
    checkResource: config.checkResource,
    dpop: { tokenRequests: useDPoPTokenRequests, algorithm: "ES256" },
    verifyJwt: createBrowserJwtVerifier(http),
  });
  const dpopManager = coreClient.dpop!;
  const sessionHttp = {
    async fetch<T>(url: string, options: BrowserHttpOptions = {}) {
      if (new URL(url, window.location.href).pathname === "/handoff/verify")
        return coreClient.requestHandoff<T>(url, options);
      if (cookieSession) {
        assertSameOrigin(url);
        const headers = Object.fromEntries(
          new Headers(
            withCookieProfileCsrfHeaders(
              options.headers,
              options.method,
              config.csrf,
              undefined,
            ),
          ).entries(),
        );
        return http.fetch<T>(url, {
          ...options,
          headers,
          credentials: "same-origin",
        });
      }
      if (url === `${config.issuer.replace(/\/$/, "")}/token`) {
        const body = new URLSearchParams(String(options.body ?? ""));
        if (!body.has("resource") && config.resource)
          for (const resource of [config.resource].flat())
            body.append("resource", resource);
        if (!body.has("audience") && config.audience)
          body.set("audience", config.audience);
        if (!body.has("scope") && config.scopes)
          body.set("scope", config.scopes.join(" "));
        return coreClient.token.request(body) as Promise<
          import("@authrim/core").HttpResponse<T>
        >;
      }
      if (
        url ===
          `${config.issuer.replace(/\/$/, "")}/api/v1/auth/direct/session` ||
        url === `${config.issuer.replace(/\/$/, "")}/api/v1/auth/direct/logout`
      )
        return coreClient.request<T>(url, options);
      return http.fetch<T>(url, options);
    },
  };

  // Initialize event emitter
  const emitter = new AuthEventEmitter();
  let authGeneration = 0;
  let destroyed = false;
  let operationCounter = 0;
  const createOperationContext = (
    explicitOperationId?: string,
  ): AuthenticationOperationContext => ({
    operationId: explicitOperationId ?? `authrim_op_${++operationCounter}`,
    generation: authGeneration,
  });
  let signOutTask: Promise<AuthResponse<null>> | null = null;
  const assertAuthenticationCurrent = (generation: number) => {
    if (destroyed || generation !== authGeneration || signOutTask)
      throw new AuthrimError(
        "invalid_state",
        destroyed
          ? "Authentication cancelled on client disposal"
          : "Authentication was invalidated by sign-out",
      );
  };
  const captureAuthentication = () => {
    const generation = authGeneration;
    assertAuthenticationCurrent(generation);
    return () => assertAuthenticationCurrent(generation);
  };
  const runAuthentication = async <T>(
    operation: () => Promise<T>,
  ): Promise<T> => {
    const generation = authGeneration;
    assertAuthenticationCurrent(generation);
    const result = await operation();
    assertAuthenticationCurrent(generation);
    return result;
  };

  const runtimeBase = config.serverSession?.flowEndpoint ?? config.issuer;
  if (config.serverSession?.flowEndpoint) assertSameOrigin(runtimeBase);
  const flowTransport = {
    fetch: <T>(url: string, options?: BrowserHttpOptions) => {
      if (
        url.endsWith("/cancel") &&
        new URL(url, window.location.href).origin !== window.location.origin
      )
        throw new AuthrimError(
          "configuration_error",
          "Flow cancellation requires a same-origin Runtime proxy",
        );
      if (cookieSession) {
        if (!config.serverSession?.flowEndpoint)
          throw new AuthrimError(
            "configuration_error",
            "Cookie Flow requires serverSession.flowEndpoint",
          );
        return sessionHttp.fetch<T>(url, options);
      }
      if (config.serverSession?.flowEndpoint)
        return http.fetch<T>(url, {
          ...options,
          credentials: "same-origin",
          headers: Object.fromEntries(
            new Headers(
              withCookieProfileCsrfHeaders(
                options?.headers,
                options?.method,
                config.csrf,
                undefined,
              ),
            ).entries(),
          ),
        });
      return http.fetch<T>(url, options);
    },
  };
  const flowHttp = {
    async fetch<T>(url: string, options?: BrowserHttpOptions) {
      const headers = new Headers(options?.headers);
      const authorization = headers.get("X-Authrim-Flow-Authorization");
      if (!authorization && !url.endsWith("/authenticate"))
        return flowTransport.fetch<T>(url, options);
      const path = new URL(url, window.location.href).pathname;
      const runtimePath = path.slice(
        path.indexOf("/api/v1/login/interactions/"),
      );
      const target = config.serverSession?.flowEndpoint
        ? `${config.issuer.replace(/\/+$/, "")}${runtimePath}`
        : url;
      await dpopManager.initialize();
      const send = async (nonce?: string) => {
        headers.set(
          "DPoP",
          await dpopManager.generateProof(options?.method ?? "GET", target, {
            ...(authorization
              ? {
                  accessTokenHash:
                    await dpopManager.calculateAccessTokenHash(authorization),
                }
              : {}),
            nonce,
          }),
        );
        return flowTransport.fetch<T>(url, {
          ...options,
          headers: Object.fromEntries(headers.entries()),
        });
      };
      let response = await send();
      const nonce = new Headers(response.headers).get("DPoP-Nonce");
      if (nonce) {
        dpopManager.handleNonceResponse(nonce, target);
        if (
          response.status === 401 &&
          (response.data as { error?: string })?.error === "use_dpop_nonce"
        )
          response = await send(nonce);
      }
      return response;
    },
  };
  const flowSession = new FlowRuntimeSession<TokenOrSessionResult>({
    client: new FlowRuntimeClient({
      issuer: config.issuer,
      baseUrl: runtimeBase
        ? new URL(runtimeBase, window.location.href).href
        : undefined,
      http: flowHttp,
    }),
    clientId: config.clientId,
    scopes,
    authenticationGeneration: async () =>
      (await coreClient.token.captureAuthentication()).sharedGeneration,
    onAuthenticated: async (proof) => {
      const result = await finalizeFlowAuthentication(
        proof.artifact,
        proof.codeVerifier,
        proof.providerId,
        proof.context,
      );
      emitter.emit("auth:login", {
        session: result.session,
        user: result.user,
        method:
          proof.method === "passkey"
            ? "passkey"
            : proof.method === "mail_otp"
              ? "emailCode"
              : "social",
        generation: authGeneration,
        operationId: proof.operationId,
      });
      return result;
    },
    storage: transactionStorage,
    storageKey: "flow:active",
  });
  const flow: AuthrimBase["flow"] = {
    start: (options) =>
      wrapWithAuthResponse(async () => {
        await emailCodeImpl.clearAllPending();
        return flowSession.start(options);
      }),
    get: () => wrapWithAuthResponse(() => flowSession.get()),
    emailCode: {
      send: (email) =>
        wrapWithAuthResponse(() => flowSession.sendEmailCode(email)),
      verify: (attempt, code) =>
        wrapWithAuthResponse(() => flowSession.verifyEmailCode(attempt, code)),
    },
    submit: (input) => wrapWithAuthResponse(() => flowSession.submit(input)),
    back: (screen) =>
      wrapWithAuthResponse(async () => {
        const result = await flowSession.back(screen);
        await emailCodeImpl.clearAllPending();
        return result;
      }),
    cancel: () =>
      wrapWithAuthResponse(async () => {
        const result = await flowSession.cancel();
        await emailCodeImpl.clearAllPending();
        return result;
      }),
  };

  // Create session manager (shared by all auth methods)
  const sessionManager = new SessionAuthImpl({
    issuer: config.issuer,
    clientId: config.clientId,
    tenantId: config.tenantId,
    http: sessionHttp,
    directSessionDPoP: async () => {
      await dpopManager.initialize();
      return dpopManager.generateProof(
        "POST",
        `${config.issuer.replace(/\/+$/, "")}/api/v1/auth/direct/session`,
      );
    },
    coreClient,
    scopes,
    cookieSession,
    tokenStorage:
      config.storage?.storage === "sessionStorage"
        ? "sessionStorage"
        : "memory",
  });

  coreClient.on("token:refreshed", (event) => {
    sessionManager.clearCache();
    emitter.emit("token:refreshed", { expiresAt: event.expiresAt });
  });
  coreClient.on("auth:callback:complete", (event) => {
    if (event.success && !signOutTask) {
      sessionManager.clearCache();
      emitter.emit("auth:login", {
        method: "oauth",
        generation: authGeneration,
        operationId: event.operationId,
      });
    }
  });
  coreClient.on("auth:required", () =>
    emitter.emit("session:expired", { reason: "revoked" }),
  );

  // Token exchange callback
  const finalizeFlowAuthentication = async (
    authCode: string,
    codeVerifier: string,
    providerId?: string,
    flowContext?: FlowAuthenticationContext,
    recovery?: DirectAuthExchangeRecovery,
    operationContext?: AuthenticationOperationContext,
  ) => {
    const generation = operationContext?.generation ?? authGeneration;
    assertAuthenticationCurrent(generation);
    if (config.security && config.security !== "standard")
      throw new AuthrimError(
        "configuration_error",
        "Use signIn() with the configured confidential FAPI backend",
      );
    await ensureBrowserDPoPPreflight(
      crypto,
      resolveBrowserPublicClientMode(config),
      useDPoPTokenRequests,
    );
    assertAuthenticationCurrent(generation);
    const exchanged = await sessionManager.exchangeToken(
      authCode,
      codeVerifier,
      config.browserRefreshTokenPolicy === "dpop_bound",
      providerId,
      flowContext,
      cookieSession && flowContext
        ? { transactionId: flowContext.interactionId }
        : recovery,
    );
    assertAuthenticationCurrent(generation);
    return exchanged;
  };

  const exchangeToken = async (
    artifact: string,
    verifier: string,
    providerId?: string,
    context?: FlowAuthenticationContext,
    recovery?: DirectAuthExchangeRecovery,
    operationContext?: AuthenticationOperationContext,
  ): Promise<TokenOrSessionResult> => {
    if (!context)
      return finalizeFlowAuthentication(
        artifact,
        verifier,
        providerId,
        context,
        recovery,
        operationContext,
      );
    const expectedGeneration = operationContext?.generation ?? authGeneration;
    assertAuthenticationCurrent(expectedGeneration);
    if (config.security && config.security !== "standard")
      throw new AuthrimError(
        "configuration_error",
        "Use signIn() with the configured confidential FAPI backend",
      );
    await ensureBrowserDPoPPreflight(
      crypto,
      resolveBrowserPublicClientMode(config),
      useDPoPTokenRequests,
    );
    assertAuthenticationCurrent(expectedGeneration);
    const result = await flowSession.authenticate(
      context,
      artifact,
      verifier,
      providerId,
      operationContext?.operationId,
    );
    assertAuthenticationCurrent(expectedGeneration);
    if (result.result) return result.result;
    throw new AuthrimError(
      "interaction_required",
      "Complete the remaining steps with auth.flow",
      {
        details: { flowPending: true },
      },
    );
  };

  // Create Direct Auth implementations
  const passkeyImpl = new PasskeyAuthImpl({
    issuer: config.issuer,
    clientId: config.clientId,
    http: {
      fetch: <T>(url: string, options?: BrowserHttpOptions) =>
        url.includes("/passkey/register/")
          ? protectedHttp.fetch<T>(url, options)
          : http.fetch<T>(url, options),
    },
    crypto,
    exchangeToken: (artifact, verifier, context, opCtx) =>
      exchangeToken(artifact, verifier, undefined, context, undefined, opCtx),
    flow: flowSession,
    scopes,
  });

  const emailCodeImpl = new EmailCodeAuthImpl({
    issuer: config.issuer,
    clientId: config.clientId,
    http,
    crypto,
    exchangeToken: (artifact, verifier, context, recovery, opCtx) =>
      exchangeToken(artifact, verifier, undefined, context, recovery, opCtx),
    flow: flowSession,
    transactionStorage,
    scopes,
  });
  await emailCodeImpl.restorePending();

  const socialImpl = new SocialAuthImpl({
    scopes,
    issuer: config.issuer,
    clientId: config.clientId,
    crypto,
    storage: transactionStorage,
    captureAuthentication,
    exchangeToken: (artifact, verifier, providerId, context, opCtx) =>
      exchangeToken(artifact, verifier, providerId, context, undefined, opCtx),
    exchangeHandoff: async (
      token,
      state,
      verifier,
      challenge,
      context,
      opCtx,
    ) => {
      const expectedGeneration = opCtx?.generation ?? authGeneration;
      assertAuthenticationCurrent(expectedGeneration);
      if (context) await flowSession.assertCurrent(context);
      assertAuthenticationCurrent(expectedGeneration);
      return sessionManager.exchangeHandoff(
        token,
        state,
        verifier,
        challenge,
        context,
        (artifact, providerId) =>
          exchangeToken(
            artifact,
            verifier,
            providerId,
            context,
            undefined,
            opCtx,
          ),
      );
    },
    flow: flowSession,
  });

  // Create Handoff implementation
  const handoffImpl = new HandoffAuthImpl(
    config.issuer,
    config.clientId,
    {
      fetch: <T>(url: string, options?: BrowserHttpOptions) =>
        coreClient.requestHandoff<T>(url, options ?? {}),
    },
    (accessToken) => sessionManager.setAccessToken(accessToken),
    (response) => sessionManager.storeTokenResponse(response),
  );

  async function directResult(
    operation: () => Promise<AuthResult>,
    _method: "passkey" | "emailCode" | "social",
  ): Promise<AuthResponse<AuthSessionData>> {
    const generation = authGeneration;
    const response = await wrapWithAuthResponse(() =>
      runAuthentication(operation),
    );
    if (generation !== authGeneration || signOutTask)
      return failureFromParams({
        code: "invalid_state",
        error: "invalid_state",
        message: "Authentication was invalidated by sign-out",
      });
    const result = response.error
      ? response
      : authResultToResponse(response.data);
    return result;
  }

  // ==========================================================================
  // Passkey Namespace
  // ==========================================================================

  const passkey: PasskeyNamespace = {
    async login(options) {
      const operationContext = createOperationContext(options?.operationId);
      return directResult(
        () => passkeyImpl.login({ ...(options ?? {}), operationContext }),
        "passkey",
      );
    },

    async signUp(options) {
      const operationContext = createOperationContext(options?.operationId);
      return directResult(
        () => passkeyImpl.signUp({ ...options, operationContext }),
        "passkey",
      );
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
        () => runAuthentication(() => emailCodeImpl.send(email, options)),
        "AR002000",
      );
    },

    async verify(email, code, options) {
      const operationContext = createOperationContext(options?.operationId);
      return directResult(
        () =>
          emailCodeImpl.verify(email, code, {
            ...(options ?? {}),
            operationContext,
          }),
        "emailCode",
      );
    },

    getPendingVerification(email?: string) {
      return emailCodeImpl.getPendingVerification(email);
    },

    hasPendingVerification(email: string) {
      return emailCodeImpl.hasPendingVerification(email);
    },

    getRemainingTime(email: string) {
      return emailCodeImpl.getRemainingTime(email);
    },

    clearPendingVerification(email: string) {
      return emailCodeImpl.clearPendingVerification(email);
    },
  };

  // ==========================================================================
  // Social Namespace
  // ==========================================================================

  const social: SocialNamespace = {
    login: ((
      provider: SocialProvider,
      options?: SocialLoginCallOptions,
    ) => {
      if (options?.mode === "redirect") {
        const { mode: _mode, ...redirectOpts } = options;
        return wrapWithAuthResponse(async () => {
          await socialImpl.loginWithRedirect(provider, redirectOpts);
          return null;
        });
      }
      const { mode: _mode, operationId, ...popupOpts } = options ?? {};
      const operationContext = createOperationContext(operationId);
      return directResult(
        () =>
          socialImpl.loginWithPopup(provider, {
            ...popupOpts,
            operationContext,
          }),
        "social",
      );
    }) as SocialNamespace["login"],

    async loginWithPopup(provider, options) {
      const { operationId, ...popupOpts } = options ?? {};
      const operationContext = createOperationContext(operationId);
      return directResult(
        () =>
          socialImpl.loginWithPopup(provider, {
            ...popupOpts,
            operationContext,
          }),
        "social",
      );
    },

    async loginWithRedirect(
      provider: SocialProvider,
      options?: SocialLoginOptions,
    ) {
      await socialImpl.loginWithRedirect(provider, options);
    },

    async handleCallback(url?: string, options?: { operationId?: string }) {
      const operationContext = createOperationContext(options?.operationId);
      return directResult(
        () => socialImpl.handleCallback(url, operationContext),
        "social",
      );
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
      return wrapWithAuthResponse(async () => {
        const sessionData = await sessionManager.get();
        if (!sessionData) {
          return null;
        }
        const user = await sessionManager.getUser();
        if (!user) return null;
        return { session: sessionData, user };
      });
    },

    validate: () =>
      wrapWithAuthResponse(async () => {
        const current = await sessionManager.get();
        return !!current && Date.now() < new Date(current.expiresAt).getTime();
      }),
    getUser: () => wrapWithAuthResponse(() => sessionManager.getUser()),
    refresh: () =>
      wrapWithAuthResponse(async () => {
        if (
          !cookieSession &&
          (await coreClient.token.getTokens())?.refreshToken
        )
          await coreClient.token.refresh();
        const current = await sessionManager.refresh();
        if (!current) return null;
        return {
          session: current,
          user: (await sessionManager.getUser()) ?? undefined,
        };
      }),
    isAuthenticated: () =>
      wrapWithAuthResponse(() =>
        cookieSession
          ? sessionManager.isAuthenticated()
          : coreClient.isAuthenticated(),
      ),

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
      return wrapWithAuthResponse(async () => {
        if (webSdkProfile === "cookie") throw cookieProfileTokenExchangeError();
        await ensureBrowserDPoPPreflight(
          crypto,
          resolveBrowserPublicClientMode(config),
          useDPoPTokenRequests,
        );
        await dpopManager.initialize();
        const proof = await dpopManager.generateProof(
          "POST",
          `${config.issuer.replace(/\/$/, "")}/handoff/verify`,
        );
        const result = await handoffImpl.verifyToken(
          handoffToken,
          state,
          clientId,
          { ...options, dpopProof: proof },
        );
        if (result.token_type !== "DPoP")
          throw new AuthrimError(
            "token_binding_failed",
            "Handoff requires a DPoP token",
          );
        return result;
      });
    },

    async verifyAndSave(handoffToken: string, state: string, _options) {
      return wrapWithAuthResponse(async () => {
        const assertCurrent = captureAuthentication();
        if (webSdkProfile === "cookie") throw cookieProfileTokenExchangeError();
        if (!state || sessionStorage.getItem("authrim:handoff:state") !== state)
          throw new AuthrimError("state_mismatch", "Invalid handoff state");
        const pkce = await new PKCEHelper(crypto).generatePKCE();
        assertCurrent();
        const result = await sessionManager.exchangeHandoff(
          handoffToken,
          state,
          pkce.codeVerifier,
          pkce.codeChallenge,
        );
        assertCurrent();
        if (!result.session || !result.user)
          throw new AuthrimError(
            "invalid_response",
            "Missing handoff session or user",
          );
        for (const key of ["state", "nonce", "redirect_uri"])
          sessionStorage.removeItem(`authrim:handoff:${key}`);
        emitter.emit("auth:login", {
          session: result.session,
          user: result.user,
          method: "social",
          generation: authGeneration,
        });
        return {
          session: result.session,
          user: result.user,
          expiresAt: new Date(result.session.expiresAt),
        };
      });
    },
  };

  // ==========================================================================
  // Sign Out
  // ==========================================================================

  let cancelPendingOAuth: (reason?: string) => void = () => {};

  function signOut(options?: SignOutOptions): Promise<AuthResponse<null>> {
    if (signOutTask) return signOutTask;
    authGeneration++;
    passkeyImpl.cancelConditionalUI();
    cancelPendingOAuth("Authentication was invalidated by sign-out");
    const oauthInvalidated = coreClient.token.invalidatePending();
    const task = wrapWithAuthResponse<null>(async () => {
      // Invalidate credential work immediately; session writes already in flight are drained
      // by logout before the backend revokes the last Cookie/session.
      const invalidated = Promise.allSettled([
        oauthInvalidated,
        socialImpl.clearPending(),
        flowSession.clear(),
        emailCodeImpl.clearAllPending(),
      ]);
      try {
        await sessionManager.logout({ ...options, redirectUri: undefined });
      } finally {
        await invalidated;
        try {
          try {
            await flowSession.clear();
          } finally {
            await emailCodeImpl.clearAllPending();
          }
        } finally {
          try {
            await coreClient.token.clear();
          } finally {
            await coreClient.dpop?.clear();
            sessionManager.clearCache();
            emitter.emit("auth:logout", { redirectUri: options?.redirectUri });
          }
        }
      }
      if (options?.redirectUri) window.location.assign(options.redirectUri);
      return null;
    });
    signOutTask = task;
    void task.then(
      () => {
        signOutTask = null;
      },
      () => {
        signOutTask = null;
      },
    );
    return task;
  }
  function signOutApplicationGroup(
    options?: Omit<SignOutOptions, "logoutScope">,
  ): Promise<AuthResponse<null>> {
    return signOut({ ...options, logoutScope: "group" });
  }
  function signOutAll(
    options?: Omit<SignOutOptions, "logoutScope">,
  ): Promise<AuthResponse<null>> {
    return signOut({ ...options, logoutScope: "global" });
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

  const protectedHttp = {
    async fetch<T>(url: string, options: BrowserHttpOptions = {}) {
      if (!cookieSession) return coreClient.requestWithToken<T>(url, options);
      const endpoint = config.serverSession?.apiEndpoint;
      if (!endpoint)
        throw new AuthrimError(
          "configuration_error",
          "Configure serverSession.apiEndpoint for backend-proxied protected operations",
        );
      assertSameOrigin(endpoint);
      const base = config.issuer.replace(/\/$/, "");
      if (!url.startsWith(`${base}/`))
        throw new AuthrimError(
          "origin_not_allowed",
          "Invalid Authrim API target",
        );
      const headers = new Headers(options.headers);
      headers.delete("Authorization");
      headers.delete("DPoP");
      return sessionHttp.fetch<T>(
        `${endpoint.replace(/\/$/, "")}${url.slice(base.length)}`,
        { ...options, headers: Object.fromEntries(headers.entries()) },
      );
    },
  };
  const stepUpClient = new StepUpClient({
    issuer: config.issuer,
    http: protectedHttp,
  });
  const customerProfileClient = new CustomerProfileClient({
    issuer: config.issuer,
    http: protectedHttp,
  });
  const stepUp: StepUpNamespace = {
    start: (request, options) =>
      wrapWithAuthResponse(() => stepUpClient.start(request, options)),
    getAction: (id, options) =>
      wrapWithAuthResponse(() => stepUpClient.getAction(id, options)),
    complete: (id, request, options) =>
      wrapWithAuthResponse(() => stepUpClient.complete(id, request, options)),
    resend: (id, options) =>
      wrapWithAuthResponse(() => stepUpClient.resend(id, options)),
    cancel: (id, options) =>
      wrapWithAuthResponse(() => stepUpClient.cancel(id, options)),
  };
  const customerProfiles: CustomerProfilesNamespace = {
    getWithElevationGrant: (id, options) =>
      wrapWithAuthResponse(() =>
        customerProfileClient.getWithElevationGrant(id, options),
      ),
    updateDelegated: (id, input, options) =>
      wrapWithAuthResponse(() =>
        customerProfileClient.updateDelegated(id, input, options),
      ),
  };
  const deviceInventoryClient = new DeviceInventoryClient({
    issuer: config.issuer,
    http: protectedHttp,
  });
  const devices: DevicesNamespace = {
    list(options) {
      return wrapWithAuthResponse(async () =>
        deviceInventoryClient.list({
          ...(options ?? {}),
          accessToken: cookieSession
            ? undefined
            : await resolveDeviceInventoryAccessToken(
                coreClient,
                options?.accessToken,
              ),
        }),
      );
    },
    rename(deviceId, displayName, options) {
      return wrapWithAuthResponse(async () =>
        deviceInventoryClient.rename(deviceId, displayName, {
          ...(options ?? {}),
          accessToken: cookieSession
            ? undefined
            : await resolveDeviceInventoryAccessToken(
                coreClient,
                options?.accessToken,
              ),
        }),
      );
    },
    async unlink(deviceId, options) {
      return wrapWithAuthResponse(async () => {
        const result = await deviceInventoryClient.unlink(deviceId, {
          ...(options ?? {}),
          accessToken: cookieSession
            ? undefined
            : await resolveDeviceInventoryAccessToken(
                coreClient,
                options?.accessToken,
              ),
        });
        if (result.device_unlink_result.signed_out_required) {
          await coreClient.token.clear();
          await coreClient.dpop?.clear();
        }
        return result;
      });
    },
  };

  async function authFetch(
    input: RequestInfo | URL,
    init: AuthrimFetchOptions = {},
  ): Promise<Response> {
    const requestProfile = init.profile ?? webSdkProfile;
    if (requestProfile !== webSdkProfile)
      throw new AuthrimError(
        "configuration_error",
        "A request cannot change its session profile",
      );
    const requestUrl = toAbsoluteRequestUrl(input);
    if (requestProfile === "cookie") assertSameOrigin(requestUrl);
    else assertTrustedRequestOrigin(requestUrl, config);
    const { profile: _profile, accessToken, csrfToken, ...requestInit } = init;

    if (requestProfile === "cookie") {
      if (accessToken !== undefined) {
        throw new AuthrimError(
          "configuration_error",
          "Browser accessToken cannot be used with profile='cookie'",
        );
      }
      return globalThis.fetch(input, {
        ...requestInit,
        headers: withCookieProfileCsrfHeaders(
          requestInit.headers ??
            (input instanceof Request ? input.headers : undefined),
          requestInit.method ??
            (input instanceof Request ? input.method : "GET"),
          config.csrf,
          csrfToken,
        ),
        credentials: requestInit.credentials ?? "include",
        redirect: "error",
      });
    }

    const requestTokens = accessToken
      ? undefined
      : await coreClient.getRequestTokens(requestUrl);
    const token = accessToken ?? requestTokens?.accessToken;
    if (!token) {
      throw new AuthrimError(
        "no_tokens",
        "authrim.fetch() with profile='token' requires an authenticated session or explicit accessToken",
      );
    }

    const tokenSet = requestTokens;
    const response = await fetchWithDPoP(
      input,
      requestInit,
      token,
      dpopManager,
      accessToken ? "DPoP" : (tokenSet?.tokenType ?? "DPoP"),
    );
    const method =
      requestInit.method ?? (input instanceof Request ? input.method : "GET");
    if (
      response.status !== 401 ||
      accessToken ||
      !isReplayAllowed(method, requestInit.headers, input, requestInit.body)
    ) {
      return response;
    }

    if (!(await coreClient.token.getTokens())?.refreshToken) return response;
    const oauthError = await readOAuthErrorResponse(response);
    if (oauthError?.error === "use_dpop_nonce") return response;
    await sessionManager.refreshAccessToken();
    const refreshedAccessToken = (await coreClient.getRequestTokens(requestUrl))
      .accessToken;
    if (!refreshedAccessToken) {
      return response;
    }

    return fetchWithDPoP(input, requestInit, refreshedAccessToken, dpopManager);
  }

  // ==========================================================================
  // Base Client
  // ==========================================================================

  const {
    namespace: oauthNamespace,
    cancelPending: cancelOAuthInteractions,
  } = await createOAuthNamespace(
    config,
    emitter,
    coreClient,
    crypto,
    captureAuthentication,
    (explicitId) => createOperationContext(explicitId).operationId,
  );
  cancelPendingOAuth = cancelOAuthInteractions;

  function destroy(): void {
    if (destroyed) return;
    destroyed = true;
    authGeneration++;
    sessionManager.clearCache();
    void coreClient.token.invalidatePending();
    passkeyImpl.cancelConditionalUI();
    cancelPendingOAuth("Authentication cancelled on client disposal");
    socialImpl.destroy();
    emailCodeImpl.destroy();
  }
  const checkEndpoint = config.serverSession?.checkEndpoint ?? "/authrim/check";
  const cookieCheck = new AuthorizationClient(
    {
      fetch: <T>(url: string, options?: import("@authrim/core").HttpOptions) =>
        sessionHttp.fetch<T>(url, options),
    },
    checkEndpoint,
  );
  const authorization: AuthrimBase["authorization"] = {
    get: () =>
      wrapWithAuthResponse(async () => {
        if (!cookieSession) return coreClient.authorization.get();
        const response = await sessionHttp.fetch<Record<string, unknown>>(
          cookieSession.sessionEndpoint,
          { method: "GET" },
        );
        assertNoBrowserTokenMaterial(response.data, "Cookie session");
        if (response.status === 401) return null;
        if (!response.ok)
          throw new AuthrimError(
            "session_check_failed",
            "Unable to load authorization",
          );
        const user = response.data.user;
        return user && typeof user === "object"
          ? normalizeAuthorizationClaims(
              user as Record<string, unknown>,
              "session",
            )
          : null;
      }),
    check: (permission) =>
      wrapWithAuthResponse(() =>
        cookieSession
          ? cookieCheck.check(permission)
          : coreClient.authorization.check(permission),
      ),
    checkBatch: (permissions, options) =>
      wrapWithAuthResponse(() =>
        cookieSession
          ? cookieCheck.checkBatch(permissions, options)
          : coreClient.authorization.checkBatch(permissions, options),
      ),
  };
  const signIn = ((options?: SignInOptions) => {
    if (options?.mode === "popup") {
      const { mode: _mode, ...popupOptions } = options;
      return oauthNamespace.popup.login(popupOptions);
    }
    const { mode: _mode, ...redirectOptions } = options ?? {};
    return wrapWithAuthResponse(async () => {
      const assertCurrent = captureAuthentication();
      if (cookieSession) {
        const url = new URL(
          config.serverSession?.loginEndpoint ?? "/authrim/login",
          window.location.href,
        );
        assertSameOrigin(url.href);
        if (
          redirectOptions.state !== undefined ||
          redirectOptions.nonce !== undefined
        )
          throw new AuthrimError(
            "configuration_error",
            "State and nonce are managed by the SDK/backend",
          );
        url.searchParams.set("security", config.security ?? "standard");
        const values = {
          redirect_uri: redirectOptions.redirectUri ?? config.redirectUri,
          scope: (redirectOptions.scopes ?? config.scopes)?.join(" "),
          audience: redirectOptions.audience ?? config.audience,
          prompt: redirectOptions.prompt,
          login_hint: redirectOptions.loginHint,
          max_age: redirectOptions.maxAge,
          acr_values: redirectOptions.acrValues,
        };
        for (const [key, value] of Object.entries(values))
          if (value !== undefined) url.searchParams.set(key, String(value));
        const resources = redirectOptions.resource ?? config.resource;
        if (resources !== undefined) {
          url.searchParams.delete("resource");
          for (const resource of [resources].flat())
            url.searchParams.append("resource", resource);
        }
        window.location.assign(url.href);
        return null;
      }
      await ensureBrowserDPoPPreflight(
        crypto,
        resolveBrowserPublicClientMode(config),
        useDPoPTokenRequests,
      );
      const result = await oauthNamespace.buildAuthorizationUrl(redirectOptions);
      assertCurrent();
      window.location.assign(result.url);
      return null;
    });
  }) as SignInFunction;

  const baseClient: AuthrimBase = {
    flow,
    authorization,
    handleCallback: (url = window.location.href, options) =>
      oauthNamespace.handleCallback(url, options),
    passkey,
    emailCode,
    social,
    session,
    handoff,
    stepUp,
    customerProfiles,
    devices,
    fetch: authFetch,
    signIn,
    signOut,
    signOutApplicationGroup,
    signOutAll,
    on,
    profile: webSdkProfile,
    getAuthGeneration: () => authGeneration,
    destroy,
    setDiagnosticLogger(logger: IDiagnosticLogger | null) {
      coreClient.setDiagnosticLogger(logger);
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

  return { ...baseClient, oauth: oauthNamespace } as Authrim<T>;
}

async function resolveDeviceInventoryAccessToken(
  coreClient: AuthrimClient,
  explicitAccessToken?: string,
): Promise<string> {
  const token =
    explicitAccessToken ?? (await coreClient.token.getAccessToken());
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
  dpopManager: Pick<
    DPoPManager,
    | "initialize"
    | "calculateAccessTokenHash"
    | "generateProof"
    | "handleNonceResponse"
  >,
  tokenType: "Bearer" | "DPoP" = "DPoP",
): Promise<Response> {
  if (tokenType === "DPoP") await dpopManager.initialize();
  const originalRequest = input instanceof Request ? input.clone() : undefined;
  const method = init.method ?? originalRequest?.method ?? "GET";

  const send = async (nonce?: string) => {
    const uri = toAbsoluteRequestUrl(input);
    const proof =
      tokenType === "DPoP"
        ? await dpopManager.generateProof(method, uri, {
            accessTokenHash:
              await dpopManager.calculateAccessTokenHash(accessToken),
            nonce,
          })
        : undefined;
    const headers = new Headers(
      init.headers ?? (input instanceof Request ? input.headers : undefined),
    );
    headers.set("Authorization", `${tokenType} ${accessToken}`);
    if (tokenType === "DPoP") headers.set("DPoP", proof!);
    else headers.delete("DPoP");

    return globalThis.fetch(originalRequest ? originalRequest.clone() : input, {
      ...init,
      method,
      headers,
      redirect: "error",
    });
  };

  const response = await send();
  const nonce = getDPoPNonce(response);
  if (nonce && tokenType === "DPoP")
    dpopManager.handleNonceResponse(nonce, toAbsoluteRequestUrl(input));
  const error =
    response.status === 401 ? await readOAuthErrorResponse(response) : null;
  if (
    response.status === 401 &&
    tokenType === "DPoP" &&
    (error?.error === "use_dpop_nonce" ||
      response.headers.get("WWW-Authenticate")?.includes("use_dpop_nonce")) &&
    nonce &&
    isReplayAllowed(method, init.headers, input, init.body)
  ) {
    dpopManager.handleNonceResponse(nonce, toAbsoluteRequestUrl(input));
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
  body?: BodyInit | null,
): boolean {
  if (typeof ReadableStream !== "undefined" && body instanceof ReadableStream)
    return false;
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
  _emitter: AuthEventEmitter,
  coreClient: AuthrimClient,
  crypto: BrowserCryptoProvider,
  captureAuthentication: () => () => void,
  allocateOperationId: (explicit?: string) => string,
): Promise<{
  namespace: OAuthNamespace;
  cancelPending: (reason?: string) => void;
}> {
  const resolvedProfile = resolveWebSdkProfile(config);
  const browserPublicClientMode = resolveBrowserPublicClientMode(config);
  const useDPoPTokenRequests = shouldUseDPoPTokenRequests(config);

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

  const silentAuth = new IframeSilentAuth(coreClient, captureAuthentication);
  const popupAuth = new PopupAuth(coreClient, captureAuthentication);

  const cancelPending = (reason?: string) => {
    popupAuth.cancelPending(reason);
    silentAuth.cancelPending(reason);
  };

  const namespace: OAuthNamespace = {
    async buildAuthorizationUrl(options = {}) {
      const assertCurrent = captureAuthentication();
      if (options.state !== undefined || options.nonce !== undefined)
        throw new AuthrimError(
          "configuration_error",
          "State and nonce are managed by the SDK",
        );
      const result = await coreClient.buildAuthorizationUrl({
        redirectUri: options.redirectUri,
        scope: options.scopes?.join(" "),
        resource: options.resource,
        audience: options.audience,
        prompt: options.prompt,
        loginHint: options.loginHint,
        maxAge: options.maxAge,
        acrValues: options.acrValues,
        exposeState: true,
      });

      assertCurrent();
      return {
        url: result.url,
        state: result.state,
        nonce: result.nonce,
      };
    },

    async handleCallback(url: string, options?: { operationId?: string }) {
      const opId = allocateOperationId(options?.operationId);
      try {
        const assertCurrent = captureAuthentication();
        if (resolvedProfile === "cookie") {
          const endpoint = config.serverSession?.callbackEndpoint;
          if (!endpoint)
            throw new AuthrimError(
              "configuration_error",
              "Configure the backend callback endpoint for cookie OAuth",
            );
          const target = new URL(endpoint, window.location.href);
          assertSameOrigin(target.href);
          const callback = new URL(url);
          target.search = callback.search;
          window.location.assign(target.href);
          throw new AuthrimError(
            "interaction_required",
            "Completing OAuth on the backend",
          );
        }
        await ensureBrowserDPoPPreflight(
          crypto,
          browserPublicClientMode,
          useDPoPTokenRequests,
        );
        assertCurrent();
        const tokens = await coreClient.handleCallback(url, undefined, {
          operationId: opId,
        });
        assertCurrent();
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
              cause: result.error,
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
        const opId = allocateOperationId(options?.operationId);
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
            redirectUri: options?.redirectUri ?? config.redirectUri,
            scope: options?.scopes?.join(" "),
            width: options?.popupFeatures?.width,
            height: options?.popupFeatures?.height,
            operationId: opId,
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
      const assertCurrent = captureAuthentication();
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
      assertCurrent();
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
      const assertCurrent = captureAuthentication();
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
          assertCurrent();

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
          assertCurrent();
          await coreClient.handleCallback(window.location.href);
          assertCurrent();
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

  return { namespace, cancelPending };
}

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

export function resolveWebSdkProfile(
  config: Pick<AuthrimConfig, "profile" | "browserPublicClientMode"> = {},
): ResolvedWebSdkProfile {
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
  if (resolveWebSdkProfile(config) === "cookie") return false;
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

function assertSameOrigin(url: string): void {
  if (new URL(url, window.location.href).origin !== window.location.origin)
    throw new AuthrimError(
      "origin_not_allowed",
      "Cookie session endpoints must be same-origin",
    );
}
function assertTrustedRequestOrigin(url: string, config: AuthrimConfig): void {
  const resources = config.resource ? [config.resource].flat() : [];
  const origins = [
    config.issuer,
    ...resources,
    ...(config.allowedOrigins ?? []),
  ].flatMap((value) => {
    try {
      const parsed = new URL(value);
      return ["http:", "https:"].includes(parsed.protocol)
        ? [parsed.origin]
        : [];
    } catch {
      return [];
    }
  });
  if (!origins.includes(new URL(url).origin))
    throw new AuthrimError(
      "origin_not_allowed",
      "Configure resource or allowedOrigins before sending credentials",
    );
}
