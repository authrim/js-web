import {
  directAuthResponseError,
  requireDirectAuthArtifactResponse,
} from "./protocol.js";
import { normalizeSessionResponse } from "./normalize-session.js";
/**
 * Session Management for Direct Auth
 *
 * Token-based authentication for cross-domain compatibility.
 * Stores access_token in memory and uses Authorization header.
 *
 * This approach works across:
 * - Chrome (with third-party cookie deprecation)
 * - Safari (with ITP)
 * - Firefox (with Enhanced Tracking Protection)
 */

import {
  AuthrimError,
  decodeJwt,
  type IDiagnosticLogger,
  type SessionAuth,
  type Session,
  type DirectAuthLogoutOptions,
  type User,
  type AuthrimClient,
  type FlowAuthenticationContext,
  assertNoBrowserTokenMaterial,
  tokenResponseToTokenSet,
} from "@authrim/core";
import type { BrowserHttpClient } from "../providers/http.js";
import type {
  DirectAuthTokenRequestPhase1,
  DirectAuthTokenResponsePhase1,
  TokenOrSessionResult,
  DirectAuthExchangeRecovery,
} from "./protocol.js";

/**
 * Direct Auth API endpoints
 */
const ENDPOINTS = {
  TOKEN: "/token",
  SESSION: "/api/v1/auth/direct/session",
  LOGOUT: "/api/v1/auth/direct/logout",
};

/**
 * Storage key prefix for session tokens
 */
const STORAGE_KEY_PREFIX = "authrim_session";

/**
 * Session manager options
 */
export interface SessionManagerOptions {
  /** Authrim IdP URL */
  issuer: string;
  /** OAuth client ID */
  clientId: string;
  /** Optional tenant identifier for storage key isolation */
  tenantId?: string;
  /** HTTP client */
  http: Pick<BrowserHttpClient, "fetch">;
  coreClient?: AuthrimClient;
  scopes?: string[];
  cookieSession?: {
    exchangeEndpoint: string;
    sessionEndpoint: string;
    logoutEndpoint: string;
  };
  /**
   * Access token storage policy.
   *
   * Default is memory-only. sessionStorage is explicit opt-in for custom
   * browser clients that accept reload persistence.
   */
  tokenStorage?: "memory" | "sessionStorage";
  directSessionDPoP?: () => Promise<string>;
  /** Optional DPoP proof provider for token endpoint requests. */
  tokenRequestDPoP?: {
    required: boolean;
    generateProof(nonce?: string): Promise<string>;
    handleNonce?(nonce: string): void;
  };
}

/**
 * Generate storage key for the current issuer/client
 */
function getStorageKey(
  issuer: string,
  clientId: string,
  tenantId?: string,
): string {
  // Create a unique key based on issuer, clientId, and optional tenantId
  const key = tenantId
    ? `${issuer}:${clientId}:${tenantId}`
    : `${issuer}:${clientId}`;
  // Simple hash to make the key shorter and URL-safe
  let hash = 0;
  for (let i = 0; i < key.length; i++) {
    const char = key.charCodeAt(i);
    hash = (hash << 5) - hash + char;
    hash = hash & hash; // Convert to 32bit integer
  }
  return `${STORAGE_KEY_PREFIX}_${Math.abs(hash).toString(36)}`;
}

/**
 * Session authentication implementation
 *
 * Uses token-based authentication with memory-only access token storage by
 * default. sessionStorage reload persistence is available only as explicit
 * opt-in for custom browser clients.
 */
export class SessionAuthImpl implements SessionAuth {
  private readonly issuer: string;
  private readonly clientId: string;
  private readonly http: Pick<BrowserHttpClient, "fetch">;
  private readonly coreClient?: AuthrimClient;
  private readonly scopes?: string[];
  private readonly cookieSession?: SessionManagerOptions["cookieSession"];
  private readonly storageKey: string;
  private readonly tokenStorage: "memory" | "sessionStorage";
  private readonly directSessionDPoP?: () => Promise<string>;
  private readonly tokenRequestDPoP?: SessionManagerOptions["tokenRequestDPoP"];
  private diagnosticLogger: IDiagnosticLogger | null = null;
  private memoryToken: string | null = null;
  private memoryRefreshToken: string | null = null;

  private generation = 0;
  private cacheSeq = 0;
  private logoutPromise: Promise<void> | null = null;
  private readonly exchanges = new Set<Promise<unknown>>();

  private assertCurrent(generation: number): void {
    if (generation !== this.generation || this.logoutPromise)
      throw new AuthrimError(
        "invalid_state",
        "Authentication was invalidated by sign-out",
      );
  }

  private clearCacheFields(): void {
    this.cachedSession = null;
    this.cachedUser = null;
    this.sessionCacheExpiry = 0;
  }

  // Cached session
  private cachedSession: Session | null = null;
  private cachedUser: User | null = null;
  private sessionCacheExpiry: number = 0;
  private readonly SESSION_CACHE_TTL = 60000; // 1 minute

  constructor(options: SessionManagerOptions) {
    this.issuer = options.issuer;
    this.clientId = options.clientId;
    this.http = options.http;
    this.coreClient = options.coreClient;
    this.scopes = options.scopes;
    this.cookieSession = options.cookieSession;
    this.storageKey = getStorageKey(
      options.issuer,
      options.clientId,
      options.tenantId,
    );
    this.tokenStorage = options.tokenStorage ?? "memory";
    this.directSessionDPoP = options.directSessionDPoP;
    this.tokenRequestDPoP = options.tokenRequestDPoP;
  }

  /**
   * Set diagnostic logger (optional)
   */
  setDiagnosticLogger(logger: IDiagnosticLogger | null): void {
    this.diagnosticLogger = logger;
  }

  /**
   * Get stored access token according to the configured token storage policy.
   */
  private getStoredToken(): string | null {
    if (this.memoryToken) {
      return this.memoryToken;
    }
    if (this.tokenStorage !== "sessionStorage") {
      return null;
    }
    try {
      return sessionStorage.getItem(this.storageKey);
    } catch {
      return null;
    }
  }

  private get refreshStorageKey(): string {
    return `${this.storageKey}:refresh`;
  }

  /**
   * Store access token according to the configured token storage policy.
   */
  private storeToken(token: string): void {
    this.memoryToken = token;
    if (this.tokenStorage === "sessionStorage") {
      try {
        sessionStorage.setItem(this.storageKey, token);
      } catch {
        // Keep the in-memory token even when sessionStorage is unavailable.
      }
    }
  }

  private getStoredRefreshToken(): string | null {
    if (this.memoryRefreshToken) {
      return this.memoryRefreshToken;
    }
    if (this.tokenStorage !== "sessionStorage") {
      return null;
    }
    try {
      return sessionStorage.getItem(this.refreshStorageKey);
    } catch {
      return null;
    }
  }

  private storeRefreshToken(token: string): void {
    this.memoryRefreshToken = token;
    if (this.tokenStorage === "sessionStorage") {
      try {
        sessionStorage.setItem(this.refreshStorageKey, token);
      } catch {
        // Keep the in-memory refresh token even when sessionStorage is unavailable.
      }
    }
  }

  async storeTokenResponse(
    tokenResponse: DirectAuthTokenResponsePhase1,
    context?: { generation: number; sharedGeneration: string | null },
  ): Promise<void> {
    if (this.cookieSession)
      throw new AuthrimError(
        "configuration_error",
        "Cookie sessions cannot contain browser tokens",
      );
    if (this.coreClient) {
      await this.coreClient.token.setTokens(
        tokenResponseToTokenSet(tokenResponse),
        context,
      );
      return;
    }
    if (tokenResponse.access_token) {
      this.storeToken(tokenResponse.access_token);
    }
    if (tokenResponse.refresh_token) {
      this.storeRefreshToken(tokenResponse.refresh_token);
    }
  }

  /**
   * Accept a token from an adjacent auth flow such as handoff.
   *
   * @internal
   */
  async setAccessToken(token: string): Promise<void> {
    await this.storeTokenResponse({
      access_token: token,
      token_type: "DPoP",
      expires_in: 0,
    });
  }

  /**
   * Remove stored token.
   */
  private removeStoredToken(): void {
    this.memoryToken = null;
    this.memoryRefreshToken = null;
    if (this.tokenStorage === "sessionStorage") {
      try {
        sessionStorage.removeItem(this.storageKey);
        sessionStorage.removeItem(this.refreshStorageKey);
      } catch {
        // sessionStorage may be unavailable.
      }
    }
  }

  /**
   * Get current session
   *
   * Uses Authorization header with stored token for cross-domain compatibility.
   */
  async get(): Promise<Session | null> {
    if (this.logoutPromise) return null;
    const generation = this.generation;
    // Check cache
    if (this.cachedSession && Date.now() < this.sessionCacheExpiry) {
      return this.cachedSession;
    }

    const readSeq = ++this.cacheSeq;

    if (this.cookieSession) {
      const response = await this.http.fetch<{
        session?: Session;
        user?: User;
      }>(this.cookieSession.sessionEndpoint, {
        method: "GET",
        credentials: "same-origin",
      });
      this.assertCurrent(generation);
      assertNoBrowserTokenMaterial(response.data, "Cookie session");
      if (this.cacheSeq !== readSeq) {
        return this.cachedSession;
      }
      if (response.status === 401) {
        this.clearCacheFields();
        return null;
      }
      if (!response.ok)
        throw new AuthrimError(
          "session_check_failed",
          "Session request failed",
          { details: { status: response.status } },
        );
      const normalized = normalizeSessionResponse(response.data);
      this.cachedSession = normalized.session;
      this.cachedUser = normalized.user;
      this.sessionCacheExpiry = Date.now() + this.SESSION_CACHE_TTL;
      return this.cachedSession;
    }
    if (this.coreClient) {
      const coreClient = this.coreClient;
      const tokens = await coreClient.token.getTokens();
      if (!tokens) {
        if (this.cacheSeq === readSeq) {
          this.clearCacheFields();
        }
        return this.cacheSeq === readSeq ? null : this.cachedSession;
      }
      const user = await this.coreClient.getUser().catch(async (error) => {
        this.assertCurrent(generation);
        if (
          error instanceof AuthrimError &&
          (error.details?.status === 401 || error.details?.httpStatus === 401)
        ) {
          if (!(await coreClient.token.clearIfCurrent(tokens.accessToken)))
            throw new AuthrimError(
              "invalid_state",
              "UserInfo belongs to an earlier authentication",
            );
          if (this.cacheSeq === readSeq) {
            this.clearCacheFields();
          }
          return null;
        }
        throw error;
      });
      if (!user) return this.cacheSeq === readSeq ? null : this.cachedSession;
      this.assertCurrent(generation);
      const current = await this.coreClient.token.getTokens();
      this.assertCurrent(generation);
      if (!current || typeof user.sub !== "string" || !user.sub)
        throw new AuthrimError(
          "invalid_response",
          "Missing authenticated UserInfo subject",
        );
      let claims: Record<string, unknown> = {};
      try {
        claims = decodeJwt(current.accessToken).payload;
      } catch {
        /* Opaque OAuth tokens have no local claims. */
      }
      if (typeof claims.sub === "string" && claims.sub !== user.sub)
        throw new AuthrimError(
          "invalid_response",
          "UserInfo belongs to a different token subject",
        );
      if (this.cacheSeq !== readSeq) {
        return this.cachedSession;
      }
      this.cachedUser = {
        ...user,
        id: user.sub,
        emailVerified: user.email_verified,
      };
      this.cachedSession = {
        userId: user.sub,
        createdAt: new Date(
          typeof claims.iat === "number" ? claims.iat * 1000 : Date.now(),
        ).toISOString(),
        expiresAt: new Date(current.expiresAt * 1000).toISOString(),
      };
      this.sessionCacheExpiry = Math.min(
        Date.now() + this.SESSION_CACHE_TTL,
        current.expiresAt * 1000,
      );
      return this.cachedSession;
    }
    // Get stored token
    const token = this.getStoredToken();
    if (!token) {
      if (this.cacheSeq === readSeq) {
        this.clearCacheFields();
      }
      return null;
    }

    try {
      const response = await this.http.fetch<{
        session: Session;
        user: User;
      }>(`${this.issuer}${ENDPOINTS.SESSION}`, {
        method: "GET",
        headers: {
          Authorization: `Bearer ${token}`,
        },
      });

      this.assertCurrent(generation);
      if (this.cacheSeq !== readSeq) {
        return this.cachedSession;
      }
      if (!response.ok || !response.data?.session) {
        // Token might be invalid or expired
        if (response.status === 401) {
          this.removeStoredToken();
          this.clearCacheFields();
          return null;
        }
        throw new AuthrimError(
          "session_check_failed",
          "Session request failed",
          { details: { status: response.status } },
        );
      }

      const normalized = normalizeSessionResponse(response.data);
      this.cachedSession = normalized.session;
      this.cachedUser = normalized.user;
      this.sessionCacheExpiry = Date.now() + this.SESSION_CACHE_TTL;
      return this.cachedSession;
    } catch {
      if (this.cacheSeq === readSeq) {
        this.clearCacheFields();
      }
      return this.cacheSeq === readSeq ? null : this.cachedSession;
    }
  }

  /**
   * Get current user
   */
  async getUser(): Promise<User | null> {
    // Check cache
    if (this.cachedUser && Date.now() < this.sessionCacheExpiry) {
      return this.cachedUser;
    }

    // Fetch session (which also caches user)
    await this.get();
    return this.cachedUser;
  }

  /**
   * Validate session
   */
  async validate(): Promise<boolean> {
    try {
      const session = await this.get();
      if (!session) return false;

      // Check if session is expired
      const expiresAt = new Date(session.expiresAt).getTime();
      return Date.now() < expiresAt;
    } catch {
      return false;
    }
  }

  /**
   * Logout
   *
   * Clears stored token and notifies server.
   */
  async logout(options?: DirectAuthLogoutOptions): Promise<void> {
    if (this.logoutPromise) return this.logoutPromise;
    this.generation++;
    const task = this.logoutAfterExchanges(options);
    this.logoutPromise = task;
    this.clearCache();
    try {
      await task;
    } finally {
      this.removeStoredToken();
      this.clearCache();
      this.logoutPromise = null;
    }
  }

  private async logoutAfterExchanges(
    options?: DirectAuthLogoutOptions,
  ): Promise<void> {
    // A delayed Cookie response must land before logout revokes its session and clears it.
    await Promise.allSettled([...this.exchanges]);
    if (this.cookieSession) {
      const response = await this.http.fetch(
        this.cookieSession.logoutEndpoint,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          credentials: "same-origin",
          body: JSON.stringify({
            revoke_tokens: options?.revokeTokens,
            logout_scope: options?.logoutScope,
          }),
        },
      );
      if (!response.ok)
        throw new AuthrimError("session_check_failed", "Cookie logout failed", {
          details: { status: response.status },
        });
      this.clearCache();
      return;
    }
    const token = this.coreClient
      ? (await this.coreClient.token.getTokens())?.accessToken
      : this.getStoredToken();

    // Notify server if we have a token
    if (token) {
      try {
        const requestBody: {
          client_id: string;
          revoke_tokens?: boolean;
          logout_scope?: DirectAuthLogoutOptions["logoutScope"];
        } = {
          client_id: this.clientId,
        };

        if (options?.revokeTokens !== undefined) {
          requestBody.revoke_tokens = options.revokeTokens;
        }
        if (options?.logoutScope) {
          requestBody.logout_scope = options.logoutScope;
        }

        await this.http.fetch(`${this.issuer}${ENDPOINTS.LOGOUT}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${token}`,
          },
          body: JSON.stringify(requestBody),
        });
      } catch {
        // Logout should still clear client-side state when server notification fails.
      }
    }

    // Clear stored token
    await this.coreClient?.token.clear();
    this.removeStoredToken();

    // Clear cache
    this.clearCache();

    // Redirect if specified
    if (options?.redirectUri) {
      window.location.href = options.redirectUri;
    }
  }

  /**
   * Exchange Direct Auth artifact for canonical OAuth/OIDC tokens.
   *
   * This is used internally by auth methods after successful authentication.
   * Stores access_token in memory for subsequent requests.
   */
  exchangeToken(
    directAuthArtifact: string,
    codeVerifier: string,
    requestRefreshToken?: boolean,
    providerId?: string,
    flowContext?: FlowAuthenticationContext,
    recovery?: DirectAuthExchangeRecovery,
  ): Promise<TokenOrSessionResult> {
    try {
      this.assertCurrent(this.generation);
    } catch (error) {
      return Promise.reject(error);
    }
    const task = this.exchangeTokenForGeneration(
      this.generation,
      directAuthArtifact,
      codeVerifier,
      requestRefreshToken,
      providerId,
      flowContext,
      recovery,
    );
    this.exchanges.add(task);
    void task.then(
      () => this.exchanges.delete(task),
      () => this.exchanges.delete(task),
    );
    return task;
  }

  /** Both handoff modes use the same cookie/token storage and logout ordering. */
  exchangeHandoff(
    handoffToken: string,
    state: string,
    codeVerifier: string,
    codeChallenge: string,
    flowContext?: FlowAuthenticationContext,
    authenticateFlow?: (
      artifact: string,
      providerId: string,
    ) => Promise<TokenOrSessionResult>,
  ): Promise<TokenOrSessionResult> {
    const generation = this.generation;
    const assertCurrent = () => this.assertCurrent(generation);
    try {
      assertCurrent();
    } catch (error) {
      return Promise.reject(error);
    }
    const task = (async () => {
      const cookieHandoff = this.cookieSession && !authenticateFlow;
      const authentication = this.cookieSession
        ? undefined
        : await this.coreClient?.token.captureAuthentication();
      assertCurrent();
      const endpoint = cookieHandoff
        ? this.cookieSession!.exchangeEndpoint
        : `${this.issuer}/handoff/verify`;
      const response = await this.http.fetch<Record<string, unknown>>(
        endpoint,
        {
          method: "POST",
          credentials: cookieHandoff ? "same-origin" : undefined,
          headers: {
            "Content-Type": "application/json",
            ...(flowContext
              ? { "X-Authrim-Interaction-Id": flowContext.interactionId }
              : {}),
          },
          body: JSON.stringify({
            handoff_token: handoffToken,
            state,
            client_id: this.clientId,
            ...(!cookieHandoff
              ? {
                  response_mode: "direct_auth",
                  code_challenge: codeChallenge,
                  code_challenge_method: "S256",
                }
              : {}),
          }),
        },
      );
      assertCurrent();
      if (!response.ok)
        throw directAuthResponseError(response, "Handoff exchange failed");
      if (cookieHandoff) {
        assertNoBrowserTokenMaterial(response.data, "Cookie handoff");
        const result = await this.http.fetch<Record<string, unknown>>(
          this.cookieSession.sessionEndpoint,
          { method: "GET", credentials: "same-origin" },
        );
        assertCurrent();
        assertNoBrowserTokenMaterial(result.data, "Cookie handoff session");
        if (!result.ok)
          throw directAuthResponseError(
            result,
            "Handoff session is unavailable",
          );
        const normalized = normalizeSessionResponse(result.data);
        if (
          !normalized.session ||
          !normalized.user ||
          normalized.session.data?.client_id !== this.clientId ||
          (flowContext &&
            normalized.session.data?.runtime_interaction_id !==
              flowContext.interactionId)
        )
          throw new AuthrimError(
            "invalid_response",
            "Handoff session does not match this Flow",
          );
        this.cacheSeq += 1;
        this.cachedSession = normalized.session;
        this.cachedUser = normalized.user;
        this.sessionCacheExpiry = Date.now() + this.SESSION_CACHE_TTL;
        return { session: normalized.session, user: normalized.user };
      }
      const artifact = requireDirectAuthArtifactResponse(response.data);
      const providerId = response.data.provider_id;
      if (typeof providerId !== "string" || !providerId)
        throw new AuthrimError(
          "invalid_response",
          "Missing handoff provider binding",
        );
      if (authenticateFlow) {
        const current = await this.coreClient?.token.captureAuthentication();
        if (
          authentication &&
          (current?.generation !== authentication.generation ||
            current?.sharedGeneration !== authentication.sharedGeneration)
        )
          throw new AuthrimError(
            "invalid_state",
            "Handoff authentication was invalidated by sign-out",
          );
        return authenticateFlow(artifact.direct_auth_artifact, providerId);
      }
      const result = await this.exchangeTokenForGeneration(
        generation,
        artifact.direct_auth_artifact,
        codeVerifier,
        false,
        providerId,
        flowContext,
        undefined,
        authentication,
      );
      assertCurrent();
      this.clearCache();
      const session = await this.get();
      const user = await this.getUser();
      assertCurrent();
      if (!session || !user)
        throw new AuthrimError("invalid_response", "Missing handoff identity");
      return { ...result, session, user };
    })();
    this.exchanges.add(task);
    void task.then(
      () => this.exchanges.delete(task),
      () => this.exchanges.delete(task),
    );
    return task;
  }

  private async exchangeTokenForGeneration(
    generation: number,
    directAuthArtifact: string,
    codeVerifier: string,
    requestRefreshToken?: boolean,
    providerId?: string,
    flowContext?: FlowAuthenticationContext,
    recovery?: DirectAuthExchangeRecovery,
    authentication?: { generation: number; sharedGeneration: string | null },
  ): Promise<TokenOrSessionResult> {
    if (this.cookieSession) {
      if (recovery) {
        const existing = await this.http.fetch<Record<string, unknown>>(
          this.cookieSession.sessionEndpoint,
          {
            method: "GET",
            credentials: "same-origin",
          },
        );
        this.assertCurrent(generation);
        assertNoBrowserTokenMaterial(existing.data, "Cookie exchange recovery");
        if (existing.ok) {
          const normalized = normalizeSessionResponse(existing.data);
          const data = normalized.session?.data;
          if (
            normalized.session &&
            normalized.user &&
            Date.parse(normalized.session.expiresAt) > Date.now() &&
            data?.direct_auth_transaction_id === recovery.transactionId &&
            data?.client_id === this.clientId &&
            (!flowContext ||
              data.runtime_interaction_id === flowContext.interactionId)
          ) {
            this.cacheSeq += 1;
            this.cachedSession = normalized.session;
            this.cachedUser = normalized.user;
            this.sessionCacheExpiry = Date.now() + this.SESSION_CACHE_TTL;
            return { session: normalized.session, user: normalized.user };
          }
        } else if (existing.status !== 401) {
          throw new AuthrimError(
            "session_check_failed",
            "Unable to recover cookie exchange",
            { details: { httpStatus: existing.status } },
          );
        }
      }
      if (recovery?.recoveryOnly)
        throw new AuthrimError(
          "invalid_grant",
          "No matching cookie session is available; request a new code",
        );
      const response = await this.http.fetch<{ session: Session; user: User }>(
        this.cookieSession.exchangeEndpoint,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(flowContext && this.directSessionDPoP
              ? { DPoP: await this.directSessionDPoP() }
              : {}),
            ...(flowContext && {
              "X-Authrim-Interaction-Id": flowContext.interactionId,
            }),
          },
          credentials: "same-origin",
          body: JSON.stringify({
            direct_auth_artifact: directAuthArtifact,
            code_verifier: codeVerifier,
            provider_id: providerId,
            ...(flowContext && {
              authorization_challenge_id: flowContext.authorizationChallengeId,
              defer_authorization_continuation: true,
            }),
          }),
        },
      );
      this.assertCurrent(generation);
      assertNoBrowserTokenMaterial(response.data, "Cookie exchange");
      if (!response.ok) {
        const error = response.data as unknown as {
          error?: string;
          error_description?: string;
          error_code?: string;
        };
        throw AuthrimError.fromOAuthError({
          error: error?.error ?? "token_error",
          error_description:
            error?.error_description ?? "Failed to establish cookie session",
          httpStatus: response.status,
          publicCode: error?.error_code,
        });
      }
      const normalized = normalizeSessionResponse(response.data);
      if (!normalized.session || !normalized.user)
        throw new AuthrimError(
          "invalid_response",
          "Missing cookie session or user",
        );
      this.cacheSeq += 1;
      this.cachedSession = normalized.session;
      this.cachedUser = normalized.user;
      this.sessionCacheExpiry = Date.now() + this.SESSION_CACHE_TTL;
      return { session: normalized.session, user: normalized.user };
    }
    if (recovery?.recoveryOnly)
      throw new AuthrimError(
        "invalid_grant",
        "The artifact expired; request a new code",
      );
    authentication ??= await this.coreClient?.token.captureAuthentication();
    this.assertCurrent(generation);
    const request: DirectAuthTokenRequestPhase1 = {
      grant_type: "urn:authrim:params:oauth:grant-type:direct-auth-finish",
      direct_auth_artifact: directAuthArtifact,
      client_id: this.clientId,
      code_verifier: codeVerifier,
      channel: "browser",
    };
    if (providerId) {
      request.provider_id = providerId;
    }

    const body = new URLSearchParams();
    body.set("grant_type", request.grant_type);
    body.set("direct_auth_artifact", request.direct_auth_artifact);
    body.set("client_id", request.client_id);
    body.set("code_verifier", request.code_verifier);
    body.set("channel", request.channel);
    if (request.provider_id) {
      body.set("provider_id", request.provider_id);
    }
    if (requestRefreshToken)
      body.set(
        "scope",
        [
          ...new Set([
            ...(this.scopes ?? ["openid", "profile"]),
            "offline_access",
          ]),
        ].join(" "),
      );
    else if (this.scopes) body.set("scope", this.scopes.join(" "));

    let response;
    const tokenEndpoint = `${this.issuer}${ENDPOINTS.TOKEN}`;
    const createHeaders = async (nonce?: string) => {
      const headers: Record<string, string> = {
        "Content-Type": "application/x-www-form-urlencoded",
      };
      if (this.tokenRequestDPoP?.required) {
        headers.DPoP = await this.tokenRequestDPoP.generateProof(nonce);
      }
      return headers;
    };

    try {
      response = await this.http.fetch<DirectAuthTokenResponsePhase1>(
        tokenEndpoint,
        {
          method: "POST",
          headers: await createHeaders(),
          body: body.toString(),
        },
      );

      const nonce = getHeaderValue(response.headers, "dpop-nonce");
      if (!response.ok && nonce && this.tokenRequestDPoP?.required) {
        this.tokenRequestDPoP.handleNonce?.(nonce);
        response = await this.http.fetch<DirectAuthTokenResponsePhase1>(
          tokenEndpoint,
          {
            method: "POST",
            headers: await createHeaders(nonce),
            body: body.toString(),
          },
        );
      }
    } catch (error) {
      this.diagnosticLogger?.logAuthDecision({
        decision: "deny",
        reason: "direct_auth_token_exchange_error",
        flow: "direct",
        context: {
          message: error instanceof Error ? error.message : String(error),
        },
      });
      throw error;
    }

    if (!response.ok || !response.data) {
      this.diagnosticLogger?.logAuthDecision({
        decision: "deny",
        reason: "direct_auth_token_exchange_failed",
        flow: "direct",
        context: {
          status: response.status,
        },
      });
      const error = directAuthResponseError(
        response,
        "Failed to exchange authorization code for tokens",
      );
      const original = error.details?.originalError ?? error.details?.error;
      // Email exchange recovery uses these internal aliases; keep the original protocol details.
      if (
        response.status === 400 &&
        (original === "invalid_grant" || original === "expired_token")
      )
        throw new AuthrimError(
          original === "invalid_grant"
            ? "auth_code_invalid"
            : "auth_code_expired",
          error.message,
          { details: error.details, errorUri: error.errorUri },
        );
      throw error;
    }

    const tokenResponse = response.data;

    this.diagnosticLogger?.logAuthDecision({
      decision: "allow",
      reason: "direct_auth_token_exchange_success",
      flow: "direct",
    });

    // Store browser token-session material according to the configured storage policy.
    this.assertCurrent(generation);
    await this.storeTokenResponse(tokenResponse, authentication);
    this.clearCache();

    return {
      tokens: tokenResponse,
    };
  }

  /**
   * Refresh the browser token-session access token.
   *
   * Refresh token storage follows the same policy as access tokens: memory-only
   * by default, sessionStorage only when explicitly configured.
   */
  async refreshAccessToken(): Promise<string | null> {
    if (this.cookieSession) return null;
    const generation = this.generation;
    this.assertCurrent(generation);
    if (this.coreClient)
      return (await this.coreClient.token.refresh()).accessToken;
    const refreshToken = this.getStoredRefreshToken();
    if (!refreshToken) {
      return null;
    }

    const body = new URLSearchParams();
    body.set("grant_type", "refresh_token");
    body.set("client_id", this.clientId);
    body.set("refresh_token", refreshToken);

    const tokenEndpoint = `${this.issuer}${ENDPOINTS.TOKEN}`;
    const createHeaders = async (nonce?: string) => {
      const headers: Record<string, string> = {
        "Content-Type": "application/x-www-form-urlencoded",
      };
      if (this.tokenRequestDPoP?.required) {
        headers.DPoP = await this.tokenRequestDPoP.generateProof(nonce);
      }
      return headers;
    };

    let response;
    try {
      response = await this.http.fetch<DirectAuthTokenResponsePhase1>(
        tokenEndpoint,
        {
          method: "POST",
          headers: await createHeaders(),
          body: body.toString(),
        },
      );

      const nonce = getHeaderValue(response.headers, "dpop-nonce");
      if (!response.ok && nonce && this.tokenRequestDPoP?.required) {
        this.tokenRequestDPoP.handleNonce?.(nonce);
        response = await this.http.fetch<DirectAuthTokenResponsePhase1>(
          tokenEndpoint,
          {
            method: "POST",
            headers: await createHeaders(nonce),
            body: body.toString(),
          },
        );
      }
    } catch (error) {
      this.diagnosticLogger?.logAuthDecision({
        decision: "deny",
        reason: "token_refresh_error",
        flow: "direct",
        context: {
          message: error instanceof Error ? error.message : String(error),
        },
      });
      throw error;
    }

    this.assertCurrent(generation);
    if (!response.ok || !response.data?.access_token) {
      const errorData = response.data as unknown as {
        error?: string;
        error_description?: string;
        error_uri?: string;
      };

      if (errorData?.error === "refresh_token_reuse_detected") {
        this.removeStoredToken();
        throw new AuthrimError(
          "refresh_token_reuse_detected",
          errorData.error_description || "Refresh token reuse detected",
          {
            errorUri: errorData.error_uri,
          },
        );
      }

      this.diagnosticLogger?.logAuthDecision({
        decision: "deny",
        reason: "token_refresh_failed",
        flow: "direct",
        context: {
          status: response.status,
          error: errorData?.error,
        },
      });
      const refreshErrorCode =
        errorData?.error === "invalid_grant"
          ? "invalid_grant"
          : "refresh_error";

      throw new AuthrimError(
        refreshErrorCode,
        errorData?.error_description || "Failed to refresh access token",
        {
          errorUri: errorData?.error_uri,
          details: {
            originalError: errorData?.error,
          },
        },
      );
    }

    await this.storeTokenResponse(response.data);
    this.clearCache();
    this.diagnosticLogger?.logAuthDecision({
      decision: "allow",
      reason: "token_refresh_success",
      flow: "direct",
    });
    return response.data.access_token;
  }

  /**
   * Refresh session
   */
  async refresh(): Promise<Session | null> {
    // Clear cache to force refresh
    this.clearCache();
    return this.get();
  }

  /**
   * Check if user is authenticated
   */
  async isAuthenticated(): Promise<boolean> {
    // Quick check: do we have a stored token?
    if (this.cookieSession) return (await this.get()) !== null;
    const token = this.coreClient
      ? (await this.coreClient.token.getTokens())?.accessToken
      : this.getStoredToken();
    if (!token) {
      return false;
    }

    // Validate the session with server
    const session = await this.get();
    return session !== null;
  }

  /**
   * Clear session cache
   */
  clearCache(): void {
    this.cacheSeq += 1;
    this.clearCacheFields();
  }

  /**
   * Get stored token (for debugging/advanced use)
   */
  getToken(): string | null {
    return this.getStoredToken();
  }

  /**
   * Get storage key for the current session
   *
   * @internal This exposes internal storage key calculation for advanced use cases.
   * The storage key format may change in future versions.
   *
   * @returns Storage key used when sessionStorage token persistence is enabled
   */
  getStorageKey(): string {
    return this.storageKey;
  }
}

function getHeaderValue(
  headers: Record<string, string> | undefined,
  name: string,
): string | null {
  if (!headers) {
    return null;
  }
  const normalizedName = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() === normalizedName) {
      return value;
    }
  }
  return null;
}
