import type {
  FlowRuntimeSession,
  FlowAuthenticationContext,
} from "@authrim/core";
/**
 * Social Login Authentication
 *
 * ソーシャルログイン（Google, GitHub, Apple など）の実装
 * ポップアップとリダイレクトの両方に対応
 *
 * P1: 共通エラーマッピング関数の使用
 */

import {
  PKCEHelper,
  AuthrimError,
  type IDiagnosticLogger,
  type CryptoProvider,
  type AuthrimStorage,
  type SocialAuth,
  type SocialProvider,
  type SocialLoginOptions,
  type AuthResult,
} from "@authrim/core";
import type { AuthResultWithTokens, TokenOrSessionResult } from "./protocol.js";

/**
 * Storage keys for social login state
 */
const STORAGE_KEYS = {
  STATE: "authrim:direct:social:state",
  CODE_VERIFIER: "authrim:direct:social:code_verifier",
  PROVIDER: "authrim:direct:social:provider",
  REDIRECT_URI: "authrim:direct:social:redirect_uri",
  FLOW_CONTEXT: "authrim:direct:social:flow_context",
};

/**
 * Social login authentication options
 */
export interface SocialAuthOptions {
  flow?: FlowRuntimeSession;
  captureAuthentication?: () => () => void;
  exchangeHandoff?: (
    token: string,
    state: string,
    verifier: string,
    challenge: string,
    context?: FlowAuthenticationContext,
  ) => Promise<TokenOrSessionResult>;
  /** Scopes requested from Authrim, independent of upstream provider scopes. */
  scopes?: string[];
  /** Authrim IdP URL */
  issuer: string;
  /** OAuth client ID */
  clientId: string;
  /** Crypto provider */
  crypto: CryptoProvider;
  /** Storage for state management */
  storage: AuthrimStorage;
  /** Token exchange callback */
  exchangeToken: (
    directAuthArtifact: string,
    codeVerifier: string,
    providerId?: string,
    flowContext?: FlowAuthenticationContext,
  ) => Promise<TokenOrSessionResult>;
}

/**
 * Popup window features
 */
interface PopupFeatures {
  width: number;
  height: number;
  left: number;
  top: number;
}

/**
 * Social login authentication implementation
 */
export class SocialAuthImpl implements SocialAuth {
  private readonly flow?: FlowRuntimeSession;
  private readonly issuer: string;
  private readonly clientId: string;
  private readonly scopes: string[];
  private readonly pkce: PKCEHelper;
  private readonly storage: AuthrimStorage;
  private readonly captureAuthentication?: () => () => void;
  private readonly exchangeHandoff?: SocialAuthOptions["exchangeHandoff"];
  private readonly exchangeToken: SocialAuthOptions["exchangeToken"];
  private diagnosticLogger: IDiagnosticLogger | null = null;

  // Popup state
  private popupWindow: Window | null = null;
  private popupAssertCurrent: (() => void) | null = null;
  private popupCheckInterval: number | null = null;
  private popupResolve: ((result: AuthResult) => void) | null = null;
  private popupReject: ((error: unknown) => void) | null = null;

  constructor(options: SocialAuthOptions) {
    this.flow = options.flow;
    this.issuer = options.issuer;
    this.clientId = options.clientId;
    this.scopes = options.scopes ?? ["openid", "profile"];
    this.pkce = new PKCEHelper(options.crypto);
    this.storage = options.storage;
    this.exchangeToken = options.exchangeToken;
    this.exchangeHandoff = options.exchangeHandoff;
    this.captureAuthentication = options.captureAuthentication;

    // Listen for popup callback messages
    if (typeof window !== "undefined") {
      window.addEventListener("message", this.handlePopupMessage.bind(this));
    }
  }

  setDiagnosticLogger(logger: IDiagnosticLogger | null): void {
    this.diagnosticLogger = logger;
  }

  private logDeny(reason: string, context?: Record<string, unknown>): void {
    this.diagnosticLogger?.logAuthDecision({
      decision: "deny",
      reason,
      flow: "direct",
      context,
    });
  }

  /**
   * Login with social provider (popup)
   */
  async loginWithPopup(
    provider: SocialProvider,
    options?: SocialLoginOptions,
  ): Promise<AuthResult> {
    const assertCurrent = this.captureAuthentication?.() ?? (() => {});
    if (options?.state !== undefined || options?.scopes !== undefined)
      throw new AuthrimError(
        "configuration_error",
        "Social state is SDK-managed; configure provider scopes on Authrim",
      );
    const flowContext = await this.flow?.prepare(provider, undefined, [
      `external:${provider}`,
      `external_idp:${provider}`,
      `oidc_${provider}`,
      `oauth2_${provider}`,
    ]);
    assertCurrent();
    if (flowContext)
      await this.storage.set(
        STORAGE_KEYS.FLOW_CONTEXT,
        JSON.stringify(flowContext),
      );
    // Generate PKCE pair and state
    const { codeVerifier, codeChallenge } = await this.pkce.generatePKCE();
    const state = await this.generateState();

    // Build authorization URL
    const redirectUri = options?.redirectUri || this.getPopupCallbackUrl();
    const authUrl = this.buildAuthorizationUrl(provider, {
      state,
      flowContext,
      codeChallenge,
      redirectUri,
      scopes: options?.scopes,
      loginHint: options?.loginHint,
    });

    assertCurrent();
    // Store state for callback verification
    await this.storage.set(STORAGE_KEYS.STATE, state);
    await this.storage.set(STORAGE_KEYS.CODE_VERIFIER, codeVerifier);
    await this.storage.set(STORAGE_KEYS.PROVIDER, provider);

    assertCurrent();
    // Open popup
    const popupFeatures = this.getPopupFeatures(options?.popupFeatures);
    const popup = window.open(
      authUrl,
      "authrim_social_popup",
      this.buildPopupFeaturesString(popupFeatures),
    );

    if (!popup) {
      this.logDeny("social_popup_blocked", { provider });
      return {
        success: false,
        error: {
          error: "popup_blocked",
          error_description:
            "Popup was blocked by the browser. Please allow popups and try again.",
          code: "AR004001",
          meta: {
            retryable: false,
            severity: "warn",
          },
        },
      };
    }

    this.popupWindow = popup;
    this.popupAssertCurrent = assertCurrent;

    // Wait for popup to complete
    return new Promise<AuthResult>((resolve, reject) => {
      this.popupResolve = resolve;
      this.popupReject = reject;

      // Check if popup is closed
      this.popupCheckInterval = window.setInterval(() => {
        if (popup.closed) {
          this.cleanupPopup();
          this.logDeny("social_popup_closed", { provider });
          resolve({
            success: false,
            error: {
              error: "popup_closed",
              error_description:
                "The login popup was closed before completing authentication.",
              code: "AR004002",
              meta: {
                retryable: false,
                severity: "warn",
              },
            },
          });
        }
      }, 500);
    });
  }

  /**
   * Login with social provider (redirect)
   */
  async loginWithRedirect(
    provider: SocialProvider,
    options?: SocialLoginOptions,
  ): Promise<void> {
    const assertCurrent = this.captureAuthentication?.() ?? (() => {});
    if (options?.state !== undefined || options?.scopes !== undefined)
      throw new AuthrimError(
        "configuration_error",
        "Social state is SDK-managed; configure provider scopes on Authrim",
      );
    const flowContext = await this.flow?.prepare(provider, undefined, [
      `external:${provider}`,
      `external_idp:${provider}`,
      `oidc_${provider}`,
      `oauth2_${provider}`,
    ]);
    assertCurrent();
    if (flowContext)
      await this.storage.set(
        STORAGE_KEYS.FLOW_CONTEXT,
        JSON.stringify(flowContext),
      );
    // Generate PKCE pair and state
    const { codeVerifier, codeChallenge } = await this.pkce.generatePKCE();
    const state = await this.generateState();

    // Get redirect URI
    const redirectUri =
      options?.redirectUri || window.location.href.split("?")[0];

    this.diagnosticLogger?.logAuthDecision({
      decision: "allow",
      reason: "social_redirect_initiated",
      flow: "direct",
      context: {
        provider,
        redirectUri,
        hasLoginHint: !!options?.loginHint,
      },
    });

    assertCurrent();
    // Store state for callback verification
    await this.storage.set(STORAGE_KEYS.STATE, state);
    await this.storage.set(STORAGE_KEYS.CODE_VERIFIER, codeVerifier);
    await this.storage.set(STORAGE_KEYS.PROVIDER, provider);
    await this.storage.set(STORAGE_KEYS.REDIRECT_URI, redirectUri);

    // Build authorization URL
    const authUrl = this.buildAuthorizationUrl(provider, {
      state,
      flowContext,
      codeChallenge,
      redirectUri,
      scopes: options?.scopes,
      loginHint: options?.loginHint,
    });

    // Redirect to authorization URL
    assertCurrent();
    window.location.href = authUrl;
  }

  /**
   * Handle callback from social provider (redirect)
   */
  async handleCallback(): Promise<AuthResult> {
    const assertCurrent = this.captureAuthentication?.() ?? (() => {});
    // Parse URL parameters
    const params = new URLSearchParams(window.location.search);
    const code = params.get("code");
    const handoff = params.get("handoff_token");
    if (
      ["code", "handoff_token", "state", "error"].some(
        (key) => params.getAll(key).length > 1,
      ) ||
      [code, handoff, params.get("error")].filter(Boolean).length > 1
    )
      throw new AuthrimError("invalid_response", "Ambiguous social callback");
    const returnedState = params.get("state");
    const expectedState = await this.storage.get(STORAGE_KEYS.STATE);
    if (!expectedState || returnedState !== expectedState)
      throw new AuthrimError(
        "state_mismatch",
        "Social callback belongs to a different attempt",
      );
    const error = params.get("error");
    const errorDescription = params.get("error_description");

    this.diagnosticLogger?.logAuthDecision({
      decision: "allow",
      reason: "social_callback_received",
      flow: "direct",
      context: {
        hasCode: !!code,
        hasError: !!error,
        error: error || undefined,
        errorDescription: errorDescription || undefined,
      },
    });

    // Check for errors
    if (error) {
      this.logDeny("social_callback_error", {
        error,
        errorDescription: errorDescription || undefined,
      });
      await this.clearStoredState();
      return {
        success: false,
        error: {
          error: error,
          error_description: errorDescription || "Authentication failed",
          code: "AR004003",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      };
    }

    // Check for authorization code
    if (!code && !handoff) {
      this.logDeny("social_callback_invalid", {
        hasCallbackParams: window.location.search.length > 0,
      });
      await this.clearStoredState();
      return {
        success: false,
        error: {
          error: "invalid_response",
          error_description: "Missing authorization code",
          code: "AR004004",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      };
    }

    // Get stored code_verifier
    const codeVerifier = await this.storage.get(STORAGE_KEYS.CODE_VERIFIER);
    if (!codeVerifier) {
      this.logDeny("social_callback_missing_verifier", {
        hasCode: true,
      });
      await this.clearStoredState();
      return {
        success: false,
        error: {
          error: "invalid_request",
          error_description: "Missing code verifier",
          code: "AR004005",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      };
    }

    const providerId = await this.storage.get(STORAGE_KEYS.PROVIDER);
    if (!providerId) {
      this.logDeny("social_callback_missing_provider", {
        hasCode: true,
      });
      await this.clearStoredState();
      return {
        success: false,
        error: {
          error: "invalid_request",
          error_description: "Missing provider",
          code: "AR004005",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      };
    }

    // Exchange authorization code for session
    try {
      this.diagnosticLogger?.logAuthDecision({
        decision: "allow",
        reason: "social_callback_exchanging_token",
        flow: "direct",
        context: {
          hasArtifact: !!(code || handoff),
        },
      });

      const flowContext = await this.readFlowContext();
      if (flowContext) await this.flow!.assertCurrent(flowContext);
      assertCurrent();
      const result = handoff
        ? await this.redeemHandoff(
            handoff,
            returnedState!,
            codeVerifier,
            flowContext,
          )
        : flowContext
          ? await this.exchangeToken(
              code!,
              codeVerifier,
              providerId,
              flowContext,
            )
          : await this.exchangeToken(code!, codeVerifier, providerId);

      assertCurrent();
      // Clear stored state
      await this.clearStoredState();

      // Clear URL parameters (optional, for cleaner UX)
      this.clearUrlParams();

      this.diagnosticLogger?.logAuthDecision({
        decision: "allow",
        reason: "social_callback_success",
        flow: "direct",
        context: {
          hasSession: !!result.session,
          hasUser: !!result.user,
        },
      });

      return {
        success: true,
        session: result.session,
        user: result.user,
        tokens: result.tokens,
      } as AuthResultWithTokens;
    } catch (error) {
      this.logDeny("social_token_exchange_failed", {
        message: error instanceof Error ? error.message : String(error),
      });
      await this.clearStoredState();
      if (error instanceof AuthrimError && error.details?.flowPending === true)
        this.clearUrlParams();
      if (error instanceof AuthrimError) throw error;
      return {
        success: false,
        error: {
          error: "token_exchange_failed",
          error_description:
            error instanceof Error ? error.message : "Token exchange failed",
          code: "AR004006",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      };
    }
  }

  /** @internal Called by sign-out; also releases a caller waiting on a popup. */
  async clearPending(): Promise<void> {
    const resolve = this.popupResolve;
    this.cleanupPopup();
    await this.clearStoredState();
    resolve?.({
      success: false,
      error: {
        error: "invalid_state",
        error_description: "Authentication was cancelled",
        code: "invalid_state",
        meta: { retryable: false, severity: "error" },
      },
    });
  }

  /**
   * Check if current URL has callback parameters
   */
  hasCallbackParams(): boolean {
    const params = new URLSearchParams(window.location.search);
    return (
      params.has("code") || params.has("handoff_token") || params.has("error")
    );
  }

  /**
   * Get supported providers
   */
  getSupportedProviders(): SocialProvider[] {
    return ["google", "github", "apple", "microsoft", "facebook"];
  }

  // ==========================================================================
  // Private helpers
  // ==========================================================================

  /**
   * Generate a random state parameter
   */
  private async generateState(): Promise<string> {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  /**
   * Build authorization URL
   */
  private async redeemHandoff(
    token: string,
    state: string,
    verifier: string,
    context?: FlowAuthenticationContext,
  ): Promise<TokenOrSessionResult> {
    if (!this.exchangeHandoff)
      throw new AuthrimError(
        "configuration_error",
        "Handoff exchange is not configured",
      );
    return this.exchangeHandoff(
      token,
      state,
      verifier,
      await this.pkce.generateCodeChallenge(verifier),
      context,
    );
  }

  private async readFlowContext(): Promise<
    FlowAuthenticationContext | undefined
  > {
    if (!this.flow) return undefined;
    const raw = await this.storage.get(STORAGE_KEYS.FLOW_CONTEXT);
    if (!raw) throw new Error("Missing social Flow attempt binding");
    const value = JSON.parse(raw) as FlowAuthenticationContext;
    if (
      !value.interactionId ||
      !value.stepId ||
      !["login", "registration"].includes(value.kind)
    )
      throw new Error("Invalid social Flow attempt binding");
    return value;
  }

  private buildAuthorizationUrl(
    provider: SocialProvider,
    options: {
      state: string;
      flowContext?: FlowAuthenticationContext;
      codeChallenge: string;
      redirectUri: string;
      scopes?: string[];
      loginHint?: string;
    },
  ): string {
    const params = new URLSearchParams({
      redirect_uri: options.redirectUri,
      state: options.state,
      code_challenge: options.codeChallenge,
      code_challenge_method: "S256",
      client_id: this.clientId,
      scope: this.scopes.join(" "),
    });

    if (options.flowContext) {
      params.set("runtime_interaction_id", options.flowContext.interactionId);
      if (options.flowContext.kind === "registration")
        params.set("usage", "signup");
      if (options.flowContext.authorizationChallengeId)
        params.set(
          "authorization_challenge_id",
          options.flowContext.authorizationChallengeId,
        );
    }
    if (options.loginHint) {
      params.set("login_hint", options.loginHint);
    }

    return `${this.issuer}/auth/external/${provider}/start?${params.toString()}`;
  }

  /**
   * Get popup callback URL
   */
  private getPopupCallbackUrl(): string {
    // Use current origin with a callback path
    return `${window.location.origin}/auth/callback/popup`;
  }

  /**
   * Get popup window features
   */
  private getPopupFeatures(options?: {
    width?: number;
    height?: number;
  }): PopupFeatures {
    const width = options?.width || 500;
    const height = options?.height || 600;
    const left = Math.max(0, (window.screen.width - width) / 2);
    const top = Math.max(0, (window.screen.height - height) / 2);

    return { width, height, left, top };
  }

  /**
   * Build popup features string
   */
  private buildPopupFeaturesString(features: PopupFeatures): string {
    return [
      `width=${features.width}`,
      `height=${features.height}`,
      `left=${features.left}`,
      `top=${features.top}`,
      "scrollbars=yes",
      "resizable=yes",
      "status=no",
      "menubar=no",
      "toolbar=no",
      "location=yes",
    ].join(",");
  }

  /**
   * Handle popup message
   */
  private async handlePopupMessage(event: MessageEvent): Promise<void> {
    // Validate origin
    if (event.origin !== window.location.origin) {
      return;
    }

    // Check if this is an auth callback message
    const data = event.data as {
      type?: string;
      code?: string;
      handoff_token?: string;
      state?: string;
      error?: string;
      error_description?: string;
    };

    if (data.type !== "authrim:social:callback") {
      return;
    }

    if (event.source !== this.popupWindow) return;
    const expectedState = await this.storage.get(STORAGE_KEYS.STATE);
    if (!expectedState || data.state !== expectedState) return;
    // Save resolve function reference before cleanup (cleanup sets it to null)
    const resolve = this.popupResolve;
    const reject = this.popupReject;
    if (!resolve) {
      return;
    }

    const assertCurrent = this.popupAssertCurrent ?? (() => {});
    // Close popup and clear interval
    this.cleanupPopup();

    // Process callback
    if (data.error) {
      this.logDeny("social_callback_error", {
        provider: data.error,
        error: data.error,
        error_description: data.error_description,
      });
      resolve({
        success: false,
        error: {
          error: data.error,
          error_description: data.error_description || "Authentication failed",
          code: "AR004003",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      });
      await this.clearStoredState();
      return;
    }

    if (
      (!data.code && !data.handoff_token) ||
      (data.code && data.handoff_token)
    ) {
      this.logDeny("social_callback_invalid_response");
      resolve({
        success: false,
        error: {
          error: "invalid_response",
          error_description: "Missing authorization code",
          code: "AR004004",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      });
      await this.clearStoredState();
      return;
    }

    // Get stored code_verifier
    const codeVerifier = await this.storage.get(STORAGE_KEYS.CODE_VERIFIER);
    if (!codeVerifier) {
      this.logDeny("social_callback_missing_verifier");
      resolve({
        success: false,
        error: {
          error: "invalid_request",
          error_description: "Missing code verifier",
          code: "AR004005",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      });
      await this.clearStoredState();
      return;
    }

    const providerId = await this.storage.get(STORAGE_KEYS.PROVIDER);
    if (!providerId) {
      this.logDeny("social_callback_missing_provider");
      resolve({
        success: false,
        error: {
          error: "invalid_request",
          error_description: "Missing provider",
          code: "AR004005",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      });
      await this.clearStoredState();
      return;
    }

    // Exchange authorization code for session
    try {
      const flowContext = await this.readFlowContext();
      if (flowContext) await this.flow!.assertCurrent(flowContext);
      assertCurrent();
      const result = data.handoff_token
        ? await this.redeemHandoff(
            data.handoff_token,
            data.state!,
            codeVerifier,
            flowContext,
          )
        : flowContext
          ? await this.exchangeToken(
              data.code!,
              codeVerifier,
              providerId,
              flowContext,
            )
          : await this.exchangeToken(data.code!, codeVerifier, providerId);
      assertCurrent();
      await this.clearStoredState();

      resolve({
        success: true,
        session: result.session,
        user: result.user,
        tokens: result.tokens,
      } as AuthResultWithTokens);
    } catch (error) {
      this.logDeny("social_token_exchange_failed", {
        message: error instanceof Error ? error.message : String(error),
      });
      await this.clearStoredState();
      if (error instanceof AuthrimError && reject) {
        reject(error);
        return;
      }
      resolve({
        success: false,
        error: {
          error: "token_exchange_failed",
          error_description:
            error instanceof Error ? error.message : "Token exchange failed",
          code: "AR004006",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      });
    }
  }

  /**
   * Clean up popup state
   */
  private cleanupPopup(): void {
    if (this.popupCheckInterval) {
      clearInterval(this.popupCheckInterval);
      this.popupCheckInterval = null;
    }

    if (this.popupWindow && !this.popupWindow.closed) {
      this.popupWindow.close();
    }
    this.popupWindow = null;
    this.popupAssertCurrent = null;
    this.popupResolve = null;
    this.popupReject = null;
  }

  /**
   * Clear stored state
   */
  private async clearStoredState(): Promise<void> {
    await this.storage.remove(STORAGE_KEYS.FLOW_CONTEXT);
    await this.storage.remove(STORAGE_KEYS.STATE);
    await this.storage.remove(STORAGE_KEYS.CODE_VERIFIER);
    await this.storage.remove(STORAGE_KEYS.PROVIDER);
    await this.storage.remove(STORAGE_KEYS.REDIRECT_URI);
  }

  /**
   * Clear URL parameters
   */
  private clearUrlParams(): void {
    const url = new URL(window.location.href);
    url.searchParams.delete("code");
    url.searchParams.delete("handoff_token");
    url.searchParams.delete("state");
    url.searchParams.delete("error");
    url.searchParams.delete("error_description");
    window.history.replaceState({}, "", url.toString());
  }
}
