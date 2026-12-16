/**
 * Passkey Authentication (WebAuthn)
 *
 * WebAuthn API を使用した Passkey 認証の実装
 *
 * P1: 共通エラーマッピング関数の使用
 * P2: Code Verifier の明示的なメモリクリア
 */

import {
  AuthrimError,
  PKCEHelper,
  type IDiagnosticLogger,
  type HttpClient,
  type CryptoProvider,
  type PasskeyAuth,
  type PasskeyLoginOptions,
  type PasskeySignUpOptions,
  type PasskeyRegisterOptions,
  type PasskeyCredential,
  type AuthResult,
  type PasskeyLoginStartRequest,
  type PasskeyLoginStartResponse,
  type PasskeyLoginFinishRequest,
  type PasskeyLoginFinishResponse,
  type PasskeySignupStartRequest,
  type PasskeySignupStartResponse,
  type PasskeySignupFinishRequest,
  type PasskeySignupFinishResponse,
  type AuthenticatorTransportType,
} from "@authrim/core";
import type {
  FlowRuntimeSession,
  FlowAuthenticationContext,
} from "@authrim/core";
import type {
  AuthenticationOperationContext,
  AuthResultWithTokens,
  DirectAuthArtifactResponse,
  TokenOrSessionResult,
} from "./protocol.js";
import {
  directAuthResponseError,
  requireDirectAuthArtifactResponse,
} from "./protocol.js";
import {
  getAuthrimCode,
  mapSeverity,
  normalizePasskeyErrorCode,
} from "../utils/error-mapping.js";
import {
  convertToPublicKeyCredentialRequestOptions,
  convertToPublicKeyCredentialCreationOptions,
  assertionResponseToJSON,
  attestationResponseToJSON,
} from "../utils/webauthn-converters.js";

/**
 * Direct Auth API endpoints
 */
const ENDPOINTS = {
  PASSKEY_LOGIN_START: "/api/v1/auth/direct/passkey/login/start",
  PASSKEY_LOGIN_FINISH: "/api/v1/auth/direct/passkey/login/finish",
  PASSKEY_SIGNUP_START: "/api/v1/auth/direct/passkey/signup/start",
  PASSKEY_SIGNUP_FINISH: "/api/v1/auth/direct/passkey/signup/finish",
  PASSKEY_REGISTER_START: "/api/v1/auth/direct/passkey/register/start",
  PASSKEY_REGISTER_FINISH: "/api/v1/auth/direct/passkey/register/finish",
};

/**
 * Passkey authentication options
 */
export interface PasskeyAuthOptions {
  flow?: FlowRuntimeSession;
  scopes?: string[];
  /** Authrim IdP URL */
  issuer: string;
  /** OAuth client ID */
  clientId: string;
  /** HTTP client */
  http: HttpClient;
  /** Crypto provider */
  crypto: CryptoProvider;
  /** Token exchange callback */
  exchangeToken: (
    directAuthArtifact: string,
    codeVerifier: string,
    flowContext?: FlowAuthenticationContext,
    operationContext?: AuthenticationOperationContext,
  ) => Promise<TokenOrSessionResult>;
}

/**
 * Passkey authentication implementation
 */
export class PasskeyAuthImpl implements PasskeyAuth {
  private readonly flow?: FlowRuntimeSession;
  private readonly issuer: string;
  private readonly clientId: string;
  private readonly scope?: string;
  private readonly http: HttpClient;
  private readonly pkce: PKCEHelper;
  private readonly exchangeToken: PasskeyAuthOptions["exchangeToken"];
  private diagnosticLogger: IDiagnosticLogger | null = null;

  // Conditional UI abort controller
  private conditionalAbortController: AbortController | null = null;

  constructor(options: PasskeyAuthOptions) {
    this.flow = options.flow;
    this.issuer = options.issuer;
    this.clientId = options.clientId;
    this.scope = options.scopes?.join(" ");
    this.http = options.http;
    this.pkce = new PKCEHelper(options.crypto);
    this.exchangeToken = options.exchangeToken;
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
   * Check if WebAuthn is supported
   */
  isSupported(): boolean {
    return (
      typeof window !== "undefined" &&
      typeof window.PublicKeyCredential !== "undefined" &&
      typeof navigator.credentials !== "undefined"
    );
  }

  /**
   * Check if conditional UI (autofill) is available
   */
  async isConditionalUIAvailable(): Promise<boolean> {
    if (!this.isSupported()) return false;

    try {
      if (
        typeof PublicKeyCredential.isConditionalMediationAvailable ===
        "function"
      ) {
        return await PublicKeyCredential.isConditionalMediationAvailable();
      }
      return false;
    } catch {
      return false;
    }
  }

  /**
   * Login with Passkey
   */
  async login(
    options?: PasskeyLoginOptions & {
      operationContext?: AuthenticationOperationContext;
    },
  ): Promise<AuthResult> {
    const operationContext = options?.operationContext;
    if (!this.isSupported()) {
      this.logDeny("passkey_not_supported");
      return {
        success: false,
        error: {
          error: "passkey_not_supported",
          error_description: "WebAuthn is not supported in this browser",
          code: "AR003003",
          meta: {
            retryable: false,
            severity: "warn",
          },
        },
      };
    }

    // P2: codeVerifier を try の外で宣言（catch でクリア可能に）
    let codeVerifier = "";

    try {
      const flowContext = await this.flow?.prepare("passkey", "login");
      // Generate PKCE pair
      const pkce = await this.pkce.generatePKCE();
      codeVerifier = pkce.codeVerifier;
      const codeChallenge = pkce.codeChallenge;

      // Start login - get WebAuthn options from server
      const startRequest: PasskeyLoginStartRequest & { channel: "browser" } = {
        client_id: this.clientId,
        ...(this.scope && { scope: this.scope }),
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
        channel: "browser",
        human_verification_response: options?.humanVerificationResponse,
        ...(flowContext?.authorizationChallengeId && {
          authorization_challenge_id: flowContext.authorizationChallengeId,
        }),
      };

      const startResponse = await this.http.fetch<PasskeyLoginStartResponse>(
        `${this.issuer}${ENDPOINTS.PASSKEY_LOGIN_START}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(flowContext && {
              "X-Authrim-Interaction-Id": flowContext.interactionId,
            }),
          },
          body: JSON.stringify(startRequest),
        },
      );

      if (!startResponse.ok || !startResponse.data) {
        throw directAuthResponseError(
          startResponse,
          "Failed to start passkey login",
        );
      }

      const { challenge_id, options: webauthnOptions } = startResponse.data;

      // Convert base64url challenge to ArrayBuffer
      const publicKeyOptions =
        convertToPublicKeyCredentialRequestOptions(webauthnOptions);

      // Create abort controller for conditional UI or custom signal
      const abortController = new AbortController();
      if (options?.signal) {
        options.signal.addEventListener("abort", () => abortController.abort());
      }

      // Handle conditional UI
      if (options?.conditional || options?.mediation === "conditional") {
        this.conditionalAbortController = abortController;
      }

      // Call WebAuthn API
      let credential: PublicKeyCredential;
      try {
        credential = (await navigator.credentials.get({
          publicKey: publicKeyOptions,
          mediation:
            options?.mediation ||
            (options?.conditional ? "conditional" : "optional"),
          signal: abortController.signal,
        })) as PublicKeyCredential;
      } catch (error) {
        if (error instanceof Error) {
          if (error.name === "AbortError") {
            this.logDeny("passkey_user_canceled");
            return {
              success: false,
              error: {
                error: "passkey_user_canceled",
                error_description: "Passkey authentication was cancelled",
                code: "AR003004",
                meta: {
                  retryable: false,
                  severity: "warn",
                },
              },
            };
          }
          if (error.name === "NotAllowedError") {
            this.logDeny("passkey_user_canceled");
            return {
              success: false,
              error: {
                error: "passkey_user_canceled",
                error_description: "User denied the passkey request",
                code: "AR003004",
                meta: {
                  retryable: false,
                  severity: "warn",
                },
              },
            };
          }
        }
        throw error;
      } finally {
        if (options?.conditional) {
          this.conditionalAbortController = null;
        }
      }

      if (!credential) {
        this.logDeny("passkey_no_credential");
        return {
          success: false,
          error: {
            error: "passkey_no_credential",
            error_description: "No passkey credential found",
            code: "AR003001",
            meta: {
              retryable: false,
              severity: "warn",
            },
          },
        };
      }

      // Convert credential to JSON format
      const credentialJSON = assertionResponseToJSON(credential);

      if (flowContext) await this.flow!.assertCurrent(flowContext);
      // Finish login - verify credential with server
      const finishRequest: PasskeyLoginFinishRequest & { channel: "browser" } =
        {
          challenge_id,
          credential: credentialJSON,
          code_verifier: codeVerifier,
          channel: "browser",
          ...(flowContext?.authorizationChallengeId && {
            authorization_challenge_id: flowContext.authorizationChallengeId,
          }),
        };

      const finishResponse = await this.http.fetch<
        PasskeyLoginFinishResponse & DirectAuthArtifactResponse
      >(`${this.issuer}${ENDPOINTS.PASSKEY_LOGIN_FINISH}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(flowContext && {
            "X-Authrim-Interaction-Id": flowContext.interactionId,
          }),
        },
        body: JSON.stringify(finishRequest),
      });

      if (!finishResponse.ok || !finishResponse.data) {
        throw directAuthResponseError(
          finishResponse,
          "Failed to verify passkey",
        );
      }

      // Exchange Direct Auth artifact for canonical tokens
      const { direct_auth_artifact } = requireDirectAuthArtifactResponse(
        finishResponse.data,
      );
      const result = operationContext
        ? await this.exchangeToken(
            direct_auth_artifact,
            codeVerifier,
            flowContext,
            operationContext,
          )
        : flowContext
          ? await this.exchangeToken(
              direct_auth_artifact,
              codeVerifier,
              flowContext,
            )
          : await this.exchangeToken(direct_auth_artifact, codeVerifier);

      // P2: codeVerifier を明示的にクリア
      codeVerifier = "";

      return {
        success: true,
        session: result.session,
        user: result.user,
        tokens: result.tokens,
      } as AuthResultWithTokens;
    } catch (error) {
      // P2: エラー時も codeVerifier をクリア
      codeVerifier = "";
      this.logDeny("passkey_login_failed", {
        message: error instanceof Error ? error.message : String(error),
      });

      if (this.flow && error instanceof AuthrimError) throw error;
      if (error instanceof AuthrimError) {
        const errorCode = normalizePasskeyErrorCode(error.code);
        return {
          success: false,
          error: {
            error: errorCode,
            error_description: error.message,
            code: getAuthrimCode(errorCode, "AR003000"),
            meta: {
              retryable: error.meta.retryable,
              severity: mapSeverity(error.meta.severity),
            },
          },
        };
      }

      return {
        success: false,
        error: {
          error: "passkey_invalid_credential",
          error_description:
            error instanceof Error ? error.message : "Unknown error",
          code: "AR003005",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      };
    }
  }

  /**
   * Sign up with Passkey (create account + register Passkey)
   */
  async signUp(
    options: PasskeySignUpOptions & {
      operationContext?: AuthenticationOperationContext;
    },
  ): Promise<AuthResult> {
    const operationContext = options.operationContext;
    if (!this.isSupported()) {
      this.logDeny("passkey_not_supported");
      return {
        success: false,
        error: {
          error: "passkey_not_supported",
          error_description: "WebAuthn is not supported in this browser",
          code: "AR003003",
          meta: {
            retryable: false,
            severity: "warn",
          },
        },
      };
    }

    // P2: codeVerifier を try の外で宣言（catch でクリア可能に）
    let codeVerifier = "";

    try {
      const flowContext = await this.flow?.prepare("passkey", "registration");
      // Generate PKCE pair
      const pkce = await this.pkce.generatePKCE();
      codeVerifier = pkce.codeVerifier;
      const codeChallenge = pkce.codeChallenge;

      // Start signup - get WebAuthn creation options from server
      const startRequest: PasskeySignupStartRequest & { channel: "browser" } = {
        client_id: this.clientId,
        ...(this.scope && { scope: this.scope }),
        email: options.email,
        display_name: options.displayName,
        custom_fields: options.customFields,
        human_verification_response: options.humanVerificationResponse,
        code_challenge: codeChallenge,
        code_challenge_method: "S256",
        channel: "browser",
        ...(flowContext?.authorizationChallengeId && {
          authorization_challenge_id: flowContext.authorizationChallengeId,
        }),
        authenticator_type: options.authenticatorType,
        resident_key: options.residentKey,
        user_verification: options.userVerification,
      };

      const startResponse = await this.http.fetch<PasskeySignupStartResponse>(
        `${this.issuer}${ENDPOINTS.PASSKEY_SIGNUP_START}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(flowContext && {
              "X-Authrim-Interaction-Id": flowContext.interactionId,
            }),
          },
          body: JSON.stringify(startRequest),
        },
      );

      if (!startResponse.ok || !startResponse.data) {
        throw directAuthResponseError(
          startResponse,
          "Failed to start passkey signup",
        );
      }

      const { challenge_id, options: webauthnOptions } = startResponse.data;

      // Convert to PublicKeyCredentialCreationOptions
      const publicKeyOptions =
        convertToPublicKeyCredentialCreationOptions(webauthnOptions);

      // Create abort controller
      const abortController = new AbortController();
      if (options.signal) {
        options.signal.addEventListener("abort", () => abortController.abort());
      }

      // Call WebAuthn API for registration
      let credential: PublicKeyCredential;
      try {
        credential = (await navigator.credentials.create({
          publicKey: publicKeyOptions,
          signal: abortController.signal,
        })) as PublicKeyCredential;
      } catch (error) {
        if (error instanceof Error) {
          if (error.name === "AbortError" || error.name === "NotAllowedError") {
            this.logDeny("passkey_user_canceled");
            return {
              success: false,
              error: {
                error: "passkey_user_canceled",
                error_description: "Passkey registration was cancelled",
                code: "AR003004",
                meta: {
                  retryable: false,
                  severity: "warn",
                },
              },
            };
          }
        }
        throw error;
      }

      if (!credential) {
        this.logDeny("passkey_invalid_credential");
        return {
          success: false,
          error: {
            error: "passkey_invalid_credential",
            error_description: "Failed to create passkey credential",
            code: "AR003005",
            meta: {
              retryable: false,
              severity: "error",
            },
          },
        };
      }

      // Convert credential to JSON format
      const credentialJSON = attestationResponseToJSON(credential);

      if (flowContext) await this.flow!.assertCurrent(flowContext);
      // Finish signup - register credential with server
      const finishRequest: PasskeySignupFinishRequest & { channel: "browser" } =
        {
          challenge_id,
          credential: credentialJSON,
          code_verifier: codeVerifier,
          channel: "browser",
          ...(flowContext?.authorizationChallengeId && {
            authorization_challenge_id: flowContext.authorizationChallengeId,
          }),
        };

      const finishResponse = await this.http.fetch<
        PasskeySignupFinishResponse & DirectAuthArtifactResponse
      >(`${this.issuer}${ENDPOINTS.PASSKEY_SIGNUP_FINISH}`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(flowContext && {
            "X-Authrim-Interaction-Id": flowContext.interactionId,
          }),
        },
        body: JSON.stringify(finishRequest),
      });

      if (!finishResponse.ok || !finishResponse.data) {
        throw directAuthResponseError(
          finishResponse,
          "Failed to register passkey",
        );
      }

      // Exchange Direct Auth artifact for canonical tokens
      const { direct_auth_artifact } = requireDirectAuthArtifactResponse(
        finishResponse.data,
      );
      const result = operationContext
        ? await this.exchangeToken(
            direct_auth_artifact,
            codeVerifier,
            flowContext,
            operationContext,
          )
        : flowContext
          ? await this.exchangeToken(
              direct_auth_artifact,
              codeVerifier,
              flowContext,
            )
          : await this.exchangeToken(direct_auth_artifact, codeVerifier);

      // P2: codeVerifier を明示的にクリア
      codeVerifier = "";

      return {
        success: true,
        session: result.session,
        user: result.user,
        tokens: result.tokens,
      } as AuthResultWithTokens;
    } catch (error) {
      // P2: エラー時も codeVerifier をクリア
      codeVerifier = "";
      this.logDeny("passkey_signup_failed", {
        message: error instanceof Error ? error.message : String(error),
      });

      if (this.flow && error instanceof AuthrimError) throw error;
      if (error instanceof AuthrimError) {
        const errorCode = normalizePasskeyErrorCode(error.code);
        return {
          success: false,
          error: {
            error: errorCode,
            error_description: error.message,
            code: getAuthrimCode(errorCode, "AR003000"),
            meta: {
              retryable: error.meta.retryable,
              severity: mapSeverity(error.meta.severity),
            },
          },
        };
      }

      return {
        success: false,
        error: {
          error: "passkey_invalid_credential",
          error_description:
            error instanceof Error ? error.message : "Unknown error",
          code: "AR003005",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      };
    }
  }

  /**
   * Register a Passkey to existing account (requires authentication)
   */
  async register(options?: PasskeyRegisterOptions): Promise<PasskeyCredential> {
    if (!this.isSupported()) {
      throw new AuthrimError(
        "passkey_not_supported",
        "WebAuthn is not supported in this browser",
      );
    }

    // Start registration - get WebAuthn creation options from server
    // Note: This endpoint requires authentication (session cookie or token)
    const startResponse = await this.http.fetch<PasskeySignupStartResponse>(
      `${this.issuer}${ENDPOINTS.PASSKEY_REGISTER_START}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client_id: this.clientId,
          display_name: options?.displayName,
          authenticator_type: options?.authenticatorType,
          resident_key: options?.residentKey,
          user_verification: options?.userVerification,
        }),
      },
    );

    if (!startResponse.ok || !startResponse.data) {
      throw directAuthResponseError(
        startResponse,
        "Failed to start passkey registration",
      );
    }

    const { challenge_id, options: webauthnOptions } = startResponse.data;

    // Convert to PublicKeyCredentialCreationOptions
    const publicKeyOptions =
      convertToPublicKeyCredentialCreationOptions(webauthnOptions);

    // Create abort controller
    const abortController = new AbortController();
    if (options?.signal) {
      options.signal.addEventListener("abort", () => abortController.abort());
    }

    // Call WebAuthn API
    const credential = (await navigator.credentials.create({
      publicKey: publicKeyOptions,
      signal: abortController.signal,
    })) as PublicKeyCredential;

    if (!credential) {
      throw new AuthrimError(
        "passkey_invalid_credential",
        "Failed to create passkey credential",
      );
    }

    // Convert credential to JSON format
    const credentialJSON = attestationResponseToJSON(credential);

    // Finish registration - register credential with server
    const finishResponse = await this.http.fetch<{
      credential_id: string;
      public_key: string;
      authenticator_type: "platform" | "cross-platform";
      transports?: AuthenticatorTransportType[];
      created_at: string;
    }>(`${this.issuer}${ENDPOINTS.PASSKEY_REGISTER_FINISH}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        challenge_id,
        credential: credentialJSON,
      }),
    });

    if (!finishResponse.ok || !finishResponse.data) {
      throw directAuthResponseError(
        finishResponse,
        "Failed to register passkey",
      );
    }

    return {
      credentialId: finishResponse.data.credential_id,
      publicKey: finishResponse.data.public_key,
      authenticatorType: finishResponse.data.authenticator_type,
      transports: finishResponse.data.transports,
      createdAt: finishResponse.data.created_at,
      displayName: options?.displayName,
    };
  }

  /**
   * Cancel conditional UI (autofill)
   */
  cancelConditionalUI(): void {
    if (this.conditionalAbortController) {
      this.conditionalAbortController.abort();
      this.conditionalAbortController = null;
    }
  }
}
