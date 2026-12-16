import type {
  FlowRuntimeSession,
  AuthrimStorage,
  FlowAuthenticationContext,
} from "@authrim/core";
/**
 * Email Code Authentication (OTP)
 *
 * メールコード（OTP）認証の実装
 *
 * P0: pendingVerifications の自動クリーンアップ
 * P1: 共通エラーマッピング関数の使用
 */

import {
  AuthrimError,
  PKCEHelper,
  type IDiagnosticLogger,
  type HttpClient,
  type CryptoProvider,
  type EmailCodeAuth,
  type EmailCodeSendOptions,
  type EmailCodeSendResult,
  type EmailCodeVerifyOptions,
  type AuthResult,
  type EmailCodeSendRequest,
  type EmailCodeSendResponse,
  type EmailCodeVerifyRequest,
  type EmailCodeVerifyResponse,
} from "@authrim/core";
import type {
  AuthenticationOperationContext,
  AuthResultWithTokens,
  DirectAuthArtifactResponse,
  TokenOrSessionResult,
  DirectAuthExchangeRecovery,
} from "./protocol.js";
import {
  directAuthResponseError,
  requireDirectAuthArtifactResponse,
} from "./protocol.js";
import { getAuthrimCode, mapSeverity } from "../utils/error-mapping.js";

/**
 * Direct Auth API endpoints
 */
const ENDPOINTS = {
  EMAIL_CODE_SEND: "/api/v1/auth/direct/email-code/send",
  EMAIL_CODE_VERIFY: "/api/v1/auth/direct/email-code/verify",
};

/**
 * Email code authentication options
 */
export interface EmailCodeAuthOptions {
  flow?: FlowRuntimeSession;
  transactionStorage?: AuthrimStorage;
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
    recovery?: DirectAuthExchangeRecovery,
    operationContext?: AuthenticationOperationContext,
  ) => Promise<TokenOrSessionResult>;
}

/**
 * Internal state for email code verification
 */
interface EmailCodeState {
  flowContext?: FlowAuthenticationContext;
  email: string;
  attemptId: string;
  codeVerifier: string;
  expiresAt: number;
  retainUntil?: number;
  sendOptions?: Pick<
    EmailCodeSendOptions,
    "type" | "customFields" | "displayName"
  >;
  artifact?: { value: string; expiresAt: number };
  exchangeAttempted?: boolean;
}

/**
 * Cleanup interval in ms (5 minutes)
 */
const CLEANUP_INTERVAL = 5 * 60 * 1000;

/**
 * Email code authentication implementation
 */
export class EmailCodeAuthImpl implements EmailCodeAuth {
  private readonly flow?: FlowRuntimeSession;
  private readonly transactionStorage?: AuthrimStorage;
  private readonly issuer: string;
  private readonly clientId: string;
  private readonly scope?: string;
  private readonly http: HttpClient;
  private readonly pkce: PKCEHelper;
  private readonly exchangeToken: EmailCodeAuthOptions["exchangeToken"];
  private diagnosticLogger: IDiagnosticLogger | null = null;

  // State for pending verifications (keyed by email)
  private pendingVerifications: Map<string, EmailCodeState> = new Map();
  private generation = 0;

  // P0: 自動クリーンアップ用タイマー
  private cleanupTimer: ReturnType<typeof setInterval> | null = null;

  constructor(options: EmailCodeAuthOptions) {
    this.flow = options.flow;
    this.transactionStorage = options.transactionStorage;
    this.issuer = options.issuer;
    this.clientId = options.clientId;
    this.scope = options.scopes?.join(" ");
    this.http = options.http;
    this.pkce = new PKCEHelper(options.crypto);
    this.exchangeToken = options.exchangeToken;

    // P0: 定期的なクリーンアップを開始
    this.startCleanupTimer();
  }

  /** Restore only short-lived tab-scoped PKCE attempts; tokens are never stored here. */
  async restorePending(): Promise<void> {
    const raw = await this.transactionStorage?.get("email:pending");
    if (!raw) return;
    try {
      const entries: unknown = JSON.parse(raw);
      if (!Array.isArray(entries)) throw new Error("Invalid pending attempts");
      for (const state of entries) {
        if (
          state &&
          typeof state.email === "string" &&
          typeof state.attemptId === "string" &&
          typeof state.codeVerifier === "string" &&
          Number.isFinite(state.expiresAt) &&
          (state.retainUntil ?? state.expiresAt) > Date.now() &&
          (state.retainUntil ?? state.expiresAt) <=
            Date.now() + 24 * 60 * 60 * 1000 &&
          (!state.artifact ||
            (typeof state.artifact.value === "string" &&
              Number.isFinite(state.artifact.expiresAt)))
        )
          this.pendingVerifications.set(state.email.toLowerCase(), state);
      }
    } catch {
      this.pendingVerifications.clear();
    }
    this.pruneExpiredVerifications();
    await this.persistPending();
  }

  private async persistPending(): Promise<void> {
    if (!this.transactionStorage) return;
    if (!this.pendingVerifications.size)
      return this.transactionStorage.remove("email:pending");
    await this.transactionStorage.set(
      "email:pending",
      JSON.stringify([...this.pendingVerifications.values()]),
    );
  }

  async clearAllPending(): Promise<void> {
    this.generation++;
    this.pendingVerifications.clear();
    await this.persistPending();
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
   * P0: 定期的なクリーンアップタイマーを開始
   */
  private startCleanupTimer(): void {
    if (typeof window === "undefined") return;

    this.cleanupTimer = setInterval(() => {
      this.pruneExpiredVerifications();
    }, CLEANUP_INTERVAL);
  }

  /**
   * P0: 期限切れの検証状態を削除
   */
  private pruneExpiredVerifications(): void {
    const now = Date.now();
    for (const [email, state] of this.pendingVerifications.entries()) {
      if (now > (state.retainUntil ?? state.expiresAt)) {
        state.codeVerifier = "";
        this.pendingVerifications.delete(email);
      } else if (
        !state.flowContext &&
        state.artifact &&
        now > state.artifact.expiresAt
      ) {
        // Keep non-secret correlation while this Flow can still recover a cookie. The
        // expired credential itself must not survive or be sent again.
        state.artifact.value = "";
        state.codeVerifier = "";
      }
    }
  }

  /**
   * クリーンアップタイマーを停止（テスト用）
   */
  stopCleanupTimer(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer);
      this.cleanupTimer = null;
    }
  }

  /**
   * Release timers and pending in-memory verification attempts on client disposal.
   */
  destroy(): void {
    this.stopCleanupTimer();
    this.generation++;
    for (const state of this.pendingVerifications.values()) {
      state.codeVerifier = "";
      if (state.artifact) {
        state.artifact.value = "";
      }
    }
    this.pendingVerifications.clear();
  }

  /**
   * Send verification code to email
   */
  async send(
    email: string,
    options?: EmailCodeSendOptions,
  ): Promise<EmailCodeSendResult> {
    const generation = this.generation;
    // Validate email format
    if (!this.isValidEmail(email)) {
      throw new AuthrimError("invalid_request", "Invalid email address format");
    }

    await this.restorePending();
    this.pruneExpiredVerifications();
    const previous = this.pendingVerifications.get(email.toLowerCase());
    const sendOptions = { ...previous?.sendOptions, ...options };
    const flowContext = await this.flow?.prepare(
      "mail_otp",
      sendOptions.type === undefined
        ? undefined
        : sendOptions.type === "signup"
          ? "registration"
          : "login",
      [],
      { continuation: true },
    );
    if (flowContext && sendOptions.type === undefined)
      sendOptions.type =
        flowContext.kind === "registration" ? "signup" : "login";
    // Generate PKCE pair
    const { codeVerifier, codeChallenge } = await this.pkce.generatePKCE();

    // Send request to server
    const request: EmailCodeSendRequest & {
      channel: "browser";
      runtime_interaction_id?: string;
    } = {
      client_id: this.clientId,
      ...(this.scope && { scope: this.scope }),
      email,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      channel: "browser",
      locale: options?.locale,
      display_name: sendOptions.displayName,
      custom_fields: sendOptions.customFields,
      human_verification_response: options?.humanVerificationResponse,
      runtime_interaction_id: flowContext?.interactionId,
      ...(flowContext?.authorizationChallengeId && {
        authorization_challenge_id: flowContext.authorizationChallengeId,
      }),
    };

    const response = await this.http.fetch<EmailCodeSendResponse>(
      `${this.issuer}${ENDPOINTS.EMAIL_CODE_SEND}`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(options?.humanVerificationResponse !== undefined && {
            "X-Authrim-Human-Verification-Action":
              sendOptions.type === "signup" ? "signup" : "login",
          }),
          ...(flowContext && {
            "X-Authrim-Interaction-Id": flowContext.interactionId,
          }),
        },
        body: JSON.stringify(request),
      },
    );

    if (!response.ok || !response.data) {
      // Handle rate limiting
      if (response.status === 429) {
        const retryAfter = response.headers?.["retry-after"];
        throw new AuthrimError(
          "email_code_too_many_attempts",
          "Too many email code requests. Please wait before trying again.",
          {
            details: {
              retryAfter: retryAfter ? parseInt(retryAfter, 10) : 300,
            },
          },
        );
      }

      throw directAuthResponseError(response, "Failed to send email code");
    }

    const { attempt_id, expires_in, masked_email } = response.data;

    this.assertCurrent(generation);
    // Store state for verification
    this.pendingVerifications.set(email.toLowerCase(), {
      email,
      flowContext,
      attemptId: attempt_id,
      codeVerifier,
      expiresAt: Date.now() + expires_in * 1000,
      retainUntil: flowContext?.expiresAt
        ? flowContext.expiresAt * 1000
        : Date.now() + expires_in * 1000,
      sendOptions: {
        type: sendOptions.type,
        customFields: sendOptions.customFields,
        displayName: sendOptions.displayName,
      },
    });

    await this.persistPending();
    return {
      attemptId: attempt_id,
      expiresIn: expires_in,
      maskedEmail: masked_email,
    };
  }

  /**
   * Verify code and authenticate
   */
  async verify(
    email: string,
    code: string,
    options?: EmailCodeVerifyOptions & {
      operationContext?: AuthenticationOperationContext;
    },
  ): Promise<AuthResult> {
    const operationContext = options?.operationContext;
    const generation = this.generation;
    await this.restorePending();
    this.assertCurrent(generation);
    const state = this.pendingVerifications.get(email.toLowerCase());
    // Once the code has been verified, retrying must not consume it a second time.
    if (!state?.artifact && !/^\d{6,8}$/.test(code)) {
      this.logDeny("email_code_invalid");
      return {
        success: false,
        error: {
          error: "email_code_invalid",
          error_description:
            "Invalid code format. Please enter a 6-digit code.",
          code: "AR002001",
          meta: {
            retryable: true,
            severity: "warn",
          },
        },
      };
    }

    if (!state) {
      this.logDeny("challenge_invalid");
      return {
        success: false,
        error: {
          error: "challenge_invalid",
          error_description:
            "No pending verification found. Please request a new code.",
          code: "AR002004",
          meta: {
            retryable: false,
            severity: "error",
          },
        },
      };
    }

    // Check if expired
    if (!state.artifact && Date.now() > state.expiresAt) {
      state.artifact = undefined;
      state.exchangeAttempted = false;
      state.codeVerifier = "";
      state.expiresAt = Math.min(state.expiresAt, Date.now() - 1);
      await this.persistPending();
      this.logDeny("email_code_expired");
      return {
        success: false,
        error: {
          error: "email_code_expired",
          error_description:
            "Verification code has expired. Please request a new code.",
          code: "AR002002",
          meta: {
            retryable: false,
            severity: "warn",
          },
        },
      };
    }

    try {
      if (state.flowContext && !state.artifact)
        await this.flow!.assertCurrent(state.flowContext);
      if (!state.artifact) {
        // Verify code with server
        const request: EmailCodeVerifyRequest & { channel: "browser" } = {
          attempt_id: state.attemptId,
          code,
          code_verifier: state.codeVerifier,
          channel: "browser",
        };

        const response = await this.http.fetch<
          EmailCodeVerifyResponse & DirectAuthArtifactResponse
        >(`${this.issuer}${ENDPOINTS.EMAIL_CODE_VERIFY}`, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(state.flowContext && {
              "X-Authrim-Interaction-Id": state.flowContext.interactionId,
            }),
          },
          body: JSON.stringify(request),
        });

        this.assertCurrent(generation);
        if (!response.ok || !response.data) {
          // Handle specific error codes
          if (response.status === 400) {
            // Assuming server returns error details
            const errorData = response.data as unknown as {
              error?: string;
              error_description?: string;
            };

            if (errorData?.error === "invalid_code") {
              this.logDeny("email_code_invalid");
              return {
                success: false,
                error: {
                  error: "email_code_invalid",
                  error_description:
                    "Invalid verification code. Please check and try again.",
                  code: "AR002001",
                  meta: {
                    retryable: true,
                    severity: "warn",
                  },
                },
              };
            }

            if (errorData?.error === "code_expired") {
              this.pendingVerifications.delete(email.toLowerCase());
              await this.persistPending();
              return {
                success: false,
                error: {
                  error: "email_code_expired",
                  error_description: "Verification code has expired.",
                  code: "AR002002",
                  meta: {
                    retryable: false,
                    severity: "warn",
                  },
                },
              };
            }

            if (errorData?.error === "too_many_attempts") {
              this.pendingVerifications.delete(email.toLowerCase());
              await this.persistPending();
              return {
                success: false,
                error: {
                  error: "email_code_too_many_attempts",
                  error_description:
                    "Too many incorrect attempts. Please request a new code.",
                  code: "AR002003",
                  meta: {
                    retryable: false,
                    retry_after: 300,
                    severity: "error",
                  },
                },
              };
            }
          }

          throw directAuthResponseError(
            response,
            "Failed to verify email code",
          );
        }

        this.assertCurrent(generation);
        const verified = requireDirectAuthArtifactResponse(response.data);
        if (
          !verified.direct_auth_artifact ||
          !Number.isFinite(verified.expires_in) ||
          verified.expires_in <= 0
        )
          throw new AuthrimError(
            "invalid_response",
            "Invalid Direct Auth artifact lifetime",
          );
        state.artifact = {
          value: verified.direct_auth_artifact,
          expiresAt: Date.now() + verified.expires_in * 1000,
        };
        state.retainUntil = Math.max(
          state.retainUntil ?? state.expiresAt,
          state.artifact.expiresAt,
        );
        await this.persistPending();
      }
      this.assertCurrent(generation);
      const recoveryOnly =
        !state.flowContext && Date.now() >= state.artifact.expiresAt;
      const retry = state.exchangeAttempted === true || recoveryOnly;
      if (recoveryOnly) {
        state.artifact.value = "";
        state.codeVerifier = "";
      }
      state.exchangeAttempted = true;
      await this.persistPending();
      const recoveryArg = retry
        ? {
            transactionId: state.attemptId,
            ...(recoveryOnly ? { recoveryOnly: true } : {}),
          }
        : undefined;
      const { session, user, tokens } = operationContext
        ? await this.exchangeToken(
            state.artifact.value,
            state.codeVerifier,
            state.flowContext,
            recoveryArg,
            operationContext,
          )
        : retry
          ? await this.exchangeToken(
              state.artifact.value,
              state.codeVerifier,
              state.flowContext,
              recoveryArg,
            )
          : state.flowContext
            ? await this.exchangeToken(
                state.artifact.value,
                state.codeVerifier,
                state.flowContext,
              )
            : await this.exchangeToken(
                state.artifact.value,
                state.codeVerifier,
              );
      this.pendingVerifications.delete(email.toLowerCase());
      await this.persistPending();

      return {
        success: true,
        session,
        user,
        tokens,
      } as AuthResultWithTokens;
    } catch (error) {
      if (
        error instanceof AuthrimError &&
        error.details?.flowPending === true
      ) {
        this.pendingVerifications.delete(email.toLowerCase());
        await this.persistPending();
      }
      if (
        state.artifact &&
        error instanceof AuthrimError &&
        error.code === "invalid_grant"
      ) {
        // A definitively spent artifact cannot be replayed; retain only the registration input
        // needed to send a fresh code in this same Flow.
        state.artifact = undefined;
        state.exchangeAttempted = false;
        state.codeVerifier = "";
        state.expiresAt = Math.min(state.expiresAt, Date.now() - 1);
        await this.persistPending();
      }
      this.logDeny("email_code_verify_failed", {
        message: error instanceof Error ? error.message : String(error),
      });
      if (this.flow && error instanceof AuthrimError) throw error;
      if (error instanceof AuthrimError) {
        return {
          success: false,
          error: {
            error: error.code,
            error_description: error.message,
            code: getAuthrimCode(error.code, "AR002000"),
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
          error: "network_error",
          error_description:
            error instanceof Error ? error.message : "Unknown error",
          code: "AR001001",
          meta: {
            retryable: true,
            severity: "error",
          },
        },
      };
    }
  }

  getPendingVerification(email?: string): {
    email: string;
    attemptId: string;
    expiresAt: number;
    phase: "code" | "exchange";
  } | null {
    this.pruneExpiredVerifications();
    const state = email
      ? this.pendingVerifications.get(email.toLowerCase())
      : [...this.pendingVerifications.values()].at(-1);
    return state
      ? {
          email: state.email,
          attemptId: state.attemptId,
          expiresAt: this.pendingExpiry(state),
          phase: state.artifact ? "exchange" : "code",
        }
      : null;
  }

  /**
   * Check if there's a pending verification for an email
   */
  hasPendingVerification(email: string): boolean {
    this.pruneExpiredVerifications();
    const state = this.pendingVerifications.get(email.toLowerCase());
    return !!state && Date.now() < this.pendingExpiry(state);
  }

  /** Remaining lifetime of the current phase (code or cookie-exchange recovery). */
  getRemainingTime(email: string): number {
    this.pruneExpiredVerifications();
    const state = this.pendingVerifications.get(email.toLowerCase());
    return state
      ? Math.max(0, Math.floor((this.pendingExpiry(state) - Date.now()) / 1000))
      : 0;
  }

  private pendingExpiry(state: EmailCodeState): number {
    return state.artifact
      ? (state.retainUntil ?? state.artifact.expiresAt)
      : state.expiresAt;
  }

  /**
   * Clear pending verification state
   */
  async clearPendingVerification(email: string): Promise<void> {
    this.pendingVerifications.delete(email.toLowerCase());
    await this.persistPending();
  }

  // ==========================================================================
  // Private helpers
  // ==========================================================================

  /**
   * Validate email format
   */
  private assertCurrent(generation: number): void {
    if (generation !== this.generation)
      throw new AuthrimError("invalid_state", "The email attempt was cleared");
  }

  private isValidEmail(email: string): boolean {
    // Simple email validation regex
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    return emailRegex.test(email);
  }
}
