/**
 * Direct Authentication API for Browser
 *
 * BetterAuth スタイルのシンプルで直感的な認証 API
 */

import type {
  DirectAuthClient,
  DirectAuthClientConfig,
  PasskeyAuth,
  EmailCodeAuth,
  SocialAuth,
  SessionAuth,
} from "@authrim/core";
import { DPoPManager } from "@authrim/core";

import { PasskeyAuthImpl } from "./passkey.js";
import { EmailCodeAuthImpl } from "./email-code.js";
import { SocialAuthImpl } from "./social.js";
import { SessionAuthImpl } from "./session.js";
import { BrowserHttpClient } from "../providers/http.js";
import { BrowserCryptoProvider } from "../providers/crypto.js";
import {
  createBrowserStorage,
  type BrowserStorageOptions,
} from "../providers/storage.js";

// Re-export implementations
export { PasskeyAuthImpl, type PasskeyAuthOptions } from "./passkey.js";
export { EmailCodeAuthImpl, type EmailCodeAuthOptions } from "./email-code.js";
export { SocialAuthImpl, type SocialAuthOptions } from "./social.js";
export { SessionAuthImpl, type SessionManagerOptions } from "./session.js";

/**
 * Browser-specific Direct Auth client configuration
 */
export interface BrowserDirectAuthConfig extends DirectAuthClientConfig {
  /** Tenant id used to scope browser DPoP key material when known. */
  tenantId?: string;
  /**
   * Storage options
   *
   * デフォルト: memory
   * access token reload persistence は明示的な 'sessionStorage' opt-in のみ。
   */
  storage?: BrowserStorageOptions;
}

/**
 * Extended Passkey auth with browser-specific methods
 */
export interface BrowserPasskeyAuth extends PasskeyAuth {
  /** Cancel conditional UI (autofill) */
  cancelConditionalUI(): void;
}

/**
 * Extended Email code auth with browser-specific methods
 */
export interface BrowserEmailCodeAuth extends EmailCodeAuth {
  /** Check if there's a pending verification for an email */
  hasPendingVerification(email: string): boolean;
  /** Get remaining time for pending verification (in seconds) */
  getRemainingTime(email: string): number;
  /** Clear pending verification state */
  clearPendingVerification(email: string): Promise<void>;
}

/**
 * Extended Social auth with browser-specific methods
 */
export interface BrowserSocialAuth extends SocialAuth {
  /** Check if current URL has callback parameters */
  hasCallbackParams(): boolean;
  /** Get supported providers */
  getSupportedProviders(): Array<
    "google" | "github" | "apple" | "microsoft" | "facebook"
  >;
}

/**
 * Extended Session auth with browser-specific methods
 */
export interface BrowserSessionAuth extends SessionAuth {
  /** Get current user */
  getUser(): Promise<import("@authrim/core").User | null>;
  /** Refresh session */
  refresh(): Promise<import("@authrim/core").Session | null>;
  /** Check if user is authenticated */
  isAuthenticated(): Promise<boolean>;
  /** Clear session cache */
  clearCache(): void;
}

/**
 * Browser Direct Auth client interface
 */
export interface BrowserDirectAuthClient extends DirectAuthClient {
  passkey: BrowserPasskeyAuth;
  emailCode: BrowserEmailCodeAuth;
  social: BrowserSocialAuth;
  session: BrowserSessionAuth;
}

/**
 * Create a Direct Auth client for browser
 *
 * BetterAuth スタイルの使いやすい認証クライアント
 *
 * @param config - Client configuration
 * @returns Direct Auth client
 *
 * @example
 * ```typescript
 * const auth = createDirectAuthClient({
 *   issuer: 'https://auth.example.com',
 *   clientId: 'your-client-id',
 * });
 *
 * // Passkey login
 * const result = await auth.passkey.login();
 *
 * // Email OTP
 * await auth.emailCode.send('user@example.com');
 * const result = await auth.emailCode.verify('user@example.com', '123456');
 *
 * // Social Login (Popup)
 * const result = await auth.social.loginWithPopup('google');
 *
 * // Session check
 * const session = await auth.session.get();
 * ```
 */
export function createDirectAuthClient(
  config: BrowserDirectAuthConfig,
): BrowserDirectAuthClient {
  // Initialize providers
  const http = new BrowserHttpClient();
  const crypto = new BrowserCryptoProvider({
    issuer: config.issuer,
    clientId: config.clientId,
    tenantId: config.tenantId,
  });
  const dpopManager = new DPoPManager(crypto, { algorithm: "ES256" });
  const storage = createBrowserStorage(config.storage);

  // Create session manager first (needed for token exchange)
  const sessionManager = new SessionAuthImpl({
    issuer: config.issuer,
    clientId: config.clientId,
    http,
    tokenStorage:
      config.storage?.storage === "sessionStorage"
        ? "sessionStorage"
        : "memory",
    tokenRequestDPoP: {
      required: true,
      async generateProof(nonce?: string) {
        await dpopManager.initialize();
        return dpopManager.generateProof(
          "POST",
          `${config.issuer.replace(/\/$/, "")}/token`,
          { nonce },
        );
      },
      handleNonce(nonce: string) {
        dpopManager.handleNonceResponse(nonce);
      },
    },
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
      undefined,
      providerId,
    );
  };

  // Create auth implementations
  const passkeyAuth = new PasskeyAuthImpl({
    issuer: config.issuer,
    clientId: config.clientId,
    http,
    crypto,
    exchangeToken: (artifact, verifier) => exchangeToken(artifact, verifier),
  });

  const emailCodeAuth = new EmailCodeAuthImpl({
    issuer: config.issuer,
    clientId: config.clientId,
    http,
    crypto,
    exchangeToken: (artifact, verifier) => exchangeToken(artifact, verifier),
  });

  const socialAuth = new SocialAuthImpl({
    issuer: config.issuer,
    clientId: config.clientId,
    crypto,
    storage,
    exchangeToken,
  });

  return {
    passkey: passkeyAuth as BrowserPasskeyAuth,
    emailCode: emailCodeAuth as BrowserEmailCodeAuth,
    social: socialAuth as BrowserSocialAuth,
    session: sessionManager as BrowserSessionAuth,
  };
}

// Re-export types from core
export type {
  // Common
  SocialProvider,
  MfaMethod,
  User,
  Session,
  NextAction,
  AuthResult,
  DirectAuthError,
  // Passkey
  PasskeyLoginOptions,
  PasskeySignUpOptions,
  PasskeyRegisterOptions,
  PasskeyCredential,
  // Email Code
  EmailCodeSendOptions,
  EmailCodeSendResult,
  EmailCodeVerifyOptions,
  // Social
  SocialLoginOptions,
  // Session
  DirectAuthLogoutOptions,
  // SDK Interface
  DirectAuthClientConfig,
  PasskeyAuth,
  EmailCodeAuth,
  SocialAuth,
  SessionAuth,
  DirectAuthClient,
} from "@authrim/core";
