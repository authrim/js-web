import {
  AuthrimError,
  type AuthResult,
  type Session,
  type User,
} from "@authrim/core";

export type DirectAuthChannel = "browser" | "native" | "server";

export interface DirectAuthArtifactResponse {
  direct_auth_artifact: string;
  expires_in: number;
}

/** Keep server validation/policy details at the public SDK error boundary. */
export function directAuthResponseError(
  response: { status: number; data?: unknown },
  fallback: string,
): AuthrimError {
  const data =
    response.data &&
    typeof response.data === "object" &&
    !Array.isArray(response.data)
      ? (response.data as Record<string, unknown>)
      : {};
  const error = AuthrimError.fromOAuthError({
    error:
      typeof data.error === "string"
        ? data.error
        : response.status >= 500
          ? "temporarily_unavailable"
          : "invalid_response",
    error_description:
      typeof data.error_description === "string"
        ? data.error_description
        : fallback,
    error_uri: typeof data.error_uri === "string" ? data.error_uri : undefined,
    httpStatus: response.status,
    publicCode:
      typeof data.error_code === "string" ? data.error_code : undefined,
  });
  return new AuthrimError(error.code, error.message, {
    errorUri: error.errorUri,
    details: {
      ...error.details,
      field: data.field,
      problem: data.problem ?? data.reason,
      category: data.category,
      action: data.action,
      interactionId: data.interaction_id,
    },
  });
}

export function requireDirectAuthArtifactResponse(
  data: unknown,
): DirectAuthArtifactResponse {
  if (
    data &&
    typeof data === "object" &&
    typeof (data as DirectAuthArtifactResponse).direct_auth_artifact ===
      "string" &&
    typeof (data as DirectAuthArtifactResponse).expires_in === "number"
  ) {
    return data as DirectAuthArtifactResponse;
  }

  throw new AuthrimError(
    "legacy_endpoint_not_supported",
    "Legacy Direct Auth auth_code responses are not supported; update the Authrim server to return direct_auth_artifact.",
  );
}

export interface DirectAuthTokenRequestPhase1 {
  grant_type: "urn:authrim:params:oauth:grant-type:direct-auth-finish";
  direct_auth_artifact: string;
  client_id: string;
  code_verifier: string;
  channel: DirectAuthChannel;
  provider_id?: string;
  resource?: string | string[];
}

export interface DirectAuthTokenResponsePhase1 {
  token_type: "Bearer" | "DPoP" | string;
  access_token: string;
  expires_in: number;
  refresh_token?: string;
  refresh_token_expires_in?: number;
  refresh_token_expires_at_unix?: number;
  id_token?: string;
  scope?: string;
  device_secret?: string;
}

export interface TokenOrSessionResult {
  session?: Session;
  user?: User;
  tokens?: DirectAuthTokenResponsePhase1;
}

export type AuthResultWithTokens = AuthResult & {
  tokens?: DirectAuthTokenResponsePhase1;
};

/** Non-secret attempt correlation used only when recovering an uncertain cookie exchange. */
export interface DirectAuthExchangeRecovery {
  transactionId: string;
  /** Probe a matching Cookie only; an expired artifact must never be posted. */
  recoveryOnly?: boolean;
}

/**
 * Per-invocation operation context threaded explicitly from auth entry points to event emission
 * so concurrent authentication attempts never overwrite each other's correlation IDs (U-02).
 */
export interface AuthenticationOperationContext {
  readonly operationId: string;
  readonly generation: number;
}
