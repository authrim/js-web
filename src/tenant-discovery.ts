import { AuthrimError } from "@authrim/core";
import { BrowserHttpClient } from "./providers/http.js";

export type TenantDiscoveryMode =
  "email" | "tenant_code" | "tenant_slug" | "invite_token" | "app_hint";

export interface TenantDiscoveryClientOptions {
  baseUrl?: string;
  endpoint?: string;
  http?: BrowserHttpClient;
  trustedLoginOrigins?: string[];
}

export interface TenantDiscoveryInput {
  email?: string;
  domain?: string;
  tenantId?: string;
  tenantSlug?: string;
  tenantCode?: string;
  inviteToken?: string;
  appHint?: string;
  currentHost?: string;
}

export interface DiscoveredTenant {
  tenantId: string;
  issuer: string;
  loginUrl: string;
  displayName?: string;
  logoUrl?: string | null;
  source?: string;
  tenantCode?: string;
  raw: Record<string, unknown>;
}

export type TenantDiscoveryResult =
  | {
      status: "resolved";
      tenant: DiscoveredTenant;
      raw: Record<string, unknown>;
    }
  | {
      status: "multiple";
      tenants: DiscoveredTenant[];
      raw: Record<string, unknown>;
    }
  | {
      status: "manual_required";
      methods: string[];
      allowManualTenantEntry: boolean;
      raw: Record<string, unknown>;
    }
  | { status: "not_found"; code: string; raw: Record<string, unknown> };

interface RawDiscoveryCandidate {
  tenant_id: string;
  tenant_code?: string;
  display_name?: string;
  logo_url?: string | null;
  login_url: string;
  source?: string;
  [key: string]: unknown;
}

interface RawDiscoveryResponse {
  result: string;
  candidate?: RawDiscoveryCandidate;
  candidates?: RawDiscoveryCandidate[];
  methods?: string[];
  allow_manual_tenant_entry?: boolean;
  code?: string;
  [key: string]: unknown;
}

export class TenantDiscoveryClient {
  private readonly http: BrowserHttpClient;
  private readonly baseUrl?: string;
  private readonly endpoint: string;
  private readonly trustedLoginOrigins: string[];

  constructor(options: TenantDiscoveryClientOptions = {}) {
    this.http = options.http ?? new BrowserHttpClient();
    this.baseUrl = options.baseUrl
      ? normalizeBaseUrl(options.baseUrl)
      : undefined;
    this.endpoint = options.endpoint ?? "/api/auth/discovery";
    this.trustedLoginOrigins = (options.trustedLoginOrigins ?? []).map(
      normalizeOrigin,
    );
  }

  async discover(input: TenantDiscoveryInput): Promise<TenantDiscoveryResult> {
    const request = buildDiscoveryRequest(input);
    const endpoint = this.resolveEndpoint(input.currentHost);
    const response = await this.http.fetch<RawDiscoveryResponse>(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
      },
      body: JSON.stringify(request),
    });
    if (!response.ok) {
      throw new AuthrimError(
        "discovery_error",
        `Tenant discovery failed: ${response.status}`,
      );
    }
    return normalizeDiscoveryResponse(
      response.data,
      new Set([normalizeOrigin(endpoint), ...this.trustedLoginOrigins]),
    );
  }

  private resolveEndpoint(currentHost?: string): string {
    if (/^https?:\/\//i.test(this.endpoint)) return this.endpoint;
    const baseUrl =
      this.baseUrl ?? (currentHost ? normalizeBaseUrl(currentHost) : undefined);
    if (!baseUrl) {
      throw new AuthrimError(
        "configuration_error",
        "Tenant discovery requires baseUrl or currentHost",
      );
    }
    return `${baseUrl}${this.endpoint.startsWith("/") ? "" : "/"}${this.endpoint}`;
  }
}

export function buildDiscoveryRequest(input: TenantDiscoveryInput): {
  mode: TenantDiscoveryMode;
  value: string;
} {
  if (input.email?.trim()) return { mode: "email", value: input.email.trim() };
  if (input.domain?.trim())
    return { mode: "email", value: input.domain.trim().replace(/^@/, "") };
  if (input.tenantCode?.trim())
    return { mode: "tenant_code", value: input.tenantCode.trim() };
  if (input.tenantId?.trim())
    return { mode: "tenant_slug", value: input.tenantId.trim() };
  if (input.tenantSlug?.trim())
    return { mode: "tenant_slug", value: input.tenantSlug.trim() };
  if (input.inviteToken?.trim())
    return { mode: "invite_token", value: input.inviteToken.trim() };
  if (input.appHint?.trim())
    return { mode: "app_hint", value: input.appHint.trim() };
  throw new AuthrimError(
    "configuration_error",
    "Tenant discovery input is required",
  );
}

function normalizeDiscoveryResponse(
  response: RawDiscoveryResponse,
  trustedLoginOrigins: Set<string>,
): TenantDiscoveryResult {
  const raw = response as Record<string, unknown>;
  if (response.result === "resolved" && response.candidate) {
    return {
      status: "resolved",
      tenant: normalizeCandidate(response.candidate, trustedLoginOrigins),
      raw,
    };
  }
  if (response.result === "multiple" && response.candidates) {
    return {
      status: "multiple",
      tenants: response.candidates.map((candidate) =>
        normalizeCandidate(candidate, trustedLoginOrigins),
      ),
      raw,
    };
  }
  if (response.result === "manual_required") {
    return {
      status: "manual_required",
      methods: response.methods ?? [],
      allowManualTenantEntry: response.allow_manual_tenant_entry === true,
      raw,
    };
  }
  if (response.result === "not_found") {
    return { status: "not_found", code: response.code ?? "not_found", raw };
  }
  throw new AuthrimError(
    "discovery_error",
    "Unexpected tenant discovery response",
  );
}

function normalizeCandidate(
  candidate: RawDiscoveryCandidate,
  trustedLoginOrigins: Set<string>,
): DiscoveredTenant {
  const loginUrl = validateLoginUrl(candidate.login_url, trustedLoginOrigins);
  return {
    tenantId: candidate.tenant_id,
    tenantCode: candidate.tenant_code,
    issuer: inferIssuerFromLoginUrl(loginUrl),
    loginUrl,
    displayName: candidate.display_name,
    logoUrl: candidate.logo_url,
    source: candidate.source,
    raw: candidate as Record<string, unknown>,
  };
}

function normalizeBaseUrl(value: string): string {
  return (/^https?:\/\//i.test(value) ? value : `https://${value}`).replace(
    /\/+$/,
    "",
  );
}

function normalizeOrigin(value: string): string {
  return new URL(value).origin;
}

function validateLoginUrl(
  loginUrl: string,
  trustedLoginOrigins: Set<string>,
): string {
  let url: URL;
  try {
    url = new URL(loginUrl);
  } catch {
    throw new AuthrimError(
      "discovery_error",
      "Invalid tenant discovery login URL",
    );
  }

  if (url.protocol !== "https:" && !isLocalHttpOrigin(url)) {
    throw new AuthrimError(
      "discovery_error",
      "Invalid tenant discovery login URL protocol",
    );
  }

  if (!trustedLoginOrigins.has(url.origin)) {
    throw new AuthrimError(
      "discovery_error",
      "Tenant discovery login URL has untrusted origin",
    );
  }

  return url.toString();
}

function isLocalHttpOrigin(url: URL): boolean {
  return (
    url.protocol === "http:" &&
    (url.hostname === "localhost" || url.hostname === "127.0.0.1")
  );
}

function inferIssuerFromLoginUrl(loginUrl: string): string {
  const url = new URL(loginUrl);
  return `${url.protocol}//${url.host}`;
}
