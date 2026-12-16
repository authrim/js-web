import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { webcrypto } from "node:crypto";
import { decodeJwt } from "@authrim/core";
import { createAuthrim } from "../../src/authrim.js";
import { createBrowserJwtVerifier } from "../../src/providers/jwt.js";
import { BrowserHttpClient } from "../../src/providers/http.js";
import { parseWindowName } from "../../src/auth/window-name.js";
import { createFakeIndexedDB } from "../helpers/indexeddb.js";

const issuer = "https://auth.example.com";
const api = "https://api.example.com";
const clientId = "web-app";
const config = {
  issuer,
  clientId,
  resource: api,
  redirectUri: "https://app.example.com/callback",
};
const json = (
  value: unknown,
  status = 200,
  headers: Record<string, string> = {},
) =>
  new Response(JSON.stringify(value), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
const encode = (value: unknown) =>
  Buffer.from(JSON.stringify(value)).toString("base64url");
const session = {
  id: "session-1",
  userId: "user-1",
  createdAt: new Date().toISOString(),
  expiresAt: new Date(Date.now() + 3600000).toISOString(),
};
const user = {
  id: "user-1",
  email: "user@example.com",
  authrim_roles: ["reader"],
};

describe("Web with real Core package", () => {
  let flowMethods: string[];
  let additionalFlowSteps: boolean;
  let flowVisit: string;
  let flowState: string;
  let flowStep: string;
  let flowAuthenticated: boolean;
  let flowKind: "login" | "registration";
  let key: CryptoKeyPair;
  let jwk: JsonWebKey;
  let subject = "pairwise-user";
  let nonce = "";
  let tokenNumber = 0;
  let requireNonce = false;
  let nonceChallenged = false;
  let lastThumbprintKey = "";
  const requests: {
    url: string;
    headers: Headers;
    body: URLSearchParams | null;
  }[] = [];
  const claims = {
    authrim_roles: ["reader"],
    authrim_scoped_roles: [
      { name: "editor", scope: "group", scopeTarget: "team-1" },
    ],
    authrim_scoped_permissions: [
      {
        permission: "documents:read",
        scope_type: "group",
        scope_target: "team-1",
      },
    ],
    authrim_groups: [{ id: "team-1", key: "team", name: "Team", kind: "team" }],
    authrim_resource_permissions: ["documents:42:read"],
  };

  async function sign(payload: Record<string, unknown>) {
    const input = `${encode({ alg: "ES256", kid: "issuer-key", typ: "JWT" })}.${encode(payload)}`;
    const signature = await webcrypto.subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      key.privateKey,
      new TextEncoder().encode(input),
    );
    return `${input}.${Buffer.from(signature).toString("base64url")}`;
  }

  beforeEach(async () => {
    requests.length = 0;
    flowMethods = ["passkey", "mail_otp"];
    additionalFlowSteps = false;
    flowVisit = "visit-1";
    flowState = "active";
    flowStep = "auth";
    flowAuthenticated = false;
    flowKind = "login";
    tokenNumber = 0;
    subject = "pairwise-user";
    nonce = "";
    requireNonce = false;
    nonceChallenged = false;
    lastThumbprintKey = "";
    sessionStorage.clear();
    localStorage.clear();
    vi.stubGlobal("crypto", webcrypto);
    vi.stubGlobal("indexedDB", createFakeIndexedDB());
    key = (await webcrypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as unknown as CryptoKeyPair;
    jwk = {
      ...(await webcrypto.subtle.exportKey("jwk", key.publicKey)),
      kid: "issuer-key",
      alg: "ES256",
      use: "sig",
    } as JsonWebKey;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
        const url = input instanceof Request ? input.url : String(input);
        const headers = new Headers(
          init.headers ??
            (input instanceof Request ? input.headers : undefined),
        );
        const body =
          typeof init.body === "string" ? new URLSearchParams(init.body) : null;
        requests.push({ url, headers, body });
        if (url.endsWith("/flow-interaction-1/authenticate")) {
          expect(headers.get("DPoP")).toBeTruthy();
          const proof = JSON.parse(String(init.body));
          expect(proof.client_id).toBe(clientId);
          expect(proof.direct_auth_artifact).toBeTruthy();
          flowAuthenticated = true;
          return json({
            flow_authorization: "flow_auth:proof-1",
            expires_in: 600,
          });
        }
        if (url.endsWith("/flow-interaction-1/submit")) {
          expect(flowAuthenticated).toBe(true);
          expect(headers.get("X-Authrim-Flow-Authorization")).toBe(
            "flow_auth:proof-1",
          );
          expect(headers.get("DPoP")).toBeTruthy();
          flowStep =
            additionalFlowSteps && flowStep === "auth" ? "consent" : "complete";
          flowState = flowStep === "complete" ? "completed" : "active";
          return json({
            schema_version: "authrim.login_ui.contract.v1",
            interaction: {
              id: "flow-interaction-1",
              state: flowState,
              current_step_id: flowStep === "complete" ? null : flowStep,
              current_visit_id: flowVisit,
            },
            step:
              flowStep === "consent"
                ? {
                    id: "consent",
                    source_node_id: "consent",
                    component: "consent_policy",
                    render: true,
                  }
                : null,
            completed: flowState === "completed",
            output: null,
            ...(flowState === "completed"
              ? {
                  authentication: {
                    direct_auth_artifact: "completed-artifact",
                    expires_in: 60,
                  },
                }
              : {}),
          });
        }
        if (url.endsWith("/flow-interaction-1/cancel")) return json({});
        if (url.endsWith("/api/v1/login/interactions/start")) {
          const request = JSON.parse(String(init.body));
          if (!request.resume_interaction_id) flowKind = request.flow_kind;
          if (request.resume_interaction_id) {
            expect(request).toMatchObject({
              resume_interaction_id: "flow-interaction-1",
              contract_hash: "hash-1",
              signature: "sig-1",
            });
          } else expect(request.client_id).toBe(clientId);
          return json({
            schema_version: "authrim.login_ui.contract.v1",
            interaction: {
              id: "flow-interaction-1",
              state: flowState,
              flow_id: "flow-1",
              flow_version_id: "version-1",
              current_node_id: flowStep,
              current_step_id: flowState === "completed" ? null : flowStep,
              current_visit_id: flowVisit,
              expires_at: Math.floor(Date.now() / 1000) + 600,
            },
            contract: {
              flow_kind: flowKind,
              ui: {
                steps: [
                  {
                    id: "auth",
                    source_node_id: "auth",
                    component:
                      flowKind === "registration"
                        ? "registration_method_selector"
                        : "authentication_method_selector",
                    render: true,
                    config: { output_handles: flowMethods },
                  },
                  ...(additionalFlowSteps
                    ? [
                        {
                          id: "consent",
                          source_node_id: "consent",
                          component: "consent_policy",
                          render: true,
                        },
                      ]
                    : []),
                ],
              },
            },
            contract_hash: "hash-1",
            signature: "sig-1",
            expires_in: 600,
            resumed: !!request.resume_interaction_id,
            ...(flowState === "completed"
              ? { output: { action: "complete" } }
              : {}),
            ...(flowState === "completed"
              ? {
                  authentication: {
                    direct_auth_artifact: "completed-artifact",
                    expires_in: 60,
                  },
                }
              : {}),
          });
        }
        if (url.endsWith("/.well-known/openid-configuration"))
          return json({
            issuer,
            authorization_endpoint: `${issuer}/authorize`,
            token_endpoint: `${issuer}/token`,
            userinfo_endpoint: `${issuer}/userinfo`,
            jwks_uri: `${issuer}/jwks`,
            response_types_supported: ["code"],
            subject_types_supported: ["public"],
            id_token_signing_alg_values_supported: ["ES256"],
            code_challenge_methods_supported: ["S256"],
            dpop_signing_alg_values_supported: ["ES256"],
            authorization_response_iss_parameter_supported: true,
          });
        if (url.endsWith("/jwks")) return json({ keys: [jwk] });
        if (url.endsWith("/userinfo")) {
          expect(
            decodeJwt(headers.get("Authorization")!.split(" ")[1]).payload.aud,
          ).toBe(`${issuer}/userinfo`);
          return json({
            sub: subject,
            email: "user@example.com",
            name: "Example",
            email_verified: true,
            ...claims,
          });
        }

        if (url.endsWith("/api/v1/auth/direct/email-code/send"))
          return json({
            attempt_id: "attempt-1",
            expires_in: 300,
            masked_email: "u***@example.com",
          });
        if (url.endsWith("/api/v1/auth/direct/email-code/verify"))
          return json({
            direct_auth_artifact: "direct-artifact",
            expires_in: 60,
          });
        if (url.endsWith("/me/devices")) {
          expect(headers.get("Authorization")).toMatch(/^DPoP /);
          expect(headers.get("DPoP")).toBeTruthy();
          return json({ devices: [] });
        }

        if (url === `${issuer}/token`) {
          const proof = headers.get("DPoP");
          expect(proof).toBeTruthy();
          const decoded = decodeJwt(proof!);
          const publicKey = decoded.header.jwk as JsonWebKey;
          const keyIdentity = JSON.stringify(publicKey);
          if (lastThumbprintKey) expect(keyIdentity).toBe(lastThumbprintKey);
          lastThumbprintKey = keyIdentity;
          const verifyKey = await webcrypto.subtle.importKey(
            "jwk",
            publicKey,
            { name: "ECDSA", namedCurve: "P-256" },
            false,
            ["verify"],
          );
          expect(
            await webcrypto.subtle.verify(
              { name: "ECDSA", hash: "SHA-256" },
              verifyKey,
              Buffer.from(proof!.split(".")[2], "base64url"),
              new TextEncoder().encode(proof!.split(".").slice(0, 2).join(".")),
            ),
          ).toBe(true);
          if (requireNonce && !nonceChallenged) {
            nonceChallenged = true;
            return json({ error: "use_dpop_nonce" }, 400, {
              "DPoP-Nonce": "as-nonce",
            });
          }
          if (requireNonce) expect(decoded.payload.nonce).toBe("as-nonce");
          const now = Math.floor(Date.now() / 1000);
          const audience = body?.get("resource") ?? api;
          const accessToken = await sign({
            iss: issuer,
            sub: subject,
            aud: audience,
            tenant_id: "tenant-1",
            exp: now + 3600,
            iat: now,
            jti: `token-${++tokenNumber}`,
            ...claims,
          });
          return json({
            access_token: accessToken,
            token_type: "DPoP",
            expires_in: 3600,
            refresh_token: "refresh-1",
            ...(body?.get("grant_type") === "authorization_code" && {
              id_token: await sign({
                iss: issuer,
                sub: subject,
                aud: clientId,
                iat: now,
                exp: now + 3600,
                nonce,
              }),
            }),
            ...(body?.get("grant_type")?.includes("token-exchange") && {
              issued_token_type:
                "urn:ietf:params:oauth:token-type:access_token",
            }),
          });
        }
        if (
          url === `${issuer}/api/check` ||
          url === `${issuer}/api/check/batch`
        ) {
          expect(headers.get("Authorization")).toMatch(/^DPoP /);
          const payload = JSON.parse(String(init.body));
          const result = (permission: unknown) => {
            const input =
              typeof permission === "string"
                ? permission
                : JSON.stringify(permission);
            const via = input.includes("rbac")
              ? "role"
              : input.includes("abac")
                ? "computed"
                : "rebac";
            return {
              allowed: !input.includes("denied"),
              final_decision: input.includes("denied") ? "deny" : "allow",
              resolved_via: [via],
            };
          };
          if (payload.checks)
            return json({
              results: payload.checks.map((v: { permission: unknown }) =>
                result(v.permission),
              ),
              summary: {
                total: payload.checks.length,
                allowed: payload.checks.length,
                denied: 0,
              },
            });
          expect(Object.keys(payload)).toEqual(["permission"]);
          return json(result(payload.permission));
        }
        if (url.endsWith("/authrim/session"))
          return json({ error: "no_session" }, 401);
        if (url.includes("/api/v1/auth/direct/session"))
          return json({ session, user });
        if (url.includes("/api/v1/auth/direct/logout"))
          return json({ success: true });
        if (url.startsWith(api)) return json({ ok: true });
        throw new Error(`Unexpected test request: ${url}`);
      }),
    );
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  async function login() {
    const auth = await createAuthrim(config);
    const authorization = await auth.oauth.buildAuthorizationUrl();
    const params = new URL(authorization.url).searchParams;
    nonce = params.get("nonce")!;
    const result = await auth.handleCallback(
      `${config.redirectUri}?code=code&state=${params.get("state")}&iss=${encodeURIComponent(issuer)}`,
    );
    expect(result.error).toBeNull();
    return auth;
  }

  it("restores PKCE after a new page instance without persisting tokens, then shares session/fetch/logout", async () => {
    const first = await createAuthrim(config);
    const authorization = await first.oauth.buildAuthorizationUrl();
    const params = new URL(authorization.url).searchParams;
    nonce = params.get("nonce")!;
    expect(params.get("code_challenge_method")).toBe("S256");
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(1);
    const auth = await createAuthrim(config);
    const callback = `${config.redirectUri}?code=code&state=${params.get("state")}&iss=${encodeURIComponent(issuer)}`;
    expect((await auth.handleCallback(callback)).error).toBeNull();
    expect(sessionStorage.length).toBe(0);
    expect((await auth.session.get()).data?.user).toMatchObject({
      ...user,
      id: "pairwise-user",
    });
    expect((await auth.fetch(`${api}/documents/42`)).status).toBe(200);
    const apiCall = requests.find((r) => r.url === `${api}/documents/42`)!;
    expect(apiCall.headers.get("Authorization")).toMatch(/^DPoP /);
    expect(decodeJwt(apiCall.headers.get("DPoP")!).payload.ath).toBeTruthy();
    expect((await auth.handleCallback(callback)).error?.code).toBe(
      "invalid_state",
    );
    await auth.signOut();
    await expect(auth.fetch(`${api}/documents/42`)).rejects.toMatchObject({
      code: "no_tokens",
    });
  });

  it("normalizes scoped RBAC and calls the same self Check API for RBAC, ABAC and ReBAC", async () => {
    const auth = await login();
    const snapshot = await auth.authorization.get();
    expect(snapshot.error).toBeNull();
    expect(snapshot.data).toMatchObject({
      source: "access_token",
      subject: "pairwise-user",
      scopedRoles: claims.authrim_scoped_roles,
      scopedPermissions: claims.authrim_scoped_permissions,
      groups: claims.authrim_groups,
    });
    expect(snapshot.data?.permissions).toBeUndefined();
    for (const [permission, via] of [
      ["documents:rbac:read", "role"],
      ["documents:abac:read", "computed"],
      ["documents:rebac:read", "rebac"],
    ]) {
      const result = await auth.authorization.check(permission);
      expect(result.data).toMatchObject({ allowed: true, resolvedVia: [via] });
    }
    expect(
      (await auth.authorization.check("documents:denied:read")).data?.allowed,
    ).toBe(false);
    const exchange = requests.find((r) =>
      r.body?.get("grant_type")?.includes("token-exchange"),
    );
    expect(exchange?.body?.get("resource")).toBe(issuer);
    expect(
      (
        await auth.authorization.checkBatch([
          "documents:rbac:read",
          "documents:abac:read",
        ])
      ).data?.results,
    ).toHaveLength(2);
    await expect(
      auth.fetch("https://untrusted.example/steal"),
    ).rejects.toMatchObject({ code: "origin_not_allowed" });
  });

  it("shares Direct Auth tokens with session, protected devices and application fetch", async () => {
    const auth = await createAuthrim({
      ...config,
      scopes: ["openid", "email"],
      browserRefreshTokenPolicy: "dpop_bound",
    });
    expect((await auth.emailCode.send("user@example.com")).error).toBeNull();
    const events: string[] = [];
    auth.on("auth:login", () => events.push("login"));
    const verified = await auth.emailCode.verify("user@example.com", "123456");
    expect(verified.error).toBeNull();
    expect(events).toEqual(["login"]);
    const tokenRequest = requests.find((r) => r.url.endsWith("/token"))!;
    expect(tokenRequest.body?.get("resource")).toBe(api);
    expect(tokenRequest.body?.get("scope")).toBe("openid email offline_access");
    expect((await auth.session.get()).data?.user?.id).toBe("pairwise-user");
    expect((await auth.devices.list()).data?.devices).toEqual([]);
    expect((await auth.fetch(`${api}/direct`)).ok).toBe(true);
  });

  it("binds a proxied Flow proof to the issuer path rather than the proxy path", async () => {
    const original = globalThis.fetch;
    const prefixedIssuer = `${issuer}/tenant`;
    let checked = false;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) => {
        const url = String(input);
        if (url.endsWith("/authenticate")) {
          const proof = new Headers(init?.headers).get("DPoP");
          expect(decodeJwt(proof!).payload.htu).toBe(
            `${prefixedIssuer}/api/v1/login/interactions/flow-interaction-1/authenticate`,
          );
          checked = true;
          return json({ error: "temporarily_unavailable" }, 503);
        }
        return original(url.replace(`${issuer}/tenant`, issuer), init);
      }),
    );
    const auth = await createAuthrim({
      ...config,
      issuer: prefixedIssuer,
      serverSession: { flowEndpoint: "/runtime" },
    });
    expect((await auth.emailCode.send("user@example.com")).error).toBeNull();
    expect(
      (await auth.emailCode.verify("user@example.com", "123456")).error?.error,
    ).toBe("temporarily_unavailable");
    expect(checked).toBe(true);
  });

  it("uses the active RP registration for shared email-code methods without a second type option", async () => {
    const auth = await createAuthrim(config);
    expect((await auth.flow.start({ kind: "registration" })).error).toBeNull();
    expect(
      (
        await auth.emailCode.send("user@example.com", {
          humanVerificationResponse: "signup-proof",
        })
      ).error,
    ).toBeNull();
    const sent = requests.find((r) => r.url.endsWith("/email-code/send"));
    expect(sent?.headers.get("X-Authrim-Human-Verification-Action")).toBe(
      "signup",
    );
    expect((await auth.flow.get()).data?.contract.flow_kind).toBe(
      "registration",
    );
  });

  it("refuses a method disabled by the service contract before sending an email or requesting a token", async () => {
    flowMethods = ["passkey"];
    const auth = await createAuthrim(config);
    const result = await auth.emailCode.send("user@example.com");
    expect(result.error).toMatchObject({ error: "access_denied", status: 403 });
    expect(
      requests.some(
        (r) => r.url.includes("/email-code/") || r.url.endsWith("/token"),
      ),
    ).toBe(false);
    expect((await auth.flow.get()).data?.step?.config?.output_handles).toEqual([
      "passkey",
    ]);
  });

  it("binds the Passkey ceremony and token redemption to the service interaction", async () => {
    flowMethods = ["passkey"];
    Object.defineProperty(window, "PublicKeyCredential", {
      value: class {},
      configurable: true,
    });
    const credential = {
      id: "credential-1",
      rawId: new Uint8Array([1]).buffer,
      type: "public-key",
      response: {
        clientDataJSON: new Uint8Array([1]).buffer,
        authenticatorData: new Uint8Array([2]).buffer,
        signature: new Uint8Array([3]).buffer,
        userHandle: null,
      },
      getClientExtensionResults: () => ({}),
    };
    const get = vi.fn(async () => credential);
    vi.stubGlobal("navigator", {
      credentials: { get },
      userAgent: navigator.userAgent,
    });
    const original = globalThis.fetch;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) => {
        const url = String(input);
        if (url.includes("/passkey/login/")) {
          expect(
            new Headers(init?.headers).get("X-Authrim-Interaction-Id"),
          ).toBe("flow-interaction-1");
          return url.endsWith("/start")
            ? json({
                challenge_id: "pk-1",
                options: {
                  challenge: "AQ",
                  rpId: "app.example.com",
                  allowCredentials: [],
                },
              })
            : json({ direct_auth_artifact: "pk-artifact", expires_in: 60 });
        }
        return original(input, init);
      }),
    );
    const auth = await createAuthrim(config);
    const result = await auth.passkey.login();
    expect(result.error).toBeNull();
    expect(get).toHaveBeenCalledOnce();
    expect(
      requests
        .find((r) => r.url.endsWith("/token"))
        ?.body?.get("direct_auth_artifact"),
    ).toBe("completed-artifact");
  });

  it("does not open a provider popup when social login is absent from the service contract", async () => {
    flowMethods = ["passkey"];
    const open = vi.spyOn(window, "open");
    const auth = await createAuthrim(config);
    expect((await auth.social.loginWithPopup("google")).error?.error).toBe(
      "access_denied",
    );
    expect(open).not.toHaveBeenCalled();
  });

  it.each(["login", "registration"] as const)(
    "carries a social popup's %s interaction through provider start and redemption",
    async (kind) => {
      flowMethods = ["google"];
      const open = vi
        .spyOn(window, "open")
        .mockReturnValue({
          closed: false,
          close: vi.fn(),
        } as unknown as Window);
      const auth = await createAuthrim(config);
      if (kind === "registration")
        expect((await auth.flow.start({ kind })).error).toBeNull();
      const result = auth.social.loginWithPopup("google");
      await vi.waitFor(() => expect(open).toHaveBeenCalledOnce());
      expect(
        new URL(String(open.mock.calls[0][0])).searchParams.get(
          "runtime_interaction_id",
        ),
      ).toBe("flow-interaction-1");
      for (const [source, returnedState] of [
        [
          null,
          new URL(String(open.mock.calls[0][0])).searchParams.get("state"),
        ],
        [open.mock.results[0].value, "wrong-state"],
      ] as const) {
        window.dispatchEvent(
          new MessageEvent("message", {
            origin: window.location.origin,
            source,
            data: {
              type: "authrim:social:callback",
              code: "wrong",
              state: returnedState,
            },
          }),
        );
      }
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(requests.some((r) => r.url.endsWith("/token"))).toBe(false);
      // Finish storing the attempt before its callback arrives.
      await new Promise((resolve) => setTimeout(resolve, 0));
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: window.location.origin,
          source: open.mock.results[0].value,
          data: {
            type: "authrim:social:callback",
            code: "social-artifact",
            state: new URL(String(open.mock.calls[0][0])).searchParams.get(
              "state",
            ),
          },
        }),
      );
      expect((await result).error).toBeNull();
      expect(
        new URL(String(open.mock.calls[0][0])).searchParams.get("usage"),
      ).toBe(kind === "registration" ? "signup" : null);
      const token = requests.find((r) => r.url.endsWith("/token"));
      expect(token?.body?.get("direct_auth_artifact")).toBe(
        "completed-artifact",
      );
      expect(token?.body?.get("provider_id")).toBe("google");
    },
  );

  it("refuses cross-origin structured cancellation before making the request", async () => {
    const auth = await createAuthrim(config);
    await auth.flow.start();
    const result = await auth.flow.cancel();
    expect(result.error?.error).toBe("configuration_error");
    expect(requests.some((r) => r.url.endsWith("/cancel"))).toBe(false);
  });

  it("does not skip required consent or profile steps in token-only Direct Auth", async () => {
    additionalFlowSteps = true;
    const auth = await createAuthrim(config);
    const events: string[] = [];
    auth.on("auth:login", () => events.push("login"));
    expect((await auth.emailCode.send("user@example.com")).error).toBeNull();
    expect(
      (await auth.emailCode.verify("user@example.com", "123456")).error?.error,
    ).toBe("interaction_required");
    expect(events).toEqual([]);
    expect(requests.some((r) => r.url.endsWith("/token"))).toBe(false);
    expect((await auth.flow.get()).data?.step?.component).toBe(
      "consent_policy",
    );
    expect(
      (await auth.flow.submit({ selectedHandle: "accepted" })).data?.completed,
    ).toBe(true);
    expect(
      requests
        .find((r) => r.url.endsWith("/token"))
        ?.body?.get("direct_auth_artifact"),
    ).toBe("completed-artifact");
  });

  it("pins a split email attempt to its interaction and visit, rejecting a changed step before verification", async () => {
    const auth = await createAuthrim(config);
    expect((await auth.emailCode.send("user@example.com")).error).toBeNull();
    expect(
      requests
        .find((r) => r.url.endsWith("/email-code/send"))
        ?.headers.get("X-Authrim-Interaction-Id"),
    ).toBe("flow-interaction-1");
    flowVisit = "visit-2";
    const result = await auth.emailCode.verify("user@example.com", "123456");
    expect(result.error?.error).toBe("invalid_state");
    expect(
      requests.some(
        (r) => r.url.endsWith("/email-code/verify") || r.url.endsWith("/token"),
      ),
    ).toBe(false);
  });

  it("resumes the service contract on a new page and does not authenticate after runtime failure", async () => {
    const first = await createAuthrim(config);
    expect((await first.flow.start()).error).toBeNull();
    const next = await createAuthrim(config);
    expect((await next.flow.get()).data?.interaction.id).toBe(
      "flow-interaction-1",
    );
    const original = globalThis.fetch;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) =>
        String(input).endsWith("/interactions/start")
          ? json(
              {
                error: "flow_runtime_disabled",
                error_code: "AR_FLOW_DISABLED",
              },
              403,
            )
          : original(input, init),
      ),
    );
    const result = await next.emailCode.send("user@example.com");
    expect(result.error).toMatchObject({
      error: "flow_runtime_disabled",
      code: "AR_FLOW_DISABLED",
      status: 403,
    });
    expect(requests.some((r) => r.url.includes("/email-code/"))).toBe(false);
  });

  it("keeps service errors separate from deny and preserves their metadata", async () => {
    const auth = await login();
    const original = globalThis.fetch;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) =>
        String(input).endsWith("/api/check")
          ? json(
              {
                error: "temporarily_unavailable",
                code: "AR-CHECK-UNAVAILABLE",
                error_uri: "https://docs.example/check",
              },
              503,
            )
          : original(input, init),
      ),
    );
    const result = await auth.authorization.check("documents:read");
    expect(result.data).toBeNull();
    expect(result.error).toMatchObject({
      code: "AR-CHECK-UNAVAILABLE",
      error: "temporarily_unavailable",
      status: 503,
      errorUri: "https://docs.example/check",
    });
  });

  it("uses the same persisted DPoP key for nonce retry and refresh", async () => {
    requireNonce = true;
    const auth = await login();
    const tokens = requests.filter((r) => r.url.endsWith("/token"));
    expect(tokens).toHaveLength(2);
    expect(decodeJwt(tokens[0].headers.get("DPoP")!).payload.jti).not.toBe(
      decodeJwt(tokens[1].headers.get("DPoP")!).payload.jti,
    );
    let served401 = false;
    const original = globalThis.fetch;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) => {
        if (String(input) === `${api}/retry` && !served401) {
          served401 = true;
          return json({ error: "invalid_token" }, 401);
        }
        return original(input, init);
      }),
    );
    expect((await auth.fetch(`${api}/retry`)).status).toBe(200);
    expect(
      requests.some((r) => r.body?.get("grant_type") === "refresh_token"),
    ).toBe(true);
  });

  it("uses the same cookie backend Flow and defers authorization until its step is submitted", async () => {
    document.cookie = "authrim_csrf=csrf-flow; path=/";
    const original = globalThis.fetch;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) => {
        const url = String(input);
        if (url.endsWith("/authrim/session/exchange")) {
          expect(
            new Headers(init?.headers).get("X-Authrim-Interaction-Id"),
          ).toBe("flow-interaction-1");
          expect(new Headers(init?.headers).get("X-Authrim-CSRF")).toBe(
            "csrf-flow",
          );
          expect(JSON.parse(String(init?.body))).toMatchObject({
            defer_authorization_continuation: true,
          });
          return json({ session, user });
        }
        if (url.endsWith("/flow-interaction-1/submit")) {
          expect(url.startsWith(window.location.origin + "/runtime/")).toBe(
            true,
          );
          expect(init?.credentials).toBe("same-origin");
          expect(new Headers(init?.headers).get("X-Authrim-CSRF")).toBe(
            "csrf-flow",
          );
          expect(JSON.parse(String(init?.body))).toMatchObject({
            step_id: "auth",
            visit_id: "visit-1",
            selected_handle: "mail_otp",
            contract_hash: "hash-1",
            signature: "sig-1",
          });
          return json({
            schema_version: "authrim.login_ui.contract.v1",
            interaction: {
              id: "flow-interaction-1",
              state: "completed",
              current_step_id: null,
            },
            step: null,
            completed: true,
            authentication: {
              direct_auth_artifact: "completed-artifact",
              expires_in: 60,
            },
            output: { action: "complete", redirect_url: "/dashboard" },
          });
        }
        return original(input, init);
      }),
    );
    const auth = await createAuthrim({
      ...config,
      profile: "cookie",
      serverSession: { flowEndpoint: "/runtime" },
    });
    expect((await auth.emailCode.send("user@example.com")).error).toBeNull();
    expect(
      (await auth.emailCode.verify("user@example.com", "123456")).data?.user
        ?.id,
    ).toBe("user-1");
    const completed = await auth.flow.get();
    expect(completed.error).toBeNull();
    expect(completed.data).toMatchObject({
      completed: true,
      output: { redirect_url: "/dashboard" },
    });
    expect(requests.some((r) => r.url.endsWith("/token"))).toBe(false);
  });

  it("recovers a completed Cookie Flow after losing its final exchange response", async () => {
    const original = globalThis.fetch;
    let saved = false,
      exchanges = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) => {
        const url = String(input);
        if (url.endsWith("/authrim/session"))
          return saved
            ? json({
                session: {
                  ...session,
                  data: {
                    client_id: clientId,
                    runtime_interaction_id: "flow-interaction-1",
                    direct_auth_transaction_id: "flow-interaction-1",
                  },
                },
                user,
              })
            : json({ error: "no_session" }, 401);
        if (url.endsWith("/authrim/session/exchange")) {
          exchanges++;
          saved = true;
          throw new Error("Final response was lost");
        }
        return original(input, init);
      }),
    );
    const auth = await createAuthrim({
      ...config,
      profile: "cookie",
      serverSession: { flowEndpoint: "/runtime" },
    });
    const events: string[] = [];
    auth.on("auth:login", () => events.push("login"));
    expect((await auth.emailCode.send("user@example.com")).error).toBeNull();
    expect(
      (await auth.emailCode.verify("user@example.com", "123456")).error?.error,
    ).toBe("network_error");
    expect(events).toEqual([]);
    const recovered = await auth.flow.get();
    expect(recovered.error).toBeNull();
    expect(recovered.data?.completed).toBe(true);
    expect(exchanges).toBe(1);
    expect(events).toEqual(["login"]);
  });
  it("preserves cookie CSRF and refuses token material returned by the backend", async () => {
    document.cookie = "authrim_csrf=csrf-1; path=/";
    const fetch = vi.fn(async () => json({ session, user }));
    vi.stubGlobal("fetch", fetch);
    const auth = await createAuthrim({ issuer, clientId, profile: "cookie" });
    expect((await auth.session.get()).data?.session).toEqual(session);
    await auth.fetch("/api/update", { method: "POST" });
    expect(
      new Headers(fetch.mock.calls[1][1]?.headers).get("X-Authrim-CSRF"),
    ).toBe("csrf-1");
    await auth.fetch(
      new Request("https://app.example.com/api/update", {
        method: "POST",
        headers: { "X-App": "keep" },
        body: "payload",
      }),
    );
    const requestHeaders = new Headers(fetch.mock.calls[2][1]?.headers);
    expect(requestHeaders.get("X-Authrim-CSRF")).toBe("csrf-1");
    expect(requestHeaders.get("X-App")).toBe("keep");
    await expect(
      auth.fetch("https://untrusted.example/update", { method: "POST" }),
    ).rejects.toMatchObject({ code: "origin_not_allowed" });
    auth.session.clearCache();
    fetch.mockResolvedValue(
      json({ session, user, access_token: "must-not-be-exposed" }),
    );
    expect((await auth.session.get()).error).not.toBeNull();
  });

  it("verifies signed JWTs and refreshes JWKS once on key rotation", async () => {
    const verifier = createBrowserJwtVerifier(
      new BrowserHttpClient(),
      webcrypto as unknown as Crypto,
    );
    const now = Math.floor(Date.now() / 1000);
    const token = await sign({
      iss: issuer,
      sub: "u",
      aud: clientId,
      iat: now,
      exp: now + 60,
    });
    const discovery = { issuer, jwks_uri: `${issuer}/jwks` } as never;
    expect((await verifier(token, discovery, ["ES256"])).sub).toBe("u");
    await expect(verifier(token, discovery, ["RS256"])).rejects.toThrow();
    const malformed = `${token.split(".").slice(0, 2).join(".")}.AAAA`;
    await expect(verifier(malformed, discovery, ["ES256"])).rejects.toThrow();
    expect(requests.filter((r) => r.url.endsWith("/jwks"))).toHaveLength(2);
  });
  it("restores a short-lived email PKCE attempt after reload and removes it after verification", async () => {
    const original = globalThis.fetch;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) =>
        String(input).endsWith("/authrim/session/exchange")
          ? json({ session, user })
          : original(input, init),
      ),
    );
    const cookieConfig = {
      ...config,
      profile: "cookie" as const,
      serverSession: { flowEndpoint: "/runtime" },
    };
    const first = await createAuthrim(cookieConfig);
    expect((await first.emailCode.send("user@example.com")).error).toBeNull();
    expect(
      Object.values(sessionStorage).some((value) =>
        value.includes('"codeVerifier"'),
      ),
    ).toBe(true);
    expect(localStorage.length).toBe(0);
    const reloaded = await createAuthrim(cookieConfig);
    expect(reloaded.emailCode.getPendingVerification()).toMatchObject({
      email: "user@example.com",
    });
    expect(reloaded.emailCode.getPendingVerification()).not.toHaveProperty(
      "codeVerifier",
    );
    expect(
      (await reloaded.emailCode.verify("user@example.com", "123456")).data?.user
        .id,
    ).toBe("user-1");
    expect(
      Object.values(sessionStorage).some((value) =>
        value.includes('"codeVerifier"'),
      ),
    ).toBe(false);
  });
  it("rejects an OAuth callback response returned after logout", async () => {
    const auth = await createAuthrim(config);
    const events: string[] = [];
    auth.on("auth:login", () => events.push("login"));
    auth.on("auth:logout", () => events.push("logout"));
    const authorization = await auth.oauth.buildAuthorizationUrl();
    const params = new URL(authorization.url).searchParams;
    nonce = params.get("nonce")!;
    const original = globalThis.fetch;
    let entered!: () => void, release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    const reached = new Promise<void>((r) => (entered = r));
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) => {
        const response = await original(input, init);
        if (String(input) === `${issuer}/token`) {
          entered();
          await held;
        }
        return response;
      }),
    );
    const callback = auth.handleCallback(
      `${config.redirectUri}?code=code&state=${params.get("state")}&iss=${encodeURIComponent(issuer)}`,
    );
    await reached;
    expect((await auth.signOut()).error).toBeNull();
    release();
    expect((await callback).error?.error).toBe("invalid_state");
    expect(events).toEqual(["logout"]);
    expect((await auth.authorization.get()).data).toBeNull();
  });

  it("rejects a handoff response returned after logout", async () => {
    const auth = await createAuthrim(config);
    const events: string[] = [];
    auth.on("auth:login", () => events.push("login"));
    auth.on("auth:logout", () => events.push("logout"));
    sessionStorage.setItem("authrim:handoff:state", "expected");
    const original = globalThis.fetch;
    let entered!: () => void, release!: () => void;
    const held = new Promise<void>((r) => (release = r));
    const reached = new Promise<void>((r) => (entered = r));
    const now = Math.floor(Date.now() / 1000);
    const token = await sign({
      iss: issuer,
      sub: "pairwise-user",
      aud: api,
      iat: now,
      exp: now + 3600,
      ...claims,
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) => {
        if (String(input).includes("/handoff/verify")) {
          entered();
          await held;
          return json({
            access_token: token,
            token_type: "DPoP",
            expires_in: 3600,
            session,
            user,
          });
        }
        return original(input, init);
      }),
    );
    const verification = auth.handoff.verifyAndSave(
      "handoff-token",
      "expected",
    );
    await reached;
    const logout = auth.signOut();
    await Promise.resolve();
    release();
    expect((await verification).error?.error).toBe("invalid_state");
    expect((await logout).error).toBeNull();
    expect(events).toEqual(["logout"]);
    expect((await auth.authorization.get()).data).toBeNull();
  });

  it("forwards cookie redirect authentication parameters to the backend", async () => {
    const actual = window;
    const assign = vi.fn();
    vi.stubGlobal(
      "window",
      new Proxy(actual, {
        get(target, key) {
          if (key === "location")
            return {
              href: "https://app.example.com/",
              origin: "https://app.example.com",
              assign,
            };
          return Reflect.get(target, key, target);
        },
      }),
    );
    const auth = await createAuthrim({ ...config, profile: "cookie" });
    expect(
      (
        await auth.signIn({
          prompt: "login",
          maxAge: 0,
          loginHint: "u@example.com",
          scopes: ["openid", "email"],
          acrValues: "urn:example:mfa",
        })
      ).error,
    ).toBeNull();
    await auth.signIn();
    const defaults = new URL(assign.mock.calls[1][0]);
    expect(defaults.searchParams.get("redirect_uri")).toBe(config.redirectUri);
    expect(defaults.searchParams.getAll("resource")).toEqual([api]);
    const target = new URL(assign.mock.calls[0][0]);
    expect(Object.fromEntries(target.searchParams)).toMatchObject({
      security: "standard",
      prompt: "login",
      max_age: "0",
      login_hint: "u@example.com",
      scope: "openid email",
      acr_values: "urn:example:mfa",
    });
  });

  it.each(["code", "handoff"])(
    "completes the published external-provider redirect contract: %s",
    async (mode) => {
      flowMethods = ["google"];
      const actual = window;
      let currentHref = "https://app.example.com/";
      let outbound = "";
      const location = {
        get href() {
          return currentHref;
        },
        set href(value: string) {
          outbound = value;
        },
        get search() {
          return new URL(currentHref).search;
        },
        get origin() {
          return new URL(currentHref).origin;
        },
        assign: vi.fn(),
      };
      vi.stubGlobal(
        "window",
        new Proxy(actual, {
          get(target, key) {
            return key === "location"
              ? location
              : Reflect.get(target, key, target);
          },
        }),
      );
      const original = globalThis.fetch;
      vi.stubGlobal(
        "fetch",
        vi.fn(async (input, init) => {
          if (String(input).includes("/handoff/verify")) {
            const body = JSON.parse(String(init?.body));
            expect(body).toMatchObject({
              response_mode: "direct_auth",
              state: new URL(outbound).searchParams.get("state"),
              code_challenge_method: "S256",
            });
            expect(new Headers(init?.headers).get("DPoP")).toBeTruthy();
            return json({
              direct_auth_artifact: "handoff-artifact",
              expires_in: 60,
              provider_id: "google",
            });
          }
          return original(input, init);
        }),
      );
      const auth = await createAuthrim({ ...config, scopes: ["openid"] });
      await auth.social.loginWithRedirect("google");
      expect(new URL(outbound).searchParams.get("scope")).toBe("openid");
      const state = new URL(outbound).searchParams.get("state");
      expect(state).toBeTruthy();
      currentHref = `https://app.example.com/?${mode === "code" ? "code=social-artifact" : "handoff_token=handoff"}&state=${state}`;
      expect(auth.social.hasCallbackParams()).toBe(true);
      expect((await auth.social.handleCallback()).error).toBeNull();
      if (mode === "handoff")
        expect(
          requests
            .find(
              (r) =>
                r.body?.get("direct_auth_artifact") === "completed-artifact",
            )
            ?.body?.get("provider_id"),
        ).toBe("google");
      expect((await auth.authorization.get()).data?.roles).toEqual(["reader"]);
      expect(
        requests
          .find((r) => r.url.endsWith("/token"))
          ?.body?.get("direct_auth_artifact"),
      ).toBe("completed-artifact");
    },
  );

  it("rejects a late OAuth popup callback after sign-out has finished", async () => {
    const popup = { closed: false, close: vi.fn() };
    const open = vi
      .spyOn(window, "open")
      .mockReturnValue(popup as unknown as Window);
    const auth = await createAuthrim(config);
    const pending = auth.oauth.popup.login();
    await vi.waitFor(() => expect(open).toHaveBeenCalledOnce());
    const state = new URL(String(open.mock.calls[0][0])).searchParams.get(
      "state",
    );
    const windowName = String(open.mock.calls[0][1]);
    const attemptId = parseWindowName(windowName, "popup")!.attemptId;
    await auth.signOut();
    window.dispatchEvent(
      new MessageEvent("message", {
        origin: window.location.origin,
        source: popup as unknown as Window,
        data: {
          type: "authrim:popup-callback",
          attemptId,
          windowName,
          url: `${config.redirectUri}?code=late&state=${state}&iss=${encodeURIComponent(issuer)}`,
        },
      }),
    );
    expect((await pending).error?.error).toBe("invalid_state");
    expect(requests.some((r) => r.url.endsWith("/token"))).toBe(false);
  });

  it("cancels a social popup and refuses a later message after logout", async () => {
    flowMethods = ["google"];
    const popup = { closed: false, close: vi.fn() };
    const open = vi
      .spyOn(window, "open")
      .mockReturnValue(popup as unknown as Window);
    const auth = await createAuthrim(config);
    const pending = auth.social.loginWithPopup("google");
    await vi.waitFor(() => expect(open).toHaveBeenCalledOnce());
    const state = new URL(String(open.mock.calls[0][0])).searchParams.get(
      "state",
    );
    await auth.signOut();
    expect((await pending).error?.error).toBe("invalid_state");
    window.dispatchEvent(
      new MessageEvent("message", {
        origin: window.location.origin,
        source: popup as unknown as Window,
        data: { type: "authrim:social:callback", code: "late", state },
      }),
    );
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(requests.some((r) => r.url.endsWith("/token"))).toBe(false);
  });

  it.each([401, 503])(
    "handles UserInfo failure without treating it as a live session: %i",
    async (status) => {
      const auth = await login();
      const original = globalThis.fetch;
      vi.stubGlobal(
        "fetch",
        vi.fn(async (input, init) =>
          String(input) === `${issuer}/userinfo`
            ? json(
                {
                  error:
                    status === 401
                      ? "invalid_token"
                      : "temporarily_unavailable",
                },
                status,
              )
            : original(input, init),
        ),
      );
      const result = await auth.session.get();
      expect(result.data).toBeNull();
      if (status === 401) {
        expect(result.error).toBeNull();
        expect((await auth.authorization.get()).data).toBeNull();
      } else expect(result.error).not.toBeNull();
    },
  );
  it("rejects a late silent iframe callback after logout", async () => {
    const auth = await createAuthrim(config);
    const pending = auth.oauth.silentAuth.check({
      redirectUri: config.redirectUri,
    });
    await vi.waitFor(() =>
      expect(document.querySelector("iframe")).not.toBeNull(),
    );
    const iframe = document.querySelector("iframe")!;
    const meta = parseWindowName(iframe.name, "silent")!;
    const state = new URL(iframe.src).searchParams.get("state");
    await auth.signOut();
    window.dispatchEvent(
      new MessageEvent("message", {
        origin: window.location.origin,
        source: iframe.contentWindow,
        data: {
          type: "authrim:silent-callback",
          ...meta,
          windowName: iframe.name,
          url: `${config.redirectUri}?code=late&state=${state}`,
        },
      }),
    );
    expect((await pending).error?.error).toBe("invalid_state");
    expect(requests.some((r) => r.url.endsWith("/token"))).toBe(false);
  });

  it("removes authorization state generated while sign-out is in flight", async () => {
    const auth = await createAuthrim(config);
    const original = globalThis.fetch;
    let release!: () => void, entered!: () => void;
    const held = new Promise<void>((r) => (release = r)),
      reached = new Promise<void>((r) => (entered = r));
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) => {
        if (String(input).endsWith("/.well-known/openid-configuration")) {
          entered();
          await held;
        }
        return original(input, init);
      }),
    );
    const pending = auth.oauth.buildAuthorizationUrl();
    const rejected = expect(pending).rejects.toMatchObject({
      code: "invalid_state",
    });
    await reached;
    const logout = auth.signOut();
    release();
    await rejected;
    expect((await logout).error).toBeNull();
    expect(
      Object.keys(sessionStorage).some((key) => key.includes(":auth:")),
    ).toBe(false);
  });
  it("replaces the cached user after another OAuth login on the same SDK instance", async () => {
    const auth = await login();
    expect((await auth.session.get()).data?.user?.id).toBe("pairwise-user");
    subject = "second-pairwise-user";
    const authorization = await auth.oauth.buildAuthorizationUrl();
    const params = new URL(authorization.url).searchParams;
    nonce = params.get("nonce")!;
    expect(
      (
        await auth.handleCallback(
          `${config.redirectUri}?code=second&state=${params.get("state")}&iss=${encodeURIComponent(issuer)}`,
        )
      ).error,
    ).toBeNull();
    expect((await auth.session.get()).data?.user?.id).toBe(subject);
  });
  it("ignores an earlier UserInfo 401 after a new OAuth login", async () => {
    const auth = await login();
    const original = globalThis.fetch;
    let release!: () => void,
      entered!: () => void,
      first = true;
    const held = new Promise<void>((r) => (release = r)),
      reached = new Promise<void>((r) => (entered = r));
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) => {
        if (String(input) === `${issuer}/userinfo` && first) {
          first = false;
          entered();
          await held;
          return json({ error: "invalid_token" }, 401);
        }
        return original(input, init);
      }),
    );
    const pending = auth.session.get();
    await reached;
    subject = "new-user";
    const authorization = await auth.oauth.buildAuthorizationUrl();
    const params = new URL(authorization.url).searchParams;
    nonce = params.get("nonce")!;
    expect(
      (
        await auth.handleCallback(
          `${config.redirectUri}?code=new&state=${params.get("state")}&iss=${encodeURIComponent(issuer)}`,
        )
      ).error,
    ).toBeNull();
    release();
    expect((await pending).error?.error).toBe("invalid_state");
    expect((await auth.authorization.get()).data?.subject).toBe("new-user");
    expect((await auth.session.get()).data?.user?.id).toBe("new-user");
  });
  it.each(
    ["redirect", "popup"].flatMap((mode) =>
      ["handoff", "code"].flatMap((stage) =>
        [403, 503].map((status) => ({ mode, stage, status })),
      ),
    ),
  )(
    "preserves the structured Social policy outage ($mode/$stage/$status)",
    async ({ mode, stage, status }) => {
      flowMethods = ["google"];
      const original = globalThis.fetch;
      vi.stubGlobal(
        "fetch",
        vi.fn(async (input, init) =>
          String(input).includes(
            stage === "handoff" ? "/handoff/verify" : "/token",
          )
            ? json(
                {
                  error:
                    status === 503
                      ? "temporarily_unavailable"
                      : "access_denied",
                  error_description: "Policy check failed",
                  error_code: "AR-POLICY-FAILURE",
                },
                status,
              )
            : original(input, init),
        ),
      );
      let outcome;
      if (mode === "redirect") {
        const actual = window;
        let href = "https://app.example.com/",
          outbound = "";
        const location = {
          get href() {
            return href;
          },
          set href(value: string) {
            outbound = value;
          },
          get search() {
            return new URL(href).search;
          },
          get origin() {
            return new URL(href).origin;
          },
        };
        vi.stubGlobal(
          "window",
          new Proxy(actual, {
            get(t, k) {
              return k === "location" ? location : Reflect.get(t, k, t);
            },
          }),
        );
        const auth = await createAuthrim(config);
        await auth.social.loginWithRedirect("google");
        href = `https://app.example.com/?${stage === "handoff" ? "handoff_token=handoff" : "code=artifact"}&state=${new URL(outbound).searchParams.get("state")}`;
        outcome = await auth.social.handleCallback();
      } else {
        const popup = { closed: false, close: vi.fn() };
        const open = vi
          .spyOn(window, "open")
          .mockReturnValue(popup as unknown as Window);
        const auth = await createAuthrim(config);
        const pending = auth.social.loginWithPopup("google");
        await vi.waitFor(() => expect(open).toHaveBeenCalledOnce());
        window.dispatchEvent(
          new MessageEvent("message", {
            origin: window.location.origin,
            source: popup as unknown as Window,
            data: {
              type: "authrim:social:callback",
              ...(stage === "handoff"
                ? { handoff_token: "handoff" }
                : { code: "artifact" }),
              state: new URL(String(open.mock.calls[0][0])).searchParams.get(
                "state",
              ),
            },
          }),
        );
        outcome = await pending;
      }
      expect(outcome.error).toMatchObject({
        code: "AR-POLICY-FAILURE",
        error: status === 503 ? "temporarily_unavailable" : "access_denied",
        status,
        retryable: status === 503,
      });
    },
  );

  it.each(["handoff", "token"])(
    "rejects shared-store Social credentials after another client signs out during %s",
    async (stage) => {
      flowMethods = ["google"];
      const actual = window;
      let href = "https://app.example.com/",
        outbound = "";
      const location = {
        get href() {
          return href;
        },
        set href(value: string) {
          outbound = value;
        },
        get search() {
          return new URL(href).search;
        },
        get origin() {
          return new URL(href).origin;
        },
      };
      vi.stubGlobal(
        "window",
        new Proxy(actual, {
          get(t, k) {
            return k === "location" ? location : Reflect.get(t, k, t);
          },
        }),
      );
      const sharedConfig = {
        ...config,
        storage: { storage: "sessionStorage" as const },
      };
      const auth = await createAuthrim(sharedConfig),
        other = await createAuthrim(sharedConfig);
      await auth.social.loginWithRedirect("google");
      href = `https://app.example.com/?handoff_token=handoff&state=${new URL(outbound).searchParams.get("state")}`;
      const original = globalThis.fetch;
      let enter!: () => void, release!: () => void;
      const reached = new Promise<void>((r) => (enter = r)),
        held = new Promise<void>((r) => (release = r));
      vi.stubGlobal(
        "fetch",
        vi.fn(async (input, init) => {
          const response = String(input).includes("/handoff/verify")
            ? json({
                direct_auth_artifact: "handoff-artifact",
                expires_in: 60,
                provider_id: "google",
              })
            : await original(input, init);
          if (
            String(input).includes(
              stage === "handoff" ? "/handoff/verify" : "/token",
            )
          ) {
            enter();
            await held;
          }
          return response;
        }),
      );
      const events: string[] = [];
      auth.on("auth:login", () => events.push("login"));
      const pending = auth.social.handleCallback();
      await reached;
      expect((await other.signOut()).error).toBeNull();
      release();
      expect((await pending).error?.error).toBe("invalid_state");
      expect(events).toEqual([]);
      expect((await auth.authorization.get()).data).toBeNull();
    },
  );

  it("rejects explicit browser accessToken in cookie profile fetch", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const auth = await createAuthrim({
      ...config,
      profile: "cookie",
    });
    const callCountBefore = fetchSpy.mock.calls.length;

    await expect(
      auth.fetch("/api/protected", {
        accessToken: "explicit-token",
      }),
    ).rejects.toMatchObject({
      code: "configuration_error",
    });
    expect(fetchSpy.mock.calls.length).toBe(callCountBefore);
  });

  it("isolates flow and token storage across tenantId values sharing issuer and clientId", async () => {
    const tenantA = await createAuthrim({
      ...config,
      tenantId: "tenant-a",
      storage: { storage: "sessionStorage" },
    });
    const tenantB = await createAuthrim({
      ...config,
      tenantId: "tenant-b",
      storage: { storage: "sessionStorage" },
    });

    expect((await tenantA.flow.start()).error).toBeNull();
    expect((await tenantB.flow.get()).data).toBeNull();
    expect(tenantA.session.getStorageKey()).not.toBe(
      tenantB.session.getStorageKey(),
    );
  });

  it("propagates caller operationId and client generation onto auth:login events", async () => {
    const auth = await createAuthrim(config);
    const received: Array<{
      method: string;
      generation?: number;
      operationId?: string;
    }> = [];
    auth.on("auth:login", (payload) => {
      received.push({
        method: payload.method,
        generation: payload.generation,
        operationId: payload.operationId,
      });
    });

    expect((await auth.emailCode.send("user@example.com")).error).toBeNull();
    expect(
      (
        await auth.emailCode.verify("user@example.com", "123456", {
          operationId: "custom_op_42",
        })
      ).error,
    ).toBeNull();

    expect(received).toEqual([
      {
        method: "emailCode",
        generation: auth.getAuthGeneration?.(),
        operationId: "custom_op_42",
      },
    ]);
  });

  it("U-02: keeps operationId isolated per invocation during concurrent emailCode.verify attempts", async () => {
    const auth = await createAuthrim(config);
    expect((await auth.emailCode.send("a@example.com")).error).toBeNull();
    expect((await auth.emailCode.send("b@example.com")).error).toBeNull();

    let releaseVerifyA!: () => void;
    let notifyVerifyAReached!: () => void;
    const verifyAReached = new Promise<void>((r) => {
      notifyVerifyAReached = r;
    });
    const verifyAHeld = new Promise<void>((r) => {
      releaseVerifyA = r;
    });

    const originalFetch = globalThis.fetch;
    let verifyCallIndex = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input, init) => {
        if (String(input).endsWith("/email-code/verify")) {
          verifyCallIndex += 1;
          if (verifyCallIndex === 1) {
            notifyVerifyAReached();
            await verifyAHeld;
            return originalFetch(input, init);
          }
          // Second concurrent verify ("B") fails verification
          return json(
            {
              error: "invalid_code",
              error_description: "Wrong OTP code",
            },
            400,
          );
        }
        return originalFetch(input, init);
      }),
    );

    const emittedOperationIds: Array<string | undefined> = [];
    auth.on("auth:login", (payload) => {
      emittedOperationIds.push(payload.operationId);
    });

    // 1. Start valid Email OTP verification A (paused in flight)
    const verifyAPromise = auth.emailCode.verify("a@example.com", "123456", {
      operationId: "A",
    });
    await verifyAReached;

    // 2 & 4. Start concurrent Email OTP verification B (which fails) BEFORE A finishes!
    const verifyBResult = await auth.emailCode.verify(
      "b@example.com",
      "999999",
      {
        operationId: "B",
      },
    );
    expect(verifyBResult.error).not.toBeNull();

    // 3 & 5. Release A -> A succeeds and MUST emit auth:login with operationId "A", NEVER "B"!
    releaseVerifyA();
    const verifyAResult = await verifyAPromise;
    expect(verifyAResult.error).toBeNull();
    expect(emittedOperationIds).toEqual(["A"]);
  });
});
