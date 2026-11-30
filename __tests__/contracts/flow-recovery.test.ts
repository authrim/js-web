import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { webcrypto } from "node:crypto";
import {
  AuthrimError,
  FlowRuntimeClient,
  FlowRuntimeSession,
  type FlowAuthenticationContext,
  type HttpClient,
  type HttpResponse,
} from "@authrim/core";
import { EmailCodeAuthImpl } from "../../src/direct-auth/email-code.js";
import { SessionAuthImpl } from "../../src/direct-auth/session.js";
import { PasskeyAuthImpl } from "../../src/direct-auth/passkey.js";
import { BrowserCryptoProvider } from "../../src/providers/crypto.js";

const issuer = "https://auth.example.com";
const clients: EmailCodeAuthImpl[] = [];
const crypto = () => new BrowserCryptoProvider();
function fixture() {
  const values = new Map<string, string>();
  const storage = {
    get: async (k: string) => values.get(k) ?? null,
    set: async (k: string, v: string) => {
      values.set(k, v);
    },
    remove: async (k: string) => {
      values.delete(k);
    },
  };
  let atCode = false;
  let loseSubmitResponse = false;
  const until = Math.floor(Date.now() / 1000) + 900;
  const requests: { url: string; body: Record<string, unknown> }[] = [];
  const http: HttpClient = {
    fetch: async <T>(url: string, options?: { body?: unknown }) => {
      const body = JSON.parse(String(options?.body ?? "{}")) as Record<
        string,
        unknown
      >;
      requests.push({ url, body });
      if (url.endsWith("/send"))
        return {
          ok: true,
          status: 200,
          data: {
            attempt_id: `attempt-${requests.length}`,
            expires_in: 300,
            masked_email: "u***@example.com",
          },
        } as HttpResponse<T>;
      if (url.endsWith("/verify"))
        return {
          ok: true,
          status: 200,
          data: { direct_auth_artifact: "artifact", expires_in: 60 },
        } as HttpResponse<T>;
      if (url.endsWith("/submit")) {
        atCode = true;
        if (loseSubmitResponse) {
          loseSubmitResponse = false;
          throw new Error("response lost after commit");
        }
      }
      const steps = [
        {
          id: "auth",
          source_node_id: "auth",
          component: "registration_method_selector",
          render: true,
          config: { output_handles: ["mail_otp"] },
        },
        {
          id: "code",
          source_node_id: "code",
          component: "screen",
          render: true,
          config: {
            screen: {
              fields: [
                {
                  field: "code",
                  block_type: "code_input_widget",
                  code_input_mode: "mail_otp",
                },
              ],
            },
          },
        },
      ];
      const interaction = {
        id: "interaction",
        state: "active",
        flow_id: "flow",
        flow_version_id: "v1",
        current_step_id: atCode ? "code" : "auth",
        current_visit_id: atCode ? "code-visit" : "auth-visit",
        expires_at: until,
      };
      const data = url.endsWith("/submit")
        ? { interaction, step: steps[1], completed: false, output: null }
        : {
            schema_version: "authrim.login_ui.contract.v1",
            interaction,
            contract: { flow_kind: "registration", ui: { steps } },
            signature: "signature",
            contract_hash: "hash",
            expires_in: 900,
            ...(atCode && body.resume_authentication
              ? {
                  authentication_continuation: {
                    step_id: "auth",
                    visit_id: "auth-visit",
                    method: "mail_otp",
                    current_step_id: "code",
                    current_visit_id: "code-visit",
                  },
                }
              : {}),
          };
      return { ok: true, status: 200, data } as HttpResponse<T>;
    },
  };
  const flow = () =>
    new FlowRuntimeSession({
      client: new FlowRuntimeClient({ issuer, http }),
      clientId: "app",
      storage,
      storageKey: "flow",
    });
  const email = (
    session: FlowRuntimeSession,
    exchangeToken: ConstructorParameters<
      typeof EmailCodeAuthImpl
    >[0]["exchangeToken"],
  ) => {
    const client = new EmailCodeAuthImpl({
      issuer,
      clientId: "app",
      flow: session,
      transactionStorage: storage,
      http,
      crypto: crypto(),
      exchangeToken,
    });
    clients.push(client);
    return client;
  };
  return {
    flow,
    email,
    requests,
    values,
    loseSubmit: () => {
      loseSubmitResponse = true;
    },
  };
}
const wire = () => ({
  session: {
    userId: "user",
    createdAt: Date.now(),
    expiresAt: Date.now() + 3600000,
  },
  user: { id: "user" },
});
const endpoints = {
  exchangeEndpoint: "/exchange",
  sessionEndpoint: "/session",
  logoutEndpoint: "/logout",
};
const context: FlowAuthenticationContext = {
  interactionId: "interaction",
  stepId: "auth",
  visitId: "auth-visit",
  kind: "login",
};

beforeEach(() => {
  vi.stubGlobal("crypto", webcrypto);
});
afterEach(() => {
  clients.splice(0).forEach((client) => client.stopCleanupTimer());
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("Flow credential recovery with real Core", () => {
  it("resends an expired registration code after reload, retaining fields but requiring a fresh human proof", async () => {
    vi.useFakeTimers();
    const f = fixture(),
      flow = f.flow();
    const email = f.email(flow, async () => ({ user: { id: "user" } }));
    await email.send("u@example.com", {
      type: "signup",
      customFields: { department: "engineering" },
      humanVerificationResponse: "first-proof",
    });
    await flow.submit({ selectedHandle: "mail_otp" });
    expect([...f.values.values()].join("")).not.toContain("first-proof");
    vi.setSystemTime(Date.now() + 301000);
    const restored = f.email(f.flow(), async () => ({ user: { id: "user" } }));
    await restored.restorePending();
    expect(restored.getPendingVerification()?.email).toBe("u@example.com");
    await restored.send("u@example.com", {
      humanVerificationResponse: "fresh-proof",
    });
    expect(f.requests.filter((r) => r.url.endsWith("/send"))).toHaveLength(2);
    expect(f.requests.at(-1)?.body).toMatchObject({
      custom_fields: { department: "engineering" },
      human_verification_response: "fresh-proof",
      runtime_interaction_id: "interaction",
    });
    expect([...f.values.values()].join("")).not.toContain("fresh-proof");
  });

  it("retries only the exchange after a lost backend request and a reload", async () => {
    const f = fixture(),
      flow = f.flow();
    const email = f.email(flow, async () => {
      throw new Error("network unavailable");
    });
    await email.send("u@example.com", { type: "signup" });
    await flow.submit({ selectedHandle: "mail_otp" });
    expect((await email.verify("u@example.com", "123456")).success).toBe(false);
    expect(email.getPendingVerification()?.phase).toBe("exchange");
    const exchange = vi.fn(async () => ({ user: { id: "user" } }));
    const restored = f.email(f.flow(), exchange);
    expect((await restored.verify("u@example.com", "")).success).toBe(true);
    expect(f.requests.filter((r) => r.url.endsWith("/verify"))).toHaveLength(1);
    expect(exchange).toHaveBeenCalledWith(
      "artifact",
      expect.any(String),
      expect.objectContaining({ interactionId: "interaction" }),
      expect.objectContaining({ transactionId: expect.any(String) }),
    );
    expect(restored.getPendingVerification()).toBeNull();
    expect(f.values.has("email:pending")).toBe(false);
  });

  it("allows a fresh code after a definitive spent-artifact response", async () => {
    const f = fixture(),
      flow = f.flow();
    const email = f.email(flow, async () => {
      throw new AuthrimError("invalid_grant", "Already consumed");
    });
    await email.send("u@example.com", { type: "signup" });
    await flow.submit({ selectedHandle: "mail_otp" });
    await expect(email.verify("u@example.com", "123456")).rejects.toMatchObject(
      { code: "invalid_grant" },
    );
    expect(email.getPendingVerification()?.phase).toBe("code");
    await email.send("u@example.com");
    expect(f.requests.filter((r) => r.url.endsWith("/send"))).toHaveLength(2);
  });

  it("expires a verified artifact without replaying the OTP and can send another code", async () => {
    vi.useFakeTimers();
    const f = fixture(),
      flow = f.flow();
    const email = f.email(flow, async () => {
      throw new Error("offline");
    });
    await email.send("u@example.com", { type: "signup" });
    await flow.submit({ selectedHandle: "mail_otp" });
    await email.verify("u@example.com", "123456");
    vi.setSystemTime(Date.now() + 61000);
    expect((await email.verify("u@example.com", "")).success).toBe(false);
    await email.send("u@example.com");
    expect(f.requests.filter((r) => r.url.endsWith("/verify"))).toHaveLength(1);
    expect(email.getPendingVerification()?.phase).toBe("code");
  });
});

describe("response loss and expiration boundaries", () => {
  it("restores the original credential after a committed submit response was lost", async () => {
    const f = fixture(),
      flow = f.flow();
    const email = f.email(flow, async () => ({ user: { id: "user" } }));
    await email.send("u@example.com", { type: "signup" });
    f.loseSubmit();
    await expect(
      flow.submit({ selectedHandle: "mail_otp" }),
    ).rejects.toMatchObject({ code: "network_error" });
    const restored = f.email(f.flow(), async () => ({ user: { id: "user" } }));
    expect((await restored.verify("u@example.com", "123456")).success).toBe(
      true,
    );
    expect(f.requests.filter((r) => r.url.endsWith("/send"))).toHaveLength(1);
  });

  it("keeps the exchange pending when the original OTP expires", async () => {
    vi.useFakeTimers();
    const f = fixture(),
      flow = f.flow();
    const email = f.email(flow, async () => {
      throw new Error("offline");
    });
    await email.send("u@example.com", { type: "signup" });
    await flow.submit({ selectedHandle: "mail_otp" });
    vi.setSystemTime(Date.now() + 299000);
    await email.verify("u@example.com", "123456");
    vi.setSystemTime(Date.now() + 2000);
    const pending = email.getPendingVerification();
    expect(pending?.phase).toBe("exchange");
    expect(email.hasPendingVerification("u@example.com")).toBe(true);
    expect(email.getRemainingTime("u@example.com")).toBeGreaterThan(0);
    expect(email.getPendingVerification()).toEqual(pending);
    await email.clearPendingVerification("u@example.com");
    expect(email.hasPendingVerification("u@example.com")).toBe(false);
  });

  it.each(["match", "other_attempt", "missing", "expired", "unavailable"])(
    "recovers the final cookie session without replaying an expired artifact (%s)",
    async (scenario) => {
      vi.useFakeTimers();
      const f = fixture(),
        flow = f.flow();
      let recovering = false;
      const requests: string[] = [];
      const manager = new SessionAuthImpl({
        issuer,
        clientId: "app",
        cookieSession: endpoints,
        http: {
          fetch: async <T>(url: string) => {
            if (!recovering)
              return {
                ok: false,
                status: 503,
                data: { error: "temporarily_unavailable" },
              } as HttpResponse<T>;
            requests.push(url);
            if (scenario === "missing" || scenario === "unavailable")
              return {
                ok: false,
                status: scenario === "missing" ? 401 : 503,
                data: { error: "temporarily_unavailable" },
              } as HttpResponse<T>;
            const response = wire();
            Object.assign(response.session, {
              data: {
                direct_auth_transaction_id:
                  scenario === "other_attempt"
                    ? "other"
                    : email.getPendingVerification()?.attemptId,
                client_id: "app",
                runtime_interaction_id: "interaction",
              },
            });
            if (scenario === "expired")
              response.session.expiresAt = Date.now() - 1;
            return { ok: true, status: 200, data: response } as HttpResponse<T>;
          },
        },
      });
      const email = f.email(flow, (artifact, verifier, context, recovery) =>
        manager.exchangeToken(
          artifact,
          verifier,
          false,
          undefined,
          context,
          recovery,
        ),
      );
      await email.send("u@example.com", { type: "signup" });
      await flow.submit({ selectedHandle: "mail_otp" });
      await expect(
        email.verify("u@example.com", "123456"),
      ).rejects.toBeDefined();
      vi.setSystemTime(Date.now() + 61000);
      expect(email.getPendingVerification()?.phase).toBe("exchange");
      recovering = true;
      const recover = () =>
        manager.exchangeToken("", "", false, undefined, context, {
          transactionId: email.getPendingVerification()!.attemptId,
          recoveryOnly: true,
        });
      if (scenario === "match") expect((await recover()).user.id).toBe("user");
      else
        await expect(recover()).rejects.toMatchObject({
          code:
            scenario === "unavailable"
              ? "session_check_failed"
              : "invalid_grant",
        });
      expect(requests).toEqual(["/session"]);
      expect(f.requests.filter((r) => r.url.endsWith("/verify"))).toHaveLength(
        1,
      );
    },
  );

  it("retains the original proof for scoped Flow recovery after a lost authenticate response", async () => {
    vi.useFakeTimers();
    const f = fixture(),
      flow = f.flow();
    const exchange = vi
      .fn()
      .mockRejectedValueOnce(new Error("response lost"))
      .mockResolvedValueOnce({ user: { id: "user" } });
    const email = f.email(flow, exchange);
    await email.send("u@example.com", { type: "signup" });
    await flow.submit({ selectedHandle: "mail_otp" });
    expect((await email.verify("u@example.com", "123456")).success).toBe(false);
    vi.setSystemTime(Date.now() + 61000);
    expect((await email.verify("u@example.com", "")).success).toBe(true);
    const [artifact, verifier] = exchange.mock.calls[1];
    expect(artifact).toBe("artifact");
    expect(verifier).toMatch(/^[A-Za-z0-9._~-]{43,128}$/);
  });

  it("never posts an expired artifact in token mode", async () => {
    const fetch = vi.fn();
    const manager = new SessionAuthImpl({
      issuer,
      clientId: "app",
      http: { fetch },
    });
    await expect(
      manager.exchangeToken("", "", false, undefined, undefined, {
        transactionId: "attempt",
        recoveryOnly: true,
      }),
    ).rejects.toMatchObject({ code: "invalid_grant" });
    expect(fetch).not.toHaveBeenCalled();
  });
});

describe("public cookie Session boundary", () => {
  it("normalizes wire millisecond dates and accepts an omitted public session identifier", async () => {
    const response = wire();
    const client = new SessionAuthImpl({
      issuer,
      clientId: "app",
      cookieSession: endpoints,
      http: {
        fetch: async <T>() =>
          ({ ok: true, status: 200, data: response }) as HttpResponse<T>,
      },
    });
    const result = await client.exchangeToken("artifact", "verifier");
    expect(result.session).toMatchObject({
      createdAt: new Date(response.session.createdAt).toISOString(),
      expiresAt: new Date(response.session.expiresAt).toISOString(),
    });
    expect(result.session?.id).toBeUndefined();
    client.clearCache();
    expect(await client.get()).toEqual(result.session);
  });

  it("rejects malformed session dates instead of exposing an invalid public Session", async () => {
    const response = {
      ...wire(),
      session: { userId: "user", createdAt: "not-a-date", expiresAt: 1e100 },
    };
    const client = new SessionAuthImpl({
      issuer,
      clientId: "app",
      cookieSession: endpoints,
      http: {
        fetch: async <T>() =>
          ({ ok: true, status: 200, data: response }) as HttpResponse<T>,
      },
    });
    await expect(
      client.exchangeToken("artifact", "verifier"),
    ).rejects.toMatchObject({ code: "invalid_response" });
  });

  it.each(["match", "other_attempt", "other_client", "other_flow"])(
    "recovers only the exact attempt: %s",
    async (scenario) => {
      const request = vi.fn(async <T>(url: string) => {
        const response = wire();
        if (url === "/session")
          Object.assign(response.session, {
            data: {
              direct_auth_transaction_id:
                scenario === "other_attempt" ? "old" : "attempt",
              client_id: scenario === "other_client" ? "other" : "app",
              runtime_interaction_id:
                scenario === "other_flow" ? "other" : "interaction",
            },
          });
        return { ok: true, status: 200, data: response } as HttpResponse<T>;
      });
      const client = new SessionAuthImpl({
        issuer,
        clientId: "app",
        cookieSession: endpoints,
        http: { fetch: request },
      });
      await client.exchangeToken(
        "artifact",
        "verifier",
        false,
        undefined,
        context,
        { transactionId: "attempt" },
      );
      expect(request.mock.calls.map(([url]) => url)).toEqual(
        scenario === "match" ? ["/session"] : ["/session", "/exchange"],
      );
    },
  );
});

describe("Passkey registration inputs", () => {
  it("forwards custom fields and a fresh human verification proof before the WebAuthn ceremony", async () => {
    vi.stubGlobal("PublicKeyCredential", class {});
    vi.stubGlobal("navigator", { credentials: {} });
    let sent: Record<string, unknown> | undefined;
    const client = new PasskeyAuthImpl({
      issuer,
      clientId: "app",
      crypto: crypto(),
      exchangeToken: async () => ({}),
      http: {
        fetch: async <T>(_url: string, options?: { body?: unknown }) => {
          sent = JSON.parse(String(options?.body));
          return { ok: false, status: 400, data: {} } as HttpResponse<T>;
        },
      },
    });
    await client.signUp({
      email: "u@example.com",
      customFields: { department: "engineering" },
      humanVerificationResponse: "proof",
    });
    expect(sent).toMatchObject({
      custom_fields: { department: "engineering" },
      human_verification_response: "proof",
    });
  });
});
