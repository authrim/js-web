import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { webcrypto } from "node:crypto";
import { createAuthrim } from "../../src/authrim.js";
import { createFakeIndexedDB } from "../helpers/indexeddb.js";
import { SessionAuthImpl } from "../../src/direct-auth/session.js";

const issuer = "https://auth.example.com";
const config = {
  issuer,
  clientId: "app",
  profile: "cookie" as const,
  serverSession: { flowEndpoint: "/authrim/runtime" },
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
const session = {
  userId: "user",
  createdAt: Date.now(),
  expiresAt: Date.now() + 3600000,
};
function flow(kind = "login") {
  return json({
    schema_version: "authrim.login_ui.contract.v1",
    interaction: {
      id: "flow",
      state: "active",
      flow_id: "f",
      flow_version_id: "v",
      current_step_id: "auth",
      current_visit_id: "visit",
      expires_at: Math.floor(Date.now() / 1000) + 900,
    },
    contract: {
      flow_kind: kind,
      ui: {
        steps: [
          {
            id: "auth",
            source_node_id: "auth",
            component:
              kind === "login"
                ? "authentication_method_selector"
                : "registration_method_selector",
            render: true,
            config: { output_handles: ["mail_otp", "passkey"] },
          },
        ],
      },
    },
    signature: "sig",
    contract_hash: "hash",
    expires_in: 900,
  });
}
beforeEach(() => {
  sessionStorage.clear();
  localStorage.clear();
  vi.stubGlobal("crypto", webcrypto);
  vi.stubGlobal("indexedDB", createFakeIndexedDB());
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it("drains a delayed Cookie exchange before logout and rejects its obsolete result", async () => {
  let release!: (response: Response) => void;
  let reached!: () => void;
  const started = new Promise<void>((resolve) => (reached = resolve));
  const held = new Promise<Response>((resolve) => (release = resolve));
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/authenticate"))
        return json({ flow_authorization: "flow_auth:proof", expires_in: 600 });
      if (url.endsWith("/submit"))
        return json({
          interaction: {
            id: "flow",
            state: "completed",
            current_step_id: null,
          },
          step: null,
          completed: true,
          authentication: {
            direct_auth_artifact: "final-artifact",
            expires_in: 60,
          },
          output: null,
        });
      if (url.endsWith("/start")) return flow();
      if (url.endsWith("/send"))
        return json({
          attempt_id: "attempt",
          expires_in: 300,
          masked_email: "u***@example.com",
        });
      if (url.endsWith("/verify"))
        return json({ direct_auth_artifact: "artifact", expires_in: 60 });
      if (url.endsWith("/exchange")) {
        reached();
        return held;
      }
      if (url.endsWith("/logout")) return json({ success: true });
      if (url.endsWith("/session")) return json({ error: "no_session" }, 401);
      throw Error(url);
    }),
  );
  const auth = await createAuthrim(config);
  const events: string[] = [];
  auth.on("auth:login", () => events.push("login"));
  auth.on("auth:logout", () => events.push("logout"));
  expect((await auth.emailCode.send("u@example.com")).error).toBeNull();
  const verification = auth.emailCode.verify("u@example.com", "123456");
  await started;
  let loggedOut = false;
  const logout = auth.signOut().then((result) => {
    loggedOut = true;
    return result;
  });
  await Promise.resolve();
  expect(loggedOut).toBe(false);
  expect((await auth.emailCode.send("u@example.com")).error?.error).toBe(
    "invalid_state",
  );
  release(json({ session, user: { id: "user" } }));
  expect((await verification).error?.error).toBe("invalid_state");
  expect((await logout).error).toBeNull();
  expect(events).toEqual(["logout"]);
  expect((await auth.session.get()).data).toBeNull();
});

it("preserves passkey registration field validation details", async () => {
  Object.defineProperty(window, "PublicKeyCredential", {
    value: class {},
    configurable: true,
  });
  Object.defineProperty(navigator, "credentials", {
    value: {},
    configurable: true,
  });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/interactions/start")) return flow("registration");
      if (url.endsWith("/passkey/signup/start"))
        return json(
          {
            error: "invalid_request",
            error_code: "AR_VALIDATION",
            field: "department",
            reason: "signup_screen_required",
            error_description: "Department is required",
          },
          400,
        );
      throw Error(url);
    }),
  );
  const auth = await createAuthrim(config);
  const result = await auth.passkey.signUp({ email: "u@example.com" });
  expect(result.error).toMatchObject({
    error: "invalid_request",
    code: "AR_VALIDATION",
    field: "department",
    status: 400,
    problem: "signup_screen_required",
    retryable: false,
  });
});

it("does not resurrect an email attempt whose send completes after logout", async () => {
  let release!: (response: Response) => void;
  let reached!: () => void;
  const started = new Promise<void>((resolve) => (reached = resolve));
  const held = new Promise<Response>((resolve) => (release = resolve));
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/start")) return flow();
      if (url.endsWith("/send")) {
        reached();
        return held;
      }
      if (url.endsWith("/logout")) return json({ success: true });
      throw Error(url);
    }),
  );
  const auth = await createAuthrim(config);
  const send = auth.emailCode.send("u@example.com");
  await started;
  await auth.signOut();
  release(
    json({
      attempt_id: "late",
      expires_in: 300,
      masked_email: "u***@example.com",
    }),
  );
  expect((await send).error?.error).toBe("invalid_state");
  expect(auth.emailCode.getPendingVerification()).toBeNull();
  const restored = await createAuthrim(config);
  expect(restored.emailCode.getPendingVerification()).toBeNull();
});

it("does not cache a session read completed after logout", async () => {
  let release!: (response: Response) => void;
  let reached!: () => void;
  const started = new Promise<void>((resolve) => (reached = resolve));
  let first = true;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.endsWith("/logout")) return json({ success: true });
      if (url.endsWith("/session") && first) {
        first = false;
        reached();
        return new Promise<Response>((resolve) => (release = resolve));
      }
      return json({ error: "no_session" }, 401);
    }),
  );
  const auth = await createAuthrim(config);
  const read = auth.session.get();
  await started;
  await auth.signOut();
  release(json({ session, user: { id: "user" } }));
  expect((await read).error?.error).toBe("invalid_state");
  expect((await auth.session.get()).data).toBeNull();
});

it("does not install a token response returned during logout", async () => {
  let release!: (value: { ok: boolean; status: number; data: unknown }) => void;
  const held = new Promise<{ ok: boolean; status: number; data: unknown }>(
    (resolve) => (release = resolve),
  );
  const manager = new SessionAuthImpl({
    issuer,
    clientId: "app",
    http: {
      fetch: async <T>() =>
        (await held) as { ok: boolean; status: number; data: T },
    },
  });
  const exchange = manager.exchangeToken("artifact", "verifier");
  const rejected = expect(exchange).rejects.toMatchObject({
    code: "invalid_state",
  });
  const logout = manager.logout();
  release({
    ok: true,
    status: 200,
    data: { access_token: "late-token", token_type: "DPoP", expires_in: 3600 },
  });
  await rejected;
  await logout;
  expect(await manager.get()).toBeNull();
});
