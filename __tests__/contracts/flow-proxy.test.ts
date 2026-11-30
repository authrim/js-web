import { describe, expect, it, vi } from "vitest";
import { proxyRequest } from "../../examples/service-flow/server.js";

const appOrigin = "https://app.example.com";
const config = {
  appOrigin,
  issuer: "https://auth.example.com",
  clientId: "app-client",
};
const post = (path: string, origin = appOrigin, body = {}) =>
  new Request(`${appOrigin}${path}`, {
    method: "POST",
    headers: {
      Origin: origin,
      "Content-Type": "application/json",
      Cookie: "app_private=hidden; authrim_session=session-id",
    },
    body: JSON.stringify(body),
  });

describe("service Flow proxy example", () => {
  it("rejects foreign origins, unknown routes and methods before contacting Authrim", async () => {
    const send = vi.fn();
    for (const request of [
      post("/authrim/session/exchange", "https://evil.example"),
      post("/authrim/runtime/api/flow/init"),
      new Request(`${appOrigin}/authrim/session/exchange`),
    ]) {
      expect(
        (await proxyRequest(request, { ...config, fetch: send })).status,
      ).toBeGreaterThanOrEqual(400);
    }
    expect(send).not.toHaveBeenCalled();
  });
  it("binds the exchange client and channel and forwards only managed cookies", async () => {
    const send = vi.fn(async (url, init) => {
      expect(url.href).toBe(
        "https://auth.example.com/api/v1/auth/direct/session",
      );
      expect(init.headers.get("Cookie")).toBe("authrim_session=session-id");
      expect(JSON.parse(init.body)).toMatchObject({
        client_id: "app-client",
        channel: "browser",
      });
      return new Response(
        JSON.stringify({ session: { id: "raw-cookie-credential" }, user: {} }),
        {
          headers: {
            "Set-Cookie":
              "authrim_session=new-session; Domain=auth.example.com; Path=/; Secure; HttpOnly; SameSite=Lax",
          },
        },
      );
    });
    const response = await proxyRequest(
      post("/authrim/session/exchange", appOrigin, {
        client_id: "attacker",
        channel: "native",
      }),
      { ...config, fetch: send },
    );
    expect(response.headers.get("Set-Cookie")).toContain("HttpOnly");
    expect(response.headers.get("Set-Cookie")).not.toContain("Domain=");
    expect(response.headers.get("Cache-Control")).toBe("no-store");
    expect((await response.json()).session).not.toHaveProperty("id");
  });
  it("refuses accidental OAuth token exposure in the cookie exchange", async () => {
    const response = await proxyRequest(post("/authrim/session/exchange"), {
      ...config,
      fetch: async () =>
        new Response(JSON.stringify({ access_token: "must-not-leak" })),
    });
    expect(response.status).toBe(502);
    expect(await response.text()).not.toContain("must-not-leak");
  });
  it("forwards scoped Flow proof and nonce only on the supported Runtime routes", async () => {
    const request = post(
      "/authrim/runtime/api/v1/login/interactions/flow-1/authenticate",
      appOrigin,
      { client_id: "app-client" },
    );
    request.headers.set("X-Authrim-Flow-Authorization", "flow_auth:bounded");
    request.headers.set("DPoP", "bound-proof");
    const response = await proxyRequest(request, {
      ...config,
      fetch: async (_url, init) => {
        expect(init.headers.get("X-Authrim-Flow-Authorization")).toBe(
          "flow_auth:bounded",
        );
        expect(init.headers.get("DPoP")).toBe("bound-proof");
        return new Response(JSON.stringify({ error: "use_dpop_nonce" }), {
          status: 401,
          headers: { "DPoP-Nonce": "next-nonce" },
        });
      },
    });
    expect(response.status).toBe(401);
    expect(response.headers.get("DPoP-Nonce")).toBe("next-nonce");
  });
  it("does not start another RP or a tenant default through the RP Runtime proxy", async () => {
    const send = vi.fn();
    expect(
      (
        await proxyRequest(
          post("/authrim/runtime/api/v1/login/interactions/start", appOrigin, {
            client_id: "another-rp",
          }),
          { ...config, fetch: send },
        )
      ).status,
    ).toBe(403);
    expect(send).not.toHaveBeenCalled();
    const own = vi.fn(async (_url, init) => {
      expect(JSON.parse(init.body).client_id).toBe(config.clientId);
      return new Response("{}");
    });
    expect(
      (
        await proxyRequest(
          post("/authrim/runtime/api/v1/login/interactions/start"),
          { ...config, fetch: own },
        )
      ).status,
    ).toBe(200);
  });
});
