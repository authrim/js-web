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
});
