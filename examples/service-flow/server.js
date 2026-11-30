// Mount at /authrim/* in an application server. Configuration is server-owned.
// Uses the current /api/v1/login/interactions runtime, never the legacy /api/flow API.
export async function proxyRequest(
  request,
  { issuer, clientId, appOrigin, fetch: send = fetch },
) {
  const url = new URL(request.url);
  if (url.origin !== appOrigin) return new Response(null, { status: 403 });
  const endpoints = {
    "/authrim/session/exchange": ["POST", "/api/v1/auth/direct/session"],
    "/authrim/session": ["GET", "/api/v1/auth/direct/session"],
    "/authrim/session/logout": ["POST", "/api/v1/auth/direct/logout"],
  };
  const runtime = url.pathname.match(
    /^\/authrim\/runtime(\/api\/v1\/login\/interactions\/(?:start|[a-zA-Z0-9_-]+\/(?:submit|back|cancel|authenticate|email-verification\/(?:challenge|send|verify))))$/,
  );
  let endpoint = runtime ? ["POST", runtime[1]] : endpoints[url.pathname];
  if (!endpoint) return new Response(null, { status: 404 });
  if (request.method !== endpoint[0])
    return new Response(null, { status: 405 });
  // Check the browser's actual origin before forwarding its session cookies.
  if (request.method !== "GET" && request.headers.get("Origin") !== appOrigin)
    return new Response(null, { status: 403 });
  const headers = new Headers({
    Origin: appOrigin,
    Accept: "application/json",
  });
  const cookies = (request.headers.get("Cookie") ?? "")
    .split(";")
    .filter((pair) => /^\s*authrim_(session|browser_state)=/.test(pair));
  if (cookies.length) headers.set("Cookie", cookies.join(";"));
  const interaction = request.headers.get("X-Authrim-Interaction-Id");
  if (interaction) headers.set("X-Authrim-Interaction-Id", interaction);
  {
    for (const name of ["X-Authrim-Flow-Authorization", "DPoP"]) {
      const value = request.headers.get(name);
      if (value && (runtime || name === "DPoP")) headers.set(name, value);
    }
  }
  if (endpoint[1].endsWith("/cancel"))
    headers.set("X-Authrim-Relay", "structured");
  let body;
  if (request.method === "POST") {
    let input;
    try {
      input = await request.json();
    } catch {
      return new Response(null, { status: 400 });
    }
    if (!input || Array.isArray(input) || typeof input !== "object")
      return new Response(null, { status: 400 });
    if (
      runtime &&
      ((input.client_id !== undefined && input.client_id !== clientId) ||
        (input.target_type !== undefined &&
          input.target_type !== "oidc_client") ||
        (input.target_id !== undefined && input.target_id !== clientId))
    )
      return new Response(null, { status: 403 });
    if (
      runtime &&
      endpoint[1].endsWith("/start") &&
      !input.resume_interaction_id
    )
      input = { ...input, client_id: clientId };
    if (!runtime) {
      if (
        url.pathname === "/authrim/session/exchange" &&
        input.handoff_token !== undefined
      ) {
        if (
          typeof input.handoff_token !== "string" ||
          typeof input.state !== "string" ||
          input.direct_auth_artifact !== undefined
        )
          return new Response(null, { status: 400 });
        endpoint = ["POST", "/handoff/finalize"];
        input = {
          handoff_token: input.handoff_token,
          state: input.state,
          client_id: clientId,
        };
      } else input = { ...input, client_id: clientId, channel: "browser" };
    }
    body = JSON.stringify(input);
    headers.set("Content-Type", "application/json");
  }
  const upstream = await send(
    new URL(issuer.replace(/\/+$/, "") + endpoint[1]),
    {
      method: request.method,
      headers,
      body,
      redirect: "manual",
    },
  );
  const responseHeaders = new Headers({
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
  });
  const nonce = upstream.headers.get("DPoP-Nonce");
  if (nonce) responseHeaders.set("DPoP-Nonce", nonce);
  let data;
  try {
    data = await upstream.json();
  } catch {
    return new Response(null, { status: 502 });
  }
  if (
    !runtime &&
    data &&
    ["access_token", "refresh_token", "id_token", "tokens"].some(
      (key) => key in data,
    )
  )
    return new Response(null, { status: 502 });
  // Authrim's opaque session ID authenticates requests: it remains in the HttpOnly cookie.
  if (!runtime && data?.session && typeof data.session === "object")
    delete data.session.id;
  // Rehost only Authrim's managed cookies as host-only cookies on the application origin.
  for (const cookie of upstream.headers.getSetCookie()) {
    if (/^authrim_(session|browser_state)=/.test(cookie))
      responseHeaders.append(
        "Set-Cookie",
        cookie.replace(/;\s*Domain=[^;]+/gi, ""),
      );
  }
  return new Response(JSON.stringify(data), {
    status: upstream.status,
    headers: responseHeaders,
  });
}
