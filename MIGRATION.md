# Migrating to Web SDK 0.2

Web 0.2.1 uses Core 0.2.4. Publish the corresponding Core release before Web. The development workspace links the sibling `../js-core/packages/core`; `pnpm pack` replaces `workspace:^` with the release's semver dependency. Published applications install Web normally and do not need the sibling checkout. The publish workflow checks out the matching fixed Core revision, builds both packages, and stages the `pnpm pack` output so dependency ranges and the migration/examples files match the tested tarball. Update that revision when changing the paired Core release.

## One configuration and one session

```ts
const auth = await createAuthrim({
  issuer: "https://auth.example.com",
  clientId: "web-app",
  redirectUri: `${location.origin}/auth/callback`,
  resource: "https://api.example.com",
});

await auth.signIn();
// On the callback page:
const result = await auth.handleCallback();
if (result.error) showError(result.error);
```

`enableOAuth` is deprecated and unnecessary. The `oauth` namespace is always present; lower-level helpers remain available. Initial creation does not fetch discovery or public client configuration. `redirectUri`, `scopes`, `resource`, and `audience` supply defaults, and per-call values override them.

Direct Auth, OAuth, and handoff share token state. Use the same `session.get()`, `fetch()`, and `signOut()` after any login method. Do not write internal storage keys to establish a session. Tokens default to memory; PKCE/state transactions use short-lived sessionStorage so a redirect can finish on a new page instance. DPoP keys use non-extractable CryptoKeys in IndexedDB.

Authenticated requests are limited to the issuer, configured resource origins, and explicit `allowedOrigins`. Configure `resource` for your API, or `allowedOrigins` when its audience is opaque. Cookie requests and BFF endpoints must be same-origin. A per-request `profile` cannot change session mode.

Token-profile `session.get()` reads standard UserInfo with the shared Core transport. Its public user ID is the authenticated `sub` (including pairwise subjects), and its session view has no managed-cookie session identifier. Access-token dates describe token validity. When the current JWT targets only your API, Core obtains a UserInfo-targeted token through the existing token exchange and keeps it separate from the API token. If the client restricts `allowed_token_exchange_resources`, allow the issuer's UserInfo resource as well as your API; existing grant/scope policy still applies. Issuer-audience and opaque tokens use UserInfo directly. A UserInfo 401 clears credentials; an outage returns an error.

Social `state` is SDK-managed and provider scopes come from the administrator's provider configuration. Per-call `state`/`scopes` overrides now return a configuration error instead of being silently ignored. Social redirect callbacks accept either `code` or the default SSO `handoff_token`, always with the saved state. `social.handleCallback()` performs the exchange; applications do not select a different SDK path according to the provider's SSO setting. Popup callbacks must post both the artifact and state from the actual opened window:

```js
const params = new URLSearchParams(location.search);
window.opener.postMessage(
  {
    type: "authrim:social:callback",
    code: params.get("code") ?? undefined,
    handoff_token: params.get("handoff_token") ?? undefined,
    state: params.get("state"),
    error: params.get("error") ?? undefined,
    error_description: params.get("error_description") ?? undefined,
  },
  location.origin,
);
// The SDK closes the popup after accepting its message.
```

The paired server preserves RP state through the upstream callback and error return. In token mode the SDK redeems a handoff into a short-lived PKCE-bound artifact, then uses canonical `/token` issuance with its provider binding and the same DPoP key. Legacy low-level `handoff.verify()` responses remain opaque RP session tokens; they are not canonical OAuth access tokens. Use `social` for a service Flow, or `handoff.verifyAndSave()` for an already established handoff transaction. Both profiles redeem Social handoffs into credential proofs, continue the assigned Flow using a scoped temporary credential, and exchange the final artifact only after completion. Cookie mode then uses the existing configured session exchange endpoint; the BFF forwards DPoP and Runtime Flow authorization headers only to their intended routes. Upgrade Core, Web and the server together. The server now saves both the Direct Auth challenge and its canonical authorization-code record for Social code and handoff issuance. Direct Auth codes must use the `direct-auth-finish` grant so provider/Flow checks cannot be bypassed with a standard authorization-code request.

`signIn(options)` navigates to the authorization/login entry point (or opens a popup when `{ mode: 'popup' }` is passed). In cookie mode it forwards `redirect_uri`, `scope`, repeated `resource`, `audience`, `prompt`, `login_hint`, `max_age` (including zero), and `acr_values` to the same-origin login endpoint. That backend owns validation, state/nonce/PKCE and OAuth completion. `redirectUri` is the OAuth callback; it is not a post-login destination. State and nonce are SDK/backend-managed and manual overrides return a configuration error.

Social uses the application's top-level `scopes` (default `openid profile`) for Authrim tokens. These are carried through the server's saved request and both callback formats. Provider scopes remain administrator-controlled; `SocialLoginOptions.scopes` does not configure Authrim scopes. The token endpoint rejects scopes outside the client's allowed list. This requires the matching Bridge update, including cookie-bound RP scope preservation.

Sign-out persists a scoped revocation marker in the credential store, including when PKCE transactions use a different store or an adapter has no `getAll()`. Another client or tab sharing that credential store invalidates an in-flight callback, Direct Auth exchange, or handoff; responses are checked before and after storage. The marker contains no credential and may remain after logout. Marker or transaction-cleanup failures do not prevent local token removal, and Core reports the storage error. A delayed UserInfo 401 clears credentials only when they still match the request's original access token; it cannot sign out a newer login.

Ordinary refresh does not invalidate a pending new login. An old refresh response or retry cannot overwrite newer credentials or emit `session:expired` for the newer login.

Sign-out invalidates OAuth callbacks, popup/iframe attempts, Social and handoff work before clearing the session. A late result cannot save credentials or emit a successful login. Await sign-out before starting a new attempt.

## Results and events

Social popup and redirect exchanges preserve the server's public `error_code`, OAuth error, HTTP `status`, and retryability in `{ data, error }`. A policy denial and a temporary policy-store outage remain distinguishable; applications can use `error.status` and `error.retryable` without parsing messages.

Session operations, sign-out helpers, handoff, devices, Step-Up, and delegated-profile operations return `{ data, error }`. Check `error` before reading `data`. Synchronous helpers remain synchronous. Advanced OAuth URL builders can throw configuration errors; `auth.fetch()` keeps native `Response` and network-error behavior.

```ts
const { data, error } = await auth.devices.list();
if (error) showError(error);
else renderDevices(data.devices);
```

`auth:login` may omit `session` and `user` when only tokens were returned; its method can be `oauth`. `token:refreshed` carries `expiresAt`, not a fabricated session. Events never carry token values. Use `session.get()` for actual session/user data.

## RBAC ABAC and ReBAC

```ts
const snapshot = await auth.authorization.get();
const result = await auth.authorization.check({
  resource: "documents",
  id: "doc_123",
  action: "read",
});
if (result.error) showError(result.error);
else if (result.data.allowed) showReadAction();
```

`get()` returns a display snapshot from one source and preserves scopes and omitted claims. `check()` and `checkBatch()` use the unified Check API for RBAC, ABAC, and ReBAC. The server binds self checks to the token subject; browsers cannot supply another subject, resource ownership/attributes, or contextual relationship tuples.

Enable Check API on the server. Register resources and their attributes/relations for ABAC/ReBAC self checks. Configure `checkResource` when `check.audience` differs from the issuer and permit the client's required token exchange. Denial returns `data.allowed: false`; a disabled API, wrong audience, or outage returns `error`. An error never grants permission.

Services validate the original access token and DPoP proof, then normalize claims from that validated surface into request context. ID-token/UI snapshots and client-supplied role headers are not service-side authority. Resource Server Destination Profiles still control introspection disclosure. Framework middleware belongs to the Server SDK update.

## Service Flow contracts

Direct Auth now obtains the service's published Runtime Flow before authentication. Enable Login Runtime Flow and publish/assign the login and registration Flows required by your app. A disabled runtime, missing assignment, missing method list, expired interaction, or changed step never falls back to unscoped authentication.

```ts
// Optional: obtain the contract first to render your own UI.
const { data: flow, error } = await auth.flow.start();
if (error) showError(error.message);
else renderStep(flow.step);

// Automatically starts/resumes the service Flow, verifies the offered method,
// and carries its interaction through the credential ceremony.
const result = await auth.passkey.login();

// Registration uses the service's registration Flow.
await auth.flow.start({ kind: "registration" });
await auth.emailCode.send(email, { type: "signup" });
```

`flow.get()` resumes the same signed interaction across page reloads. `flow.start()` explicitly starts a new attempt. `flow.submit({ selectedHandle, input })`, `flow.back(screenKey)`, and `flow.cancel()` use the active contract internally; applications do not copy contract hashes, signatures or step identifiers into requests. Email PKCE attempts now survive reload in the same scoped tab storage; `emailCode.getPendingVerification()` exposes only the email/attempt ID/expiry needed to restore the code page. A legitimate forward transition keeps its attempt binding, while back/cancel or an unexpected visit invalidates it. Pass `visitId` from the rendered view to `flow.submit` to reject an outdated form. A completed Flow removes its resume pointer. Await `emailCode.clearPendingVerification(email)` to remove a persisted attempt.

Submit only user-approved input and choices. The SDK does not render screens, accept consent automatically, or navigate to a returned completion/cancellation URL. Browser cancellation requires a same-origin Runtime endpoint/proxy; its structured form-post response is intentionally not exposed through cross-origin CORS. `flow.get()` exposes the current step and `backScreens`; a completed submit exposes the server's `output`. Errors preserve `field`, `problem`, `category`, `action`, `interactionId`, server code and HTTP status; after `step_conflict` or `consent_changed`, resume with `flow.get()` and render the current terms/step, rather than starting another interaction.

Token-only Direct Auth supports authentication-only Flows. If the contract contains additional rendered steps or consent items on the authentication step, it returns `interaction_required` before sending credentials. Use `signIn()` to execute the full authorization Flow, or a managed-session backend in cookie mode. Browser OAuth access tokens are not substituted for the managed session that the current Runtime API requires.

Cookie-mode custom UI requires `serverSession.flowEndpoint`, a same-origin **proxy base URL**; the SDK appends `/api/v1/login/interactions/...`. The backend must proxy only supported Runtime routes and forward the correct managed Authrim session/CSRF context. Its artifact exchange must establish that same managed session and defer protocol continuation until the Flow has finished. The [service-flow example](examples/service-flow/README.md) includes a Fetch API proxy plus generated and handwritten form bindings tested against the real handlers. The SDK does not create backend routes. The current Admin Console Flow uses published `flow_versions`/`flow_assignments`; the legacy `/api/flow/*` engine is not used.

Passkey, email and social attempts carry `X-Authrim-Interaction-Id` or the corresponding provider-start parameter. The paired Authrim change additionally checks the recorded artifact method against the assigned service profile before issuing Direct Auth tokens or a managed session. Token issuance also validates the recorded live interaction; managed sessions retain their existing interaction/protocol checks, including SAML. Omitting the interaction or supplying another client's/wider interaction cannot broaden the assigned method policy. This SDK release and the matching server change must be deployed together for that guarantee.

## Cookie sessions and FAPI

`profile: 'cookie'` uses same-origin BFF endpoints. Defaults match the existing SvelteKit Direct Auth session handlers:

| Operation                     | Endpoint                                              |
| ----------------------------- | ----------------------------------------------------- |
| Redeem a Direct Auth artifact | POST `/authrim/session/exchange`                      |
| Read session and user         | GET `/authrim/session`                                |
| Log out                       | POST `/authrim/session/logout`                        |
| Start backend OAuth           | `/authrim/login`                                      |
| Self authorization check      | POST `/authrim/check` and POST `/authrim/check/batch` |

Provide `serverSession` overrides for different routes. OAuth completion requires an explicit `serverSession.callbackEndpoint`, or a backend route registered as the redirect URI. The application/backend must implement login, callback, and Check proxy routes; the SDK does not create routes. Responses contain session/user data without OAuth tokens or device secrets. Step-Up, devices, and delegated-profile operations in cookie mode require a same-origin `serverSession.apiEndpoint` proxy that authenticates the session and allow-lists its supported Authrim routes. Browser bearer headers are stripped before proxying.

Mutations forward the configured double-submit CSRF cookie; the backend must issue and verify it and authenticate the session.

`security: 'fapi2'` or `'fapi2-message-signing'` requires cookie mode and a confidential backend configured for that profile. `signIn()` requests that profile at the backend login route. The backend must enforce it with Core's FAPI configuration, registered signing credentials, and validated endpoints. Direct Auth artifact redemption is not a replacement for the FAPI authorization flow. Selecting cookie mode alone does not make an integration FAPI compliant. These local tests are not OIDF certification.

Legacy browser mode is rejected. Cookie sessions cannot request browser-held refresh tokens. Browser token sessions require stable IndexedDB DPoP keys; failure does not fall back to Bearer. Shared localStorage refresh tokens also require Web Locks. Prefer memory, or explicit sessionStorage persistence when necessary.

## Development checks

Clone `js-core` next to `js-web`, then run `pnpm install` in `js-web`. `pnpm test` builds the linked Core and runs the unit suite and real-Core contract suite. `pnpm build` emits ESM/CJS and a UMD bundle. Pack both packages and verify them together before release; do not substitute a registry Core that lacks these APIs.

## Flow recovery and registration inputs

`emailCode.send` can resend from the code screen after reload or code expiry, using only the same
recorded Flow attempt. Pass `customFields` and `displayName` for registration; Passkey `signUp`
also accepts `customFields`. Both credential methods accept `humanVerificationResponse`; provide
a fresh widget proof for every send or ceremony. Proofs are never persisted or automatically
reused. The form example's `readAuthenticationForm` maps the same generated/handwritten fields
to these options.

A verified email attempt retains its short-lived artifact and PKCE until session exchange succeeds.
`getPendingVerification().phase` is `code` or `exchange`; retry `verify(email, "")` for the latter.
Cookie recovery requires the paired Authrim server's non-secret transaction correlation and matches
the attempt, client, and Flow before accepting a still-valid existing cookie. After artifact expiry,
the SDK erases the artifact and PKCE and only checks that cookie; it never posts expired credentials.
Exchange metadata remains until the Flow expires, so `expiresAt`, `hasPendingVerification`, and
`getRemainingTime` describe this recovery window in `exchange` phase, not artifact validity.
Without a matching cookie, request a new code; token mode also requires a new code after expiry.
Signed Flow resume can recover a lost forward-submit response using server-confirmed visit ancestry.
It cannot carry an attempt across back navigation or unrelated visits; this needs the paired server
change that records forward visit parents. A successful back invalidates
an attempt; a rejected back does not. Submitted registration attributes needed for resend are kept
only for the active Flow lifetime, alongside its credential transaction, and cleared on completion,
new start, successful back/cancel or sign-out. Unsubmitted drafts remain application-owned.

Session dates are normalized to ISO strings at the SDK boundary. `Session.id` is now optional,
matching managed sessions that do not expose a browser-visible identifier. The example proxy
omits the underlying managed authentication ID on both exchange and session reads.

`signOut()` invalidates pending Direct Auth work immediately and waits for in-flight artifact
exchanges before sending backend logout, so a delayed Cookie response cannot restore a session
after logout finishes. Obsolete results return `invalid_state` and do not emit `auth:login`.

If the final Flow submit committed but its response was lost, call `flow.get()` after reload.
With the paired server update, it can return `completed: true` and the saved `output` only for
the signed interaction and the same still-valid managed session, before interaction expiry.
It does not repeat consent or protocol issuance, or extend a protocol result's lifetime.
The SDK removes the resume pointer once it receives the completed result.

Passkey start/finish errors now preserve the server code, HTTP status, field and reason/problem.
Validation and policy refusals are no longer reported as network failures. Applications can use
the same `error.field` / `error.problem` handling as their ordinary Flow forms.

Direct authentication can now continue required consent, profile inputs and email verification
in a token profile as well as a cookie profile. If a credential method returns
`interaction_required`, render `auth.flow.get()` and continue with `auth.flow.submit()`.
The SDK finalizes tokens/session and emits `auth:login` only when the Flow completes.
A passkey registration's address verification uses `auth.flow.emailCode.send/verify`.
The paired server and Core/Web SDK changes must ship together; `authenticationOnly`
no longer limits token clients to single-screen Flows.
