# Service Flow: generated and handwritten forms

This example uses the **current Admin Console Flow**: `/api/admin/flows` publishes
`flow_versions`, assignments select that version, and `/api/v1/login/interactions/*`
executes it. The legacy `/api/flow/*` API is not used.

Publish and assign the application's login/registration Flow in Admin Console and enable
Login Runtime Flow on Authrim. Both `token` and `cookie` profiles support the assigned
multi-screen Flow. Authentication creates a short-lived credential for that Flow only;
the SDK issues application tokens or the managed session after all required steps finish.
A token profile calls Runtime directly. The cookie profile uses the proxy below.

`server.js` is a Fetch API handler for the application server. Mount it at `/authrim/*`
with server-owned configuration (Node 22+ or an equivalent Fetch runtime):

```js
import { proxyRequest } from "./server.js";

// In your application's request handler:
return proxyRequest(request, {
  issuer: "https://auth.example.com",
  clientId: "web-app",
  appOrigin: "https://app.example.com",
});
```

Register the application origin for this Authrim client. The proxy validates Origin,
forwards only the supported routes and managed cookies, pins the exchange client/channel,
and rehosts Authrim's HttpOnly session cookie on the application host. It implements
exchange/session/logout and Runtime routes; OAuth/FAPI login and authorization Check
routes use the application's corresponding backend integration.

Initialize the browser client once per page:

```js
import { createAuthrim } from "@authrim/web";
import {
  renderForm,
  readForm,
  readAuthenticationForm,
  showError,
} from "./forms.js";

const auth = await createAuthrim({
  issuer: "https://auth.example.com",
  clientId: "web-app",
  profile: "cookie",
  serverSession: { flowEndpoint: "/authrim/runtime" },
});
let { data: current, error } = await auth.flow.get();
if (error) throw error;
if (!current) {
  const existing = await auth.session.get();
  if (existing.error) throw existing.error;
  if (existing.data?.session) {
    // Already signed in: show the application instead of starting another Flow.
  } else {
    ({ data: current, error } = await auth.flow.start());
    if (error) throw error;
  }
}
// Render/bind the Flow only when current is non-null.
```

For automatic generation, call `renderForm(form, current.step)`. The example renders
ordinary text/select/radio/checkbox fields and consent using server IDs and localized
labels. It respects hidden/conditional rows. Authentication widgets remain explicit
SDK calls, and layout/styling belong to the application. It never executes HTML supplied
in a statement. This is an example form adapter, not an additional SDK UI framework.

For handwritten UI, use the same IDs as `name` attributes. `readForm` checks that controls
required by the current contract exist, so changes to the published screen are visible
as a binding error:

```html
<form id="profile" novalidate>
  <label
    >Department
    <select name="department">
      <option value=""></option>
      <option value="engineering">Engineering</option>
    </select>
  </label>
  <label><input type="checkbox" name="confirmed" />Confirm</label>
  <!-- On a consent step, statement IDs identify the checkbox/radio controls. -->
  <label><input type="checkbox" name="consent:statement_terms" />I agree</label>
  <button>Continue</button>
</form>
```

Submit either form through the same code. Capture the rendered visit so an old form
cannot submit to a different step after back/navigation. Keep the form on ordinary
validation errors. A contract conflict requires resuming and rendering again, with the
person reviewing the current terms:

```js
const rendered = current;
form.onsubmit = async (event) => {
  event.preventDefault();
  const result = await auth.flow.submit({
    selectedHandle: "submitted",
    visitId: rendered.interaction.current_visit_id,
    input: readForm(form, rendered.step),
  });
  if (result.error) {
    alertElement.textContent = showError(form, result.error);
    if (["step_conflict", "consent_changed"].includes(result.error.error)) {
      const resumed = await auth.flow.get(); // same signed interaction, never a new start
      if (resumed.error) {
        alertElement.textContent = resumed.error.message;
        return;
      }
      current = resumed.data;
      // Render current.step and bind a new handler capturing that visit.
    }
    return;
  }
  current = result.data;
  if (current.completed) {
    // Route only to your configured/allowed destination from current.output.
    // The server may complete during this submit; do not submit another completion blindly.
  } else {
    // Render current.step and bind its handler.
  }
};
```

Inputs use `input.fields`; errors contain `field` and `problem` (for example `required`
or `unknown_field`) as well as the server code, HTTP status and recovery action.
Checkbox consent sends `granted`/`denied`; radio consent sends `selected` with the
server option's value. Display-only statements require no synthetic acceptance.
The backend remains the authority for required fields, choices, consent and permissions.

For an email → code-screen → consent/profile Flow:

```js
const sent = await auth.emailCode.send(email); // PKCE and Flow binding are automatic
if (sent.error) throw sent.error;
// Submit an explicit code-screen transition only when the published Flow requires it.
// On the code page, including after reload:
const pending = auth.emailCode.getPendingVerification();
if (pending) {
  const verified = await auth.emailCode.verify(pending.email, code);
  if (verified.error && verified.error.error !== "interaction_required") {
    showError(form, verified.error);
  } else {
    const next = await auth.flow.get();
    if (next.error) throw next.error;
    current = next.data; // Render the remaining consent/input step, or enter the application.
  }
}
```

`interaction_required` after a credential was verified means required Flow steps remain.
Use `flow.get()` and `flow.submit()` for both generated and handwritten forms. A required
consent is never accepted automatically. The `completed` response means the SDK has also
finished the token/session exchange; `auth:login` fires at that point. Passkey and Social
methods follow the same contract. Start registration explicitly with
`auth.flow.start({ kind: "registration" })`; Social uses that active Flow's kind.

If a passkey registration reaches an `email_verification` step, verify the address for
that same account with the Flow API, rather than starting another email sign-up:

```js
const sent = await auth.flow.emailCode.send(email);
if (sent.error) throw sent.error;
// Keep attemptId with the rendered page's state when navigating/reloading.
const checked = await auth.flow.emailCode.verify(sent.data.attemptId, code);
if (checked.error) showError(form, checked.error);
else current = checked.data;
```

The signed Flow pointer, temporary Flow credential and PKCE verifier use scoped tab
sessionStorage. Reload resumes that same interaction and checks the current server state.
A separate tab's logout invalidates the saved authentication. A successful final exchange,
new start, successful cancel, or sign-out removes the pending Flow credential. Back and
stale-form checks still use server-issued visits; unsubmitted drafts remain app state.
No application token or HttpOnly session is created while required steps remain.
Human Verification proofs are single use: provide a fresh proof for each send/resend;
the SDK does not persist them.

On the code screen, including after expiry or reload, call the same `emailCode.send(email, options)`
to resend. The SDK resumes only its recorded mail attempt and rechecks the original method policy.
Do not submit the method selector again after a resend. A refused back leaves the attempt usable;
a successful back invalidates it.

Before the Flow credential is established, an email attempt in `exchange` can retry the
accepted credential using `emailCode.verify(pending.email, "")`. Once the Flow credential
exists, resume with `flow.get()` instead of verifying the OTP again. Expired credentials
require a new authentication. Final OAuth token issuance is single use: if the server
consumed the final artifact but its response was lost, surface the error and restart
explicitly; the SDK does not silently select another Flow.


For registration, forward the fields and current widget proof to the credential API:

```js
renderForm(form, current.step, {
  humanVerification: (container, setResponse) => {
    // Mount the tenant's configured widget here. Its success callback calls setResponse(token);
    // expiry/error calls setResponse(""). For handwritten UI use an input named
    // human_verification_response (cf-turnstile-response is also accepted by the form adapter).
    mountConfiguredWidget(container, {
      onSuccess: setResponse,
      onExpire: () => setResponse(""),
    });
  },
});
const attributes = readAuthenticationForm(form, current.step);
await auth.emailCode.send(email, { type: "signup", ...attributes });
// Or, for a Passkey registration:
await auth.passkey.signUp({ email, ...attributes });
// Existing-account Passkey login accepts the same fresh proof:
await auth.passkey.login({ humanVerificationResponse: freshProof });
```

The widget provider remains application-owned; the SDK transports its proof to Authrim.
The server validates registration attributes against the resolved Screen and Identity Schema.
Its email endpoint deliberately returns an accepted response for suppressed delivery, so a missing
or denied proof must never be interpreted as a delivered message.

Public SDK Session dates are ISO strings. `session.id` is optional: a managed HttpOnly session
need not expose an identifier to browser JavaScript. This proxy omits the underlying credential
ID on both exchange and session reads. If the final submit response is lost after server commit,
`flow.get()` after reload can return `completed: true` and `output` for the signed interaction
and the same live managed session. Handle that output before rendering a form; `step` is null.
Recovery never repeats consent or protocol issuance and does not extend protocol-result expiry.
The SDK removes its resume pointer once it receives the completed result; a later reload reads
the existing session instead of starting another login automatically.

Await `auth.signOut()` when leaving an authentication attempt. It invalidates pending work and
waits for exchanges already in flight before revoking the resulting Cookie. An obsolete
credential operation returns `invalid_state` without a login event or restored pending state.
Passkey registration errors preserve the same server field/status/reason information as email
registration, so the form can mark the refused field instead of suggesting a network retry.

`auth.flow.back(current.backScreens[0])` uses the server's permitted destination.
`auth.flow.cancel()` is available only when `current.interaction.cancel_available` is true;
the proxy requests the structured response. The application handles the returned redirect
or form-post data. Back/cancel/new visits invalidate an outstanding authentication attempt.

## Social callback and handoff

The same `auth.social` methods handle both server callback formats (`code` or `handoff_token`, plus `state`). The popup callback page must post `type: "authrim:social:callback"`, the returned artifact or error, and `state` to `window.opener` with `location.origin` as target origin. See the complete callback snippet in `MIGRATION.md`. The SDK checks state and the opened window and closes it after acceptance; do not close before posting. Register that callback URI on the client.

This proxy routes handoff requests through the existing `/authrim/session/exchange` endpoint to Authrim's `/handoff/finalize`. It pins the client ID and cookie-only mode on the server, rehosts only managed cookies, and then lets the SDK read `/authrim/session`. Runtime interaction and session-profile bindings survive handoff, so the next Flow submit still uses the same published Flow. No additional browser configuration is needed. The external IdP itself remains configured by the Authrim administrator. Cookie handoff checks the current assigned service Flow before issuing the RP session. A deleted method profile or refused provider cannot establish a new Cookie; a policy storage failure returns an error.

## Run the integration checks

Place `authrim`, `js-core`, and `js-web` next to one another, install their dependencies,
then build Core followed by Web. In the main `authrim` checkout:

```sh
pnpm --filter @authrim/ar-lib-core build
AUTHRIM_SDK_BROWSER=1 pnpm --filter @authrim/ar-auth exec vitest run \
  src/__tests__/sign-in-sequence.test.ts -t 'current SDK browser integration'
```

Chromium runs both generated and handwritten forms against the real Flow/OTP/session
handlers, actual CSRF middleware, published-runtime SQLite tables and ChallengeStore.
Mail delivery, external IdP responses and infrastructure stores are local fixtures. A Social popup case also exercises the actual handoff finalization handler; separate Bridge tests cover provider start/callback and state return. The tests use this
proxy and real HttpOnly browser cookies, including reload at code/consent/profile,
wrong code retry, resend, mandatory Human Verification, required registration attributes, changed consent terms, field errors, unknown fields, refused back, stale visits, and lost exchange requests/responses.
There is no external service dependency or deployment in this test.
