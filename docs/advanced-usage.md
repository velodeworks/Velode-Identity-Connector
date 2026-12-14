# Advanced Usage

## Connection Storage

The connector keeps its connection in the application's own storage so every replica shares it: a
`velode_identity_connection` table it creates when the application has a `JdbcTemplate`. Declare a `ConnectionStore`
bean to keep it elsewhere. A custom store must implement atomic `create` and `compareAndSet(expected, updated)`;
a missing or changed expected value returns false. The previous unconditional `save` contract is removed.

Update Identity first, then update all connector replicas together after adapting custom stores. Older connector versions can overwrite newer connection
state. The stored format is unchanged.

If an administrator disconnects the application, or its storage is lost, the connector asks to connect again and the
panel shows the request as a reconnection of the same application. Connecting again takes a new invitation: the
application keeps running and answers `503` to sign-in, and its log says to create one and set
`velode.identity.invitation`. With several replicas, one started with the new invitation is enough, because they
share the key.

## Installing From GitHub Packages

Every release is also published to GitHub Packages. Add the repository under `<repositories>`:

```xml
<repository>
    <id>github-velode</id>
    <url>https://maven.pkg.github.com/velodeworks/Velode-Identity-Connector</url>
</repository>
```

and its credentials under `<servers>` in `~/.m2/settings.xml`, on developer machines and CI:

```xml
<server>
    <id>github-velode</id>
    <username>GITHUB_USERNAME</username>
    <password>${env.GITHUB_PACKAGES_TOKEN}</password>
</server>
```

`GITHUB_PACKAGES_TOKEN` is a GitHub personal access token (classic) with the `read:packages` scope, which GitHub
Packages requires even for public packages. Keep it out of git.

## Configuration

`velode.identity.name` overrides the name suggested to the administrator (default `spring.application.name`) and
`velode.identity.key-rotation` how often the key is replaced (default `30d`).

`velode.identity.invitation` is the one-use invitation an administrator creates in the Identity panel for the
application's address, valid for one hour. The connector sends it while it asks for a connection, and Identity
needs it only for a request it has not seen; a connected application does not use it, so it can be removed then.
It must be the 43 characters the panel shows, or the application does not start. The connector never logs it.

`velode.identity.renew-before` is how long before its access token expires a session is renewed (default `3m`, at
most `10m`). The access token lasts fifteen minutes; the connector's filter renews it on the first request within
that time, so a user at work never carries an expired one. `0` renews only once it has expired.

`velode.identity.outage-grace` is how long after its access token expired a session is still let in while Identity
cannot be reached to renew it (default `1h`, at most `24h`; `0` lets nobody in on an expired token). Users at work
keep working through a short outage, and each request let in this way logs a warning. A session Identity ended or
refused never gets it.

`velode.identity.login-page` is the path of the application's own sign-in page (default `/login`), where a provider
sign-in started there returns when it needs the authenticator code or fails; see
[provider buttons](#provider-buttons-on-your-own-page-headless). It must start with a single `/` and have no query or
fragment, or the application does not start.

`velode.identity.signed-out-page` is the path of the application a sign-out leaves the browser at (default `/`),
under the same rules.

`velode.identity.sso-domain` is the domain the application shares its sign-in under, such as `example.com` for
`app.example.com`; see [one sign-in for applications under one domain](#one-sign-in-for-applications-under-one-domain).
It must be the host of `velode.identity.app-url` or a parent domain of it, or the application does not start.
Unset, the application shares nothing.

## Sessions In Your Own Code

A session is two tokens. The access token is a JWT Identity signs (ES256, `typ: at+jwt`) for this application,
valid for fifteen minutes and kept in the `velode_identity_access` cookie; the connector checks it itself against
the organization's published keys, so `currentUser` asks Identity nothing. The refresh token, in
`velode_identity_refresh`, is opaque and is used once: the filter trades it at Identity for a new pair before the
access token expires, and drops both cookies when Identity answers that the session is over.

`verifyRemotely(request)` asks Identity about the request's session every time, for steps that must notice a
sign-out or lost access at once; `verify(token)` does the same for an access token the application holds itself.
`signOut(token)` ends a session at Identity, given its refresh token or its access token. Every method that asks
Identity throws `IdentityUnavailableException` when Identity cannot be reached; the connector's own addresses answer
`503` in that case.

## Your Own Sign-In Page

An application shows email sign-in, and buttons for the organization's providers such as Google, on its own page,
with its own design. The user's browser never visits Identity.
Identity still decides every step; the page only collects what the user types and sends it to the connector, which
is the only thing that talks to Identity. Requires Identity with the `login-flow` protocol.

| Request | Body | Success |
| --- | --- | --- |
| `GET /velode-identity/flow/options` | — | `{"turnstileSiteKey", "turnstileAction"?, "secondFactorTurnstileAction"?}` when Turnstile is required, `"providers"` and `"passkeys"` |
| `POST /velode-identity/flow/start` | `{"email", "turnstileToken"?}` | `{"next":"EMAIL_CODE"}` |
| `POST /velode-identity/flow/resend` | `{"turnstileToken"?}` | `{"next":"EMAIL_CODE"}` |
| `POST /velode-identity/flow/code` | `{"code"}` | `{"next":"DONE"}`, or `{"next":"TOTP"\|"SECURITY_KEY","methods":[…]}` |
| `POST /velode-identity/flow/totp` | `{"code", "turnstileToken"?}` | `{"next":"DONE"}` |
| `POST /velode-identity/flow/security-key-options` | `{}` | `{"next":"SECURITY_KEY","options"}` |
| `POST /velode-identity/flow/security-key` | `{"credential", "turnstileToken"?}` | `{"next":"DONE"}` |
| `POST /velode-identity/flow/passkey-options` | `{}` | `{"next":"PASSKEY","options"}` |
| `POST /velode-identity/flow/passkey` | `{"credential"}` | `{"next":"DONE"}` |
| `POST /velode-identity/flow/oauth-start` | `{"provider", "returnTo"?, "turnstileToken"?}` | `{"next":"REDIRECT","url"}`; see [provider buttons](#provider-buttons-on-your-own-page-headless) |

```js
async function step(name, body) {
  const response = await fetch(`/velode-identity/flow/${name}`, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body)
  });
  return response.json(); // {"next": ...} or {"error": ...}
}
await step("start", { email });             // always EMAIL_CODE, so it never reveals whether an account exists
const { next } = await step("code", { code }); // TOTP asks for the authenticator code next; DONE is signed in
```

The flow lives in an `HttpOnly` cookie that page scripts never see; `DONE` sets the session cookie, after Identity
confirms the session it issued. Requests must be JSON and come from the page's own
origin: a `POST` whose `Origin` differs from `velode.identity.app-url`, or whose `Sec-Fetch-Site` is not
`same-origin`, answers `403` `{"error":"CROSS_ORIGIN"}`. Serve the page from that origin. Failures answer
`{"error": CODE}`: `INVALID_CODE` (wrong, used or expired code: ask again or restart), `TURNSTILE_REJECTED`,
`LOCKED`, `RATE_LIMITED`, `ACCESS_DENIED` (the account may not enter this application), `NO_FLOW` (start first) and
`NOT_CONNECTED` or `IDENTITY_UNAVAILABLE`. With Spring Security, permit `/velode-identity/**` and either exclude
`/velode-identity/flow/**` from CSRF or send the CSRF header with these requests.

Turnstile is the organization's, set in the Identity panel; the page renders the widget and only Identity checks
its tokens, which must have been solved on the application's own host: add that host to the widget's hostnames in
Cloudflare, and allow `https://challenges.cloudflare.com` in the page's `script-src` and `frame-src` when it has a
content security policy. When `options` names `turnstileAction`, render the widget with the site key and that action
and send its token with `start`, `resend` and `oauth-start`. When it names `secondFactorTurnstileAction`, Identity
asks for a token after some wrong second-factor codes: `totp` then answers `TURNSTILE_REJECTED`, and the page renders
the widget with that action and sends its token with the next code.

Identity applies its limits and lockouts to the browser's address, and records it with the browser's user agent:
behind a proxy, set `server.forward-headers-strategy` so `getRemoteAddr()` is the browser's. Codes for these sign-ins
name the application and have no magic link. Sign-ins are not shared with other applications. `VelodeIdentity` offers
the same steps as `loginOptions`, `startLogin`, `resendLoginCode`, `submitLoginCode` and `submitAuthenticatorCode`
for applications that keep the flow themselves; each takes the browser the request serves, `Browser.of(request)`.

### Security Keys And Passkeys

An account with a second factor answers `methods` with the code step: `["TOTP"]`, `["SECURITY_KEY"]` or both, and
`next` names the one to ask for first. For a security key, and for "Sign in with a passkey" when `options` answers
`"passkeys": true`, load the script the connector serves from the application's own origin:

```html
<script src="/velode-identity/webauthn.js"></script>
```

```js
if (VelodeIdentityKeys.supported()) {
  const answer = await VelodeIdentityKeys.securityKey(turnstileToken); // the second factor of the flow in progress
  // or: const answer = await VelodeIdentityKeys.passkey();           // a sign-in of its own, no email first
  if (answer.next === "DONE") location.assign(returnTo); // else show answer.error
}
```

Each call asks the connector for the options, lets the browser sign them and hands the signature back.
`answer.error` is one of the step's codes, `INVALID_CREDENTIAL` (the key was not accepted; as a second factor it
counts as a wrong authenticator code does), `PASSKEYS_UNAVAILABLE`, `CANCELLED` (the user closed the browser's
dialog) or `UNSUPPORTED` (the browser cannot use keys). A page that calls the browser itself uses the four steps of
the table: `options` is the JSON text of a `PublicKeyCredentialRequestOptionsJSON` and `credential` the JSON text of
the browser's answer, 32 KB at most. The script is the same for every user, is cached for an hour and needs only
`script-src 'self'` in a content security policy.

A key signs for the organization's application domain the application lives under, the one set in the Identity
panel, such as `example.com` for `app.example.com`: one key serves every application of the organization under
that domain, and none outside it. Identity accepts a signature only from the application's exact
`velode.identity.app-url`. `VelodeIdentity` offers `securityKeyOptions`, `submitSecurityKey`, `startPasskeyLogin`
and `submitPasskey`, and `LoginStep.methods()` and `LoginStep.options()`, for applications that keep the flow
themselves.

### Provider Buttons On Your Own Page (Headless)

The same page can offer "Continue with Google", GitHub or Apple for the providers the organization has turned on,
which `options` lists in `providers` (`["google", "github"]`, or `[]`). The browser never visits Identity: it goes to the provider and comes back
to the application, and the connector hands the result to Identity, which trades it with the provider and applies the
same account, lockout, second-factor and access rules as its own provider sign-in. Requires Identity with the headless
provider steps of the `login-flow` protocol; against an older one `providers` is empty and `oauth-start` answers
`503` `{"error":"IDENTITY_UNAVAILABLE"}`.

```js
const { providers } = await (await fetch("/velode-identity/flow/options")).json();
async function continueWith(provider) { // e.g. "google", from providers
  const answer = await step("oauth-start", { provider, returnTo: "/calendar", turnstileToken });
  if (answer.next === "REDIRECT") location.assign(answer.url); // else show answer.error
}
// Back on the sign-in page, read the query the connector added:
const query = new URLSearchParams(location.search);
if (query.get("step") === "totp") { /* ask for the code, step("totp", { code }), then go to query.get("returnTo") */ }
if (query.get("error")) { /* show a message for the code, such as OAUTH_CANCELLED */ }
```

`oauth-start` follows the rules of the other steps (JSON, the page's own origin, the Turnstile token when `options`
names a site key) and answers the provider's address, always HTTPS. `returnTo` is where the user lands once signed in,
a path of the application (`/` otherwise). The provider returns the browser to `GET /velode-identity/oauth/callback`,
which the connector serves and which answers `303`:

- signed in: the session cookie is set and the browser goes to `returnTo`;
- the account has a second factor: to `{login-page}?step=totp&returnTo=…`, where the page sends the code to
  `flow/totp` as for an email sign-in, with the same flow cookie, or to `{login-page}?step=security-key&returnTo=…`
  when its only one there is a security key; `&methods=TOTP,SECURITY_KEY` is added when it can give either;
- otherwise to `{login-page}?error=CODE`: `OAUTH_CANCELLED` (the user turned the provider down), `OAUTH_FAILED`,
  `UNKNOWN_EMAIL`, `UNVERIFIED_EMAIL`, `AMBIGUOUS_EMAIL`, `ACCESS_DENIED`, `LOCKED`, `RATE_LIMITED`, `NO_FLOW`
  (the sign-in expired after 20 minutes, was already used or started in another browser), `LOGIN_FAILED`, or
  `NOT_CONNECTED` or `IDENTITY_UNAVAILABLE`.

`{login-page}` is `velode.identity.login-page`, `/login` unless configured: a path of the application, without a query.
`oauth-start` failures answer `{"error": CODE}` like the other steps: `PROVIDER_UNAVAILABLE` (`400`),
`TURNSTILE_REJECTED`, `VALIDATION_ERROR`, `LOCKED`, `RATE_LIMITED`, and `INVALID_REDIRECT_URI`, `NOT_CONNECTED` or
`IDENTITY_UNAVAILABLE` (`503`).

A provider that returns with a form instead of an address, as Apple does, posts it to the same path. The connector
answers `303` to `GET /velode-identity/oauth/callback` with the form's `state`, `code` and `error`, because the flow
cookie does not travel with another site's form and does with the navigation that follows. With Spring Security,
exclude `POST /velode-identity/oauth/callback` from CSRF: the provider cannot send the application's token.

In the provider's console, such as the organization's OAuth client in Google Cloud, add the application's callback
as an authorized redirect URI: `{app-url}/velode-identity/oauth/callback`, for example
`https://app.example.com/velode-identity/oauth/callback`. Identity only starts a sign-in for that address of the
application's own origin. With Spring Security, permit `GET /velode-identity/oauth/callback` (permitting
`/velode-identity/**` covers it); it needs no CSRF exclusion, and `/velode-identity/flow/**`, where `oauth-start`
lives, is already excluded or sends the CSRF header. `VelodeIdentity` offers `startOAuthLogin` and
`completeOAuthLogin`, and `LoginOptions.providers()`, for applications that keep the flow themselves.

## One Sign-In For Applications Under One Domain

Applications of one organization that live under one domain, such as `shop.example.com` and `office.example.com`,
can share a sign-in: the user signs in to one and enters the others without signing in again. The browser never
visits Identity. Each application opts in with the same setting, and the organization's application domains in the
Identity panel must include the domain or a parent of it:

```yaml
velode:
  identity:
    sso-domain: example.com
```

- When a user signs in on the application's own page, the connector asks Identity to share that sign-in and keeps
  its token in the `__Secure-velode_identity_sso` cookie of the domain: `HttpOnly`, `Secure`, `SameSite=Lax`. The
  token is no session: no application accepts it as one.
- An application that finds no session sends the browser to `GET /velode-identity/sso?returnTo=/calendar`. With a
  shared sign-in in force the connector trades its token for a session of this application and answers `303` to
  `returnTo`, a path of the application (`/` otherwise). Without one, or when Identity refuses it, it answers `303`
  to `{login-page}?returnTo=…`, with `&error=ACCESS_DENIED` when this application does not admit the user. Send the
  browser there from the routes that need a user, never from the sign-in page itself, so a failed attempt ends on
  the sign-in page.
- Signing out of any of the applications ends the shared sign-in and the sessions the others got from it. The
  others notice when their access token expires, within fifteen minutes.
- A session obtained this way lasts no longer than the sign-in it came from, and counts as old as that sign-in
  where Identity asks for a recent one.

Each application still decides what its user may do, and Identity still applies each application's access policy:
sharing a sign-in gives nobody access to an application that does not admit them. Applications under different
registrable domains cannot share a sign-in, since no cookie reaches both. `VelodeIdentity` offers `shareSignIn` and
`signInWithSharedSignIn` for applications that keep the session themselves. Read
[the security notes](security.md#shared-sign-in) before turning it on.

## Two-Step Verification In Your Settings

An application can let its signed-in users turn an authenticator app (Google Authenticator, 1Password and the like)
on and off from its own settings page, with its own design. Identity decides every step for the user the session
cookie names; the page only shows what it is given and sends what the user types. Requires Identity with the
`account` protocol, and the Organization needs a mail server: turning the authenticator on also needs a code Identity
mails to the user, because an open session alone does not prove who is at the keyboard.

| Request | Body | Success |
| --- | --- | --- |
| `GET /velode-identity/account/second-factor` | — | `{"authenticator": bool, "securityKeys": bool}` |
| `POST /velode-identity/account/authenticator/setup` | `{}` | `{"manualKey", "otpauthUri", "qrDataUri", "expiresAt"}` |
| `POST /velode-identity/account/authenticator/resend` | `{}` | `{"sent": true}` |
| `POST /velode-identity/account/authenticator/confirm` | `{"emailCode", "code"}` | `{"authenticator": true, ...}` |
| `POST /velode-identity/account/authenticator/disable` | `{"code"}` | `{"authenticator": false, ...}` |

```js
async function account(path, body) {
  const response = await fetch(`/velode-identity/account/${path}`, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body)
  });
  return response.json(); // the answer or {"error": ...}
}
const setup = await account("authenticator/setup", {});  // show <img src=setup.qrDataUri> and setup.manualKey
await account("authenticator/confirm", { emailCode, code }); // the code from the email and one from the app
```

`setup` mails the user a code and answers the QR code, the key to type by hand and when the setup expires, which is
as long as a sign-in code lasts. The setup itself stays in an `HttpOnly` cookie; starting again replaces it.
`confirm` needs the mailed code and a code the authenticator shows, and five wrong attempts end the setup. `disable`
needs a code the authenticator shows; wrong ones count towards the same lockout as wrong sign-in codes.
`securityKeys` says whether the user has any security key. Requests follow the same rules as the sign-in steps: JSON, from the page's own origin, 8 KB at most.
Failures answer `{"error": CODE}`: `SIGNED_OUT` or `INVALID_SESSION` (`401`), `INVALID_EMAIL_CODE` or `INVALID_CODE`
(`400`: ask again), `SETUP_EXPIRED` (`410`: start again), `NO_SETUP` (`400`: start first), `ALREADY_ENABLED` or
`NOT_ENABLED` (`409`), `LOCKED`, `RATE_LIMITED`, and `MAIL_UNAVAILABLE`, `NOT_CONNECTED` or `IDENTITY_UNAVAILABLE`
(`503`). With Spring Security, exclude `/velode-identity/account/**` from CSRF or send the CSRF header, as for the
sign-in steps. `VelodeIdentity` offers the same steps as `secondFactor`, `startAuthenticatorSetup`,
`resendAuthenticatorCode`, `confirmAuthenticator` and `disableAuthenticator`, each taking the request that carries
the session cookie.

### Security Keys In Your Settings

The same page can list the user's security keys, add one and remove one. Requires Identity with the security-key
steps of the `account` protocol, and the application must live under one of the organization's application
domains (`available` says so).

| Request | Body | Success |
| --- | --- | --- |
| `GET /velode-identity/account/security-keys` | — | `{"available": bool, "keys": [{"id", "name", "createdAt", "lastUsedAt"?, "usable"}]}` |
| `POST /velode-identity/account/security-keys/registration-options` | `{}` | `{"options"}` |
| `POST /velode-identity/account/security-keys/register` | `{"name", "credential"}` | the list |
| `POST /velode-identity/account/security-keys/remove` | `{"keyId"}` | the list |

```html
<script src="/velode-identity/webauthn.js"></script>
```

```js
const answer = await VelodeIdentityKeys.register("Office key"); // the list, or {"error": ...}
if (answer.error === "RECENT_AUTHENTICATION_REQUIRED") { /* ask the user to sign in again, then retry */ }
await account("security-keys/remove", { keyId });
```

`VelodeIdentityKeys.register(name)` asks for the options, has the browser create the key and sends it; it answers
`CANCELLED` when the user closes the browser's dialog and `UNSUPPORTED` when the browser cannot use keys. An open
session alone does not prove who is at the keyboard, so adding and removing a key need a sign-in in this application
a short while ago (15 minutes unless Identity is configured otherwise; a session obtained from a
[shared sign-in](#one-sign-in-for-applications-under-one-domain) is as old as that sign-in). Otherwise Identity
answers `RECENT_AUTHENTICATION_REQUIRED` (`403`): sign the user out and in again, then repeat. A key with
`usable: false` was added under another domain; it does not sign here and can still be removed. `register` accepts
up to 32 KB. Other failures: `SECURITY_KEYS_UNAVAILABLE`, `INVALID_NAME` or `INVALID_CREDENTIAL` (`400`),
`KEY_NOT_FOUND` (`404`), `ALREADY_REGISTERED`, `TOO_MANY_KEYS` or `ADMIN_FACTOR_REQUIRED` (`409`: an administrator
of Identity itself must keep a factor that works on Identity's own pages), and those of the steps above.
`VelodeIdentity` offers `securityKeys`, `securityKeyRegistrationOptions`, `registerSecurityKey` and
`removeSecurityKey`.

## Your Own Mails

Identity writes the mails your users receive (the sign-in code, the code to create an account, the notice that an
account was created for them and the code that confirms an authenticator) in Spanish or English, following the
language of the user's browser, which the connector passes along, and in Spanish when it prefers neither. To send them in your own design or in more
languages, put templates in `src/main/resources/velode-identity/mail/`: a folder per mail, optionally inside a folder
per language, each with `subject.txt`, `body.html` and `body.txt`.

```text
velode-identity/mail/
  es/application-login/subject.txt   body.html   body.txt
  es/registration/...
  en/application-login/...
  account-created/...                 (no language folder: for readers of any language)
```

| Folder | Mail | Must show | May also use |
| --- | --- | --- | --- |
| `application-login` | sign-in code | `{{code}}` | `{{codeTtl}}`, `{{codeTtlMinutes}}`, `{{applicationName}}`, `{{organizationName}}` |
| `registration` | code to create an account | `{{code}}` | the same |
| `authenticator-confirmation` | code that turns an authenticator on | `{{code}}` | the same |
| `account-created` | an account was created for the user | `{{applicationUrl}}` | `{{applicationName}}`, `{{organizationName}}` |

The language folder is a primary language subtag such as `es` or `fr`. For each mail, Identity uses the template in
the first language the user's browser prefers, then one without a language, then one in the language Identity would
write its own mail in; otherwise its own mail. `{{codeTtl}}` reads like "10 minutes" in the template's language when
that is English or Spanish, else in the reader's; `{{codeTtlMinutes}}` is the bare number. Templates replace
`{{variables}}` and nothing else, and values are HTML-escaped in `body.html`. Both parts must show the required
variable; a subject is one line of up to 200 characters, `body.html` up to 100 KiB and `body.txt` up to 20 KiB, and
an application brings at most 40 templates.

The templates are read when the application starts; an unknown file or a template missing a part stops it. Each
replica hands them to Identity once it is connected, replacing those Identity held for the application; Identity
refuses them all if one is wrong, and the log says why. An application started without templates sends nothing, so
removing every template leaves the last ones in Identity: an administrator turns them off in the panel's mail
settings, where they can also be copied as the organization's default.
