# Changelog

## 1.1.0

### Upgrade Notes

- Needs an Identity with mails in several languages and mail templates per language. An earlier Identity ignores the
  browser's language and the templates' languages, so it refuses one mail brought in several languages.

### Added

- The calls that may send the user a mail carry the browser's `Accept-Language` as `language`, so Identity writes
  the mail in the user's language. `VelodeIdentity.Browser` has a `language`; `Browser.of(request)` reads it.
- The application's own mail templates: those in `velode-identity/mail/` on its classpath, in a folder per mail and,
  optionally, per language, are handed to Identity once each replica is connected. See
  [Your Own Mails](docs/advanced-usage.md#your-own-mails).

## 1.0.0

### Upgrade Notes

- Requires an Identity with JWT sessions: its address document names `issuer` and `jwksUri`, and it serves
  `/session/refresh`. Against an earlier Identity every step answers `503`. Upgrade Identity first.
- Every session in use ends at the upgrade: the `velode_identity_session_token` cookie is no longer read, and users
  sign in again once. A session is now `velode_identity_access` and `velode_identity_refresh`; an application that
  read the old cookie reads `VelodeIdentity.ACCESS_COOKIE`.
- `velode.identity.verification-cache` and `velode.identity.verification-cache-size` are gone; remove them. The
  connector no longer remembers Identity's answers. A user who signs out elsewhere, is disabled or loses access is
  refused within fifteen minutes, when the access token expires; `verifyRemotely(request)` asks Identity at once.
- `VelodeIdentity.SESSION_COOKIE` and `forget` are removed. `IdentitySession` has `accessToken`, `accessExpiresAt`,
  `refreshToken`, `refreshExpiresAt` and `sessionExpiresAt` in place of `token` and `expiresAt`. `signOut` takes the
  refresh token or the access token.

### Added

- The connector checks access tokens itself (ES256 JWTs signed with the organization's published keys), so
  `currentUser` asks Identity nothing, and renews sessions in its filter `velode.identity.renew-before` (default
  `3m`) before the access token expires, once per session on each replica.
- `velode.identity.outage-grace` (default `1h`): while Identity cannot be reached, a session whose access token
  expired less than that ago is still let in, with a warning in the log.
- `verifyRemotely(request)`, which asks Identity about the request's session every time.

- `applicationUsers`, `addApplicationUser` and `removeApplicationUser`: an application whose access in Identity is
  limited to chosen people keeps that list itself.

### Fixed

- Every element of a list in Identity's answers is read, whatever the spacing around the commas: answers are read
  with a strict JSON parser (Nimbus JOSE+JWT, now a dependency) instead of Spring's basic one, which under Spring
  Boot 4.1 left an object separated by `", "` as text and dropped it. A JSON body that is not an object, or that has
  unescaped control characters in a text, is refused.

## 0.10.0

### Upgrade Notes

- Sign-in through Identity's own page is gone: the browser is never sent to Identity. An application that linked to
  `/velode-identity/login` shows [its own sign-in page](docs/advanced-usage.md#your-own-sign-in-page) instead.
  `/velode-identity/login` and `/velode-identity/callback` are no longer served, and `VelodeIdentity.loginUrl`,
  `VelodeIdentity.exchange` and `LoginStep.Next.HOSTED_LOGIN` are removed.
- Signing out no longer passes by Identity. `POST /velode-identity/logout` ends the session at Identity and answers
  `303` to `velode.identity.signed-out-page` (default `/`); `VelodeIdentity.signOut` returns nothing. The page set
  for the application in the Identity panel is no longer used.
- The stored connection is no longer named after Identity's address, so `velode.identity.url` can change, to a
  private address for example, without connecting again. Start this version once with the address the application
  already uses: it copies the connection it finds under the earlier name. Changing the address in the same deploy
  as the upgrade loses the connection and takes a new invitation. Replicas on the earlier version keep working
  during the upgrade; do not leave them running across a key rotation.
- `VelodeIdentity`'s sign-in steps take a `Browser` (address and user agent) where they took the address:
  `Browser.of(request)`. `startAuthenticatorSetup` and `disableAuthenticator` read it from the request they are
  given. `submitAuthenticatorCode` also takes the Turnstile token, null unless Identity asked for one.
  `LoginOptions` has `secondFactorTurnstileAction` and no constructor without providers.
- Against an Identity that still finishes some sign-ins on its own page, an account whose only second factor is a
  security key registered on Identity's own pages cannot sign in from the application (`LOGIN_FAILED`): such a key
  signs only there. The user registers a key from the application, or an administrator resets the old ones.
- `LoginOptions` and `LoginStep` have new components; code that constructs `LoginOptions` passes `passkeys`.
- `VelodeIdentityProperties` has a new last component, `ssoDomain`; code that constructs it passes null.

### Added

- Security keys and passkeys on the application's own page, against an Identity with the security-key steps of the
  `login-flow` protocol: `POST /velode-identity/flow/{security-key-options,security-key,passkey-options,passkey}`
  and `GET /velode-identity/webauthn.js`, a script served from the application's origin that runs them
  (`VelodeIdentityKeys.securityKey()` and `.passkey()`). The code step and the provider callback answer `methods`,
  and `next` may be `SECURITY_KEY`; `flow/options` answers `passkeys`. `VelodeIdentity.securityKeyOptions`,
  `submitSecurityKey`, `startPasskeyLogin`, `submitPasskey`, `LoginStep.methods()`, `LoginStep.options()` and
  `LoginOptions.passkeys()`.
- Security keys from the application's own settings page, against an Identity with the security-key steps of
  the `account` protocol: `GET /velode-identity/account/security-keys` and
  `POST /velode-identity/account/security-keys/{registration-options,register,remove}`,
  `VelodeIdentityKeys.register(name)` in `webauthn.js`, and `VelodeIdentity.securityKeys`,
  `securityKeyRegistrationOptions`, `registerSecurityKey` and `removeSecurityKey`.
- Providers that return with a form, as Apple does: `POST /velode-identity/oauth/callback` answers `303` to the
  same path with a GET. With Spring Security, exclude it from CSRF.
- One sign-in for the organization's applications under one domain, against an Identity with the shared sign-in
  steps of the `login-flow` protocol: `velode.identity.sso-domain`, the `__Secure-velode_identity_sso` cookie and
  `GET /velode-identity/sso?returnTo=…`. Signing out of one application signs the user out of the others.
  `VelodeIdentity.shareSignIn` and `signInWithSharedSignIn`.
- `velode.identity.signed-out-page`, the path of the application a sign-out leaves the browser at.
- The browser's user agent travels to Identity with its address, so Identity's audit trail describes the user's
  browser instead of the application's server.
- `POST /velode-identity/flow/totp` accepts `turnstileToken`, which Identity asks for after some wrong codes
  (`TURNSTILE_REJECTED`); `GET /velode-identity/flow/options` names its action in `secondFactorTurnstileAction`.

### Changed

- The connector needs only `apiUrl` from Identity's address document and no longer sends `callbackPath` when it
  asks to connect.

### Fixed

- A field Identity answers as `null` is read as absent. It was read as the text `null`, so the sign-in options of
  an Organization without Turnstile named a site key `null`.

## 0.9.0

### Upgrade Notes

- Requires Spring Boot 4.x. Spring Boot 3.5 is no longer supported: Spring Framework 6.2 receives no open-source
  security fixes, such as the one for CVE-2026-59281 (GHSA-549f-4rpc-3rw9). An application on Spring Boot 3.5 moves
  to Spring Boot 4 before it upgrades.
- Provider sign-in on the application's own page needs an Identity with the headless OAuth steps of the `login-flow`
  protocol; against an older one `oauth-start` answers `503` `{"error":"IDENTITY_UNAVAILABLE"}` and `providers` is
  empty. Nothing changes for an application that does not use it.
- `GET /velode-identity/flow/options` now always includes `providers`, an empty array when there are none.

### Added

- The application's own sign-in page can offer the organization's providers, such as "Continue with Google", without
  the browser visiting Identity: `POST /velode-identity/flow/oauth-start` answers the provider's address, and the
  provider returns the browser to `GET /velode-identity/oauth/callback`, which hands the result to Identity and
  redirects to where the sign-in started, or to the sign-in page for the authenticator code (continued with
  `flow/totp`) or with an error code. Add `{app-url}/velode-identity/oauth/callback` as an authorized redirect URI of
  the provider's OAuth client. With Spring Security, permit `GET /velode-identity/oauth/callback`.
- `velode.identity.login-page`, the path of the application's own sign-in page (default `/login`).
- `VelodeIdentity.startOAuthLogin`, `VelodeIdentity.completeOAuthLogin` and `LoginOptions.providers()`.

## 0.8.0

### Upgrade Notes

- The new steps on the user's second factor need an Identity with the `account` protocol; against an older one they
  answer `503`. Nothing else changes for an application that does not use them.

### Added

- An application can let its signed-in users turn an authenticator app on and off from its own settings:
  `/velode-identity/account/second-factor` and `/velode-identity/account/authenticator/{setup,resend,confirm,disable}`,
  and the same steps on `VelodeIdentity`. Turning it on needs a code Identity mails to the user and a code of the new
  authenticator; turning it off needs a code of the authenticator. With Spring Security, treat
  `/velode-identity/account/**` like `/velode-identity/flow/**` for CSRF.

## 0.7.0

### Upgrade Notes

- This version needs an Identity that says where an organization is reached. The connector reads it once, from the
  organization address it is given, the first time it needs it; `velode.identity.url` stays as it is. Against an
  older Identity sign-in answers `503`.

- Signing out now ends the session at Identity too. `POST /velode-identity/logout` makes Identity stop accepting
  the token at once and sends the browser by Identity, which ends its own sign-in to the organization and returns
  the user to the application: the next "sign in" asks for credentials again. Where the user lands is the page
  set for the application in the Identity panel, its home unless changed. An application that signs users out by
  itself calls `VelodeIdentity.signOut(token)` and redirects to the address it returns, when it returns one.
- `LoginStep.Next` has a new value, `HOSTED_LOGIN`: the account finishes signing in on Identity's own page, as one
  whose only second factor is a security key does. The connector's JSON steps answer `{"next":"HOSTED_LOGIN"}`;
  send the browser to `/velode-identity/login`. An application that switches over `LoginStep.Next` without a
  default must add the case to compile.

### Security

- A session a user signed out of stays valid at Identity no longer; before, its token was accepted until it
  expired, up to three days.
- Identity returns a sign-in only to the application's callback, `/velode-identity/callback` on its address, and
  no longer to any page of that address. The connector declares it when it asks to connect, and the
  administrator sees it before approving. An application connected with an earlier version has it typed once
  in its panel in Identity; until then its sign-in link answers `400`.

### Changed

- The connector no longer deduces Identity's sign-in page and API from the organization address: Identity tells
  them, and is believed only when both are on the host of that address, since the connection key and session
  tokens travel there.

## 0.6.0

### Upgrade Notes

- Connecting an application needs a connection invitation and this version. An administrator creates the invitation
  for the application's address in the Identity panel, and the application sets it as `velode.identity.invitation`
  before it starts. It works once and for one hour, and can be removed once the application is connected.
- Applications that are already connected are unaffected and need no invitation; their keys are replaced as before.
- Connecting again, after an administrator disconnects the application or its stored connection is lost, needs a
  new invitation. Until it has one the application keeps running, answers `503` to sign-in and says in its log what
  to do.
- Signing out is now a `POST`. A link to `/velode-identity/logout` answers `405`; replace it with a form:
  `<form method="post" action="/velode-identity/logout"><button type="submit">Sign out</button></form>`.
  An application with Spring Security's CSRF protection on sends its CSRF token with that form or excludes
  `/velode-identity/logout`, as it does for `/velode-identity/flow/**`.
- A sign-out that carries neither an `Origin` nor a `Sec-Fetch-Site` header is refused with `403`. Browsers send
  them with a form, but a page served with `Referrer-Policy: no-referrer` sends `Origin: null` on its forms and is
  refused.

### Security

- Identity registers a connector's request only with an administrator's invitation, so a stranger who knows an
  organization's address can no longer fill its list of requests and keep other applications from connecting.
- Another site can no longer sign a user out with a link, which worked in browsers that do not send
  `Sec-Fetch-Site`.
- The connector reads at most 64 KB of an answer from Identity, whose answers stay under 2 KB, so a faulty or
  hostile proxy in front of Identity cannot make every application hold a large body in memory. A longer answer
  throws `IdentityUnavailableException`, like an answer that never came.

## 0.5.0

### Upgrade Notes

- `currentUser` and `verify` no longer ask Identity on every call. A session Identity confirmed is trusted for five
  seconds, so an application that checks its user on every request waits for Identity once in that time instead of
  each time. A user who signs out elsewhere, is disabled or loses access is refused within those five seconds
  instead of on the next request. Set `velode.identity.verification-cache=0` to keep asking every time, or up to
  `1m` to ask less often.
- `VelodeIdentity.forget(token)` stops trusting an earlier confirmation. Applications that sign users out by
  themselves call it; the connector's own sign-out does.
- A session in use is confirmed again shortly before those five seconds end, away from the request, so a user who
  keeps working never waits for Identity. The time a confirmation is trusted does not grow: each one counts from
  the moment Identity gave it.
- A session Identity refuses is remembered for the same time, so a stale cookie costs one call and not one per
  request. A user who signs in again is recognised at once.
- Requests that verify the same session at the same moment wait for one call to Identity, and the page a user
  lands on after signing in does not ask again.
- `velode.identity.verification-cache-size` (default `100000`) is how many sessions one replica remembers. Beyond
  it, the remembered sessions keep being answered and the rest are asked about every time; the memory was emptied
  at 10 000 sessions before.
- An approved connection is read from its store once a minute instead of every ten seconds.

## 0.4.1

- `IdentityUnavailableException` is now a public class applications can catch; previously it was nested in an internal
  class. Code that caught `RuntimeException` keeps working.
- The sign-in callback answers `503` instead of an error page when Identity cannot be reached.
- The jar carries `LICENSE` and `NOTICE`, and declares the module name `com.velode.identity.connector`.
- Published to Maven Central, signed with the Velode release key; no repository or token needed to install.
- Releases include sources and Javadoc.

## 0.4.0

First public release, licensed under Apache 2.0.

### Upgrade Notes

- `velode.identity.url` and `velode.identity.app-url` must use `https`; plain `http` is accepted only for
  `localhost`, `127.0.0.1` and `[::1]`. `app-url` must be a bare origin, without a path, query or credentials.
  The application does not start otherwise.
- The JSON sign-in steps refuse requests from another origin with `403 {"error":"CROSS_ORIGIN"}`. Serve the
  application's sign-in page from the origin in `velode.identity.app-url`.

### Security

- Sign-out started by another site is refused.
- The Identity client never follows redirects.
- Incomplete or malformed answers from Identity fail the sign-in instead of raising errors; a corrupted state
  cookie returns the user home.
- Connector responses are not cached, JSON is marked `nosniff` and the callback sends no referrer.
- Spring Boot 3.5.16 clears the advisories reported against 3.5.14's managed dependencies.

## 0.3.0

- Applications can host their own email sign-in page through `/velode-identity/flow/*`.

## 0.2.0

- Sends the `X-Server-Connection-Key` header Identity expects.
- Key rotation is safe across replicas; custom `ConnectionStore`s implement atomic `create` and `compareAndSet`.

## 0.1.0

- First version of the starter.
