# Identity Protocol

The HTTP contract between the connector and Velode Identity. Applications do not call these addresses themselves;
the connector does. It is documented here for reviewers, for alternative clients and to explain what the connector
sends.

## Addresses

The connector is given one address, the organization address from the Identity panel,
`https://identity.example.com/o/{organizationId}`, and asks Identity for the rest once, the first time it needs
it, without a key:

```http
GET https://identity.example.com/o/{organizationId}/.well-known/velode-identity
```

```json
{"success": true, "data": {"organizationId": "…", "apiUrl": "https://identity.example.com/api/organizations/…",
  "issuer": "https://identity.example.com/o/…", "jwksUri": "https://identity.example.com/o/…/.well-known/jwks.json"}}
```

`apiUrl` is the base of every call below. The connector does not deduce it. It believes it only when it is on the
host of the address it was given and the document names the same organization, since the connection key and
session tokens travel there; otherwise every step answers `503`. `issuer` is what the organization's access tokens
name in `iss` and must end in `/o/{organizationId}`; `jwksUri` is where their keys are published, on the same host as
`apiUrl`. A document without them comes from an Identity before JWT sessions and is refused the same way. Anything
else in the document is ignored.

`jwksUri` answers a plain JSON Web Key Set, `{"keys": [...]}`, read without a key. The connector takes only P-256
keys for ES256 signatures. No
browser is ever sent to an address of Identity, so the address may be one only the application's server reaches.

## Requests And Answers

Every call is a `POST` with a JSON body and `Content-Type: application/json`, authenticated by the connection key:

```http
X-Server-Connection-Key: <connection key>
```

Every call except `/connection` also sends `appSlug`, the identifier Identity assigned when it approved the
application.

A success answers `200` with the result in `data`, or `204` without a body:

```json
{"success": true, "data": {"userId": "5b4084b4-8c5c-47a5-a1e2-9d1654a7338b", "email": "user@example.com"}}
```

A failure answers an error status with a code:

```json
{"status": 401, "error": "INVALID_CONNECTION_KEY", "message": "Invalid server connection key"}
```

`401 INVALID_CONNECTION_KEY` means Identity refused the key itself. The connector then reloads the stored connection,
since another replica may have replaced the key, and asks to be approved again if the key is still refused.

## Connection

| Call | Body | Answer |
| --- | --- | --- |
| `/connection` | `origin`, `name`, `key`, `invitation`? | `status`: `PENDING` with an approval `code`, or `CONNECTED` with `appSlug`; `403` when an invitation is needed |
| `/connection/rotate` | `newKey` | `204` once the new key replaces the one in the header |
| `/connection/mail-templates` | `templates`: `[{type, language?, subject, html, text}]` | `204`; `422 INVALID_MAIL_TEMPLATES` naming every problem |

`invitation` is 43 characters of unpadded base64url that an administrator creates in the panel for the application's
exact origin. It works once and for one hour. Identity needs it with a key it has not seen and ignores it with one
it knows, whatever was decided about that key; the connector cannot tell which is the case, so it sends the
invitation it was configured with on every `/connection` call. A key Identity has not seen, sent without an
invitation or with one that is wrong, expired, already used or created for another origin, answers `403` without
saying which:

```json
{"status": 403, "error": "CONNECTION_INVITATION_REQUIRED", "message": "A valid connection invitation is required"}
```

The connector then keeps asking and tells the operator in its log to set a new invitation. Repeating a request keeps
it waiting for approval, but for no more than 24 hours after it was made; after that, and after an administrator
disconnects the application or its stored connection is lost, connecting takes a new invitation. An approved
connection and `/connection/rotate` never need one.

The connector calls `/connection` with a new key every ten seconds until an administrator approves it, and replaces the
key with `/connection/rotate` when it is due. It stores the replacement before sending it, so a crash after Identity
accepts it does not lose the connection.

Once connected, each replica sends the application's mail templates with `/connection/mail-templates`, once after it
starts, when the application brings any. They replace the templates Identity held for the application. A `5xx` or an
unreachable Identity is retried on the next check; a refusal is logged and not sent again before a restart.

## Sessions

| Call | Body | Answer |
| --- | --- | --- |
| `/session/refresh` | `refreshToken` | a session with a new pair of tokens |
| `/verify` | `token` (the access token) | `userId`, `email` while the session is valid and the user may enter the application |
| `/session/revoke` | `token` (the refresh token or the access token) | `2xx` once Identity has ended the session |

A session is `userId`, `email`, `appSlug`, `accessToken`, `accessExpiresAt`, `refreshToken`, `refreshExpiresAt` and
`sessionExpiresAt` (ISO-8601). The access token is a JWT signed with ES256, header `typ: at+jwt` and `kid`, claims
`iss`, `aud` (the `appSlug`), `sub` (the user id), `email`, `org` (the organization id), `sid` (the session id),
`auth_time`, `iat`, `exp` (fifteen minutes later) and `jti`. The connector checks it locally and asks `/verify` only
when the application wants an answer from Identity itself.

`/session/refresh` uses the refresh token once and answers the session with a new pair. It answers
`401 INVALID_REFRESH_TOKEN` when the session is over, has been revoked or the token was already used, upon which the
connector drops both cookies; `403 ACCESS_DENIED` or `ORGANIZATION_NOT_ACTIVE` when the user may no longer enter,
upon which the request has no user. Any other failure, or no answer, is Identity being unavailable.

`/session/revoke` makes Identity end the session at once. The connector reads nothing from its answer and sends the
browser nowhere.

## Sign-In On The Application's Own Page

| Call | Body | Answer |
| --- | --- | --- |
| `/login-flow/options` | — | `turnstileSiteKey` with `turnstileAction` and `secondFactorTurnstileAction` for the steps that require Turnstile; `providers` |
| `/login-flow/start` | `email`, `turnstileToken`? | `next: EMAIL_CODE`, `flowId`, `flowSecret` |
| `/login-flow/resend` | `flowId`, `flowSecret`, `turnstileToken`? | `next: EMAIL_CODE` |
| `/login-flow/email-code` | `flowId`, `flowSecret`, `code` | `next: TOTP` or `SECURITY_KEY` with `methods`, or `next: DONE` with a session |
| `/login-flow/totp` | `flowId`, `flowSecret`, `code`, `turnstileToken`? | `next: DONE` with a session |
| `/login-flow/security-key-options` | `flowId`, `flowSecret` | `next: SECURITY_KEY`, `options` |
| `/login-flow/security-key` | `flowId`, `flowSecret`, `credential`, `turnstileToken`? | `next: DONE` with a session |
| `/login-flow/passkey-options` | — | `next: PASSKEY`, `flowId`, `flowSecret`, `options` |
| `/login-flow/passkey` | `flowId`, `flowSecret`, `credential` | `next: DONE` with a session |
| `/login-flow/oauth-start` | `provider`, `redirectUri`, `turnstileToken`? | `next: OAUTH_REDIRECT`, `flowId`, `flowSecret`, `authorizationUrl` |
| `/login-flow/oauth-callback` | `flowId`, `flowSecret`, `state`?, `code`?, `error`?, `iss`? | `next: TOTP` or `SECURITY_KEY` with `methods`, or `next: DONE` with a session |
| `/login-flow/sso-start` | `token` (the access token), `ssoDomain` | `ssoToken`, `expiresAt` |
| `/login-flow/sso` | `ssoToken`, `ssoDomain` | `next: DONE` with a session |

Every step but `options` also carries `clientAddress`, the browser's address, to which Identity applies its limits
and lockouts, and `userAgent`, what the browser calls itself (512 characters at most), which Identity records with
the address. A session is as in [Sessions](#sessions). `start` answers
`EMAIL_CODE` whether or not the address has an account. `methods` are the second factors the account can give on
the application's page, `TOTP`, `SECURITY_KEY` or both, and `next` the one to ask for first; an Identity that names
none offers only the one in `next`. `options` is the JSON text of a WebAuthn
`PublicKeyCredentialRequestOptionsJSON` and `credential` the JSON text of the browser's answer; the connector
passes both through unread. `/login-flow/options` also answers `passkeys`, whether the page may offer a passkey
sign-in. Error codes include `INVALID_CODE`, `TURNSTILE_REJECTED`, `VALIDATION_ERROR`, `ACCESS_DENIED`,
`LOCKED` and `RATE_LIMITED`.

### Shared Sign-In

With `velode.identity.sso-domain` set, the connector posts the access token of a `DONE` session to `sso-start` right after
the sign-in. Identity shares only a session fresh from a sign-in of its own, under a domain the application lives
under and the organization lists, and answers `400 SSO_UNAVAILABLE` otherwise, which the connector ignores: the
user is signed in to the application all the same. `sso` trades the token the domain's cookie holds for a session
of this application; `401 INVALID_SSO_SESSION` means the shared sign-in is over, and the connector drops the
cookie, and `403 ACCESS_DENIED` that this application does not admit its user. `/session/revoke` on any session
that shares the sign-in ends it and the sessions of the other applications that came from it.

### Provider Sign-In

`providers` lists the registration ids, such as `google`, of the providers the organization has turned on with
credentials; an Identity before provider sign-in on the application's own page omits it, and the connector reads it
as none. `oauth-start` starts a sign-in with one of them. `redirectUri` is `{app-url}/velode-identity/oauth/callback`
and must be the application's own exactly. `authorizationUrl` is the provider's page, carrying the state, nonce and
PKCE challenge of a flow Identity keeps for ten minutes; the connector sends the browser there only over HTTPS.

The provider returns the browser to the callback, and the connector forwards its `state`, `code`, `error` and `iss`
parameters to `oauth-callback` as they are. A provider that returns with a form is first sent back to the callback
with a GET, so that the flow cookie comes with it. Identity uses the flow once, compares the state in constant time, trades
the code with the provider itself, since it holds the client secret, and applies the same account, lockout,
second-factor and access rules as its own provider sign-in. `TOTP` keeps the same flow for `/login-flow/totp`. As
with the other steps, the connector checks a `DONE` session's access token before handing it to the application.

`oauth-start` errors include `PROVIDER_UNAVAILABLE`, `INVALID_REDIRECT_URI`, `TURNSTILE_REJECTED`, `LOCKED` and
`RATE_LIMITED`. `oauth-callback` errors include `NO_FLOW` (an unknown, expired or used flow, or a wrong secret or
state, without saying which), `OAUTH_CANCELLED`, `OAUTH_FAILED`, `UNKNOWN_EMAIL`, `UNVERIFIED_EMAIL`,
`AMBIGUOUS_EMAIL`, `ACCESS_DENIED`, `LOCKED` and `RATE_LIMITED`.

## The User's Second Factor

| Call | Body | Answer |
| --- | --- | --- |
| `/account/second-factor` | `token` | `authenticator`, `securityKeys` |
| `/account/authenticator/setup` | `token` | `setupId`, `manualKey`, `otpauthUri`, `qrDataUri`, `expiresAt` |
| `/account/authenticator/resend` | `token`, `setupId`, `manualKey` | `authenticator`, `securityKeys` |
| `/account/authenticator/confirm` | `token`, `setupId`, `manualKey`, `emailCode`, `code` | `authenticator`, `securityKeys` |
| `/account/authenticator/disable` | `token`, `code` | `authenticator`, `securityKeys` |
| `/account/security-keys` | `token` | `available`, `keys` |
| `/account/security-keys/registration-options` | `token` | `options` |
| `/account/security-keys/register` | `token`, `name`, `credential` | `available`, `keys` |
| `/account/security-keys/remove` | `token`, `keyId` | `available`, `keys` |

`token` is the access token of the user's session in this application, checked as `/verify` checks it
(`401 INVALID_SESSION` otherwise). Each step also carries `clientAddress` and `userAgent`, as the sign-in steps do. Identity keeps only hashes of a setup's key and mailed code, so the connector keeps the key and sends it
back. Error codes include `INVALID_EMAIL_CODE`, `INVALID_CODE`, `SETUP_EXPIRED`, `ALREADY_ENABLED`, `NOT_ENABLED`,
`LOCKED`, `RATE_LIMITED` and `MAIL_UNAVAILABLE`.

A key is `id`, `name`, `createdAt`, `lastUsedAt` when it has signed in, and `usable`, whether it signs on this
application's pages. `options` is the JSON text of a WebAuthn `PublicKeyCredentialCreationOptionsJSON` and
`credential` the JSON text of the browser's answer. Identity adds and removes a key only for a session that came
from a sign-in a short while ago (`403 RECENT_AUTHENTICATION_REQUIRED`). Other error codes include
`SECURITY_KEYS_UNAVAILABLE`, `INVALID_NAME`, `INVALID_CREDENTIAL`, `ALREADY_REGISTERED`, `TOO_MANY_KEYS`,
`ADMIN_FACTOR_REQUIRED` and `KEY_NOT_FOUND`.

Before handing a `DONE` session to the application, the connector checks its access token as it checks every other
and accepts it only when it names the same user as the answer.

## The Reader's Language

The calls that may send the user a mail, `/login-flow/start`, `/login-flow/resend`, `/account/second-factor`,
`/account/authenticator/...` and `/application/users/...`, carry `language`: the browser's `Accept-Language`, at most 256 characters, left out when the
browser sends none. Identity writes the mail in the first of those languages it or the application's templates have,
else in Spanish. Other calls do not send it.

## The Application's Access List

| Call | Body | Answer |
| --- | --- | --- |
| `/application/users` | `token` | `users` |
| `/application/users/add` | `token`, `email` | `users` |
| `/application/users/remove` | `token`, `email` | `users` |

For an application Identity restricts to assigned users. `token` is the access token of the user who asks, checked as
`/verify` checks it; the application decides which of its users may change the list. A user is `userId`, `email`,
`verified` (signed in at least once) and `grantedAt`. Adding an email without an account creates it and mails where
to sign in; removing keeps the account. Error codes include `USERS_NOT_MANAGED_BY_APPLICATION` (the application
admits every user of its organization), `CANNOT_REMOVE_SELF`, `VALIDATION_ERROR` and `RATE_LIMITED`.

