package com.velode.identity.connector;

import com.velode.identity.connector.ConnectionManager.Connection;
import com.velode.identity.connector.IdentityClient.Response;
import com.velode.identity.connector.JwtValidator.AccessToken;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * What a connected application asks Identity: each step of a sign-in on its own pages and who a session belongs to.
 * The user's browser never visits Identity. Identity only says who the user is and that they may enter this
 * application; the application decides the rest.
 * Who a request's user is is checked here, from the access token Identity signed, without asking Identity; the
 * connector's filter renews that token shortly before it expires. Every method that asks Identity throws
 * {@link IdentityUnavailableException} when Identity cannot be reached.
 */
public class VelodeIdentity {

    /** Cookie in which the connector keeps the user's access token: who the user is, for a few minutes. */
    public static final String ACCESS_COOKIE = "velode_identity_access";

    /** Cookie in which the connector keeps the token that renews the access token, used once each time. */
    public static final String REFRESH_COOKIE = "velode_identity_refresh";

    /** Where a provider sends the browser back after a sign-in started on this application's own page. */
    static final String OAUTH_CALLBACK_PATH = "/velode-identity/oauth/callback";

    /** A provider's registration id as Identity names it, such as {@code google}. */
    static final Pattern PROVIDER = Pattern.compile("[a-z0-9-]{1,32}");
    /** Identity's flow secrets are unpadded base64url; anything else is not one it issued. */
    private static final Pattern FLOW_SECRET = Pattern.compile("[A-Za-z0-9_-]{1,256}");
    /** The token of a shared sign-in is unpadded base64url of 32 bytes or more; anything shorter is not one. */
    private static final Pattern SSO_TOKEN = Pattern.compile("[A-Za-z0-9_-]{43,256}");
    /** Who the filter found a request's user to be, so that the application's own checks agree with it. */
    private static final String USER_ATTRIBUTE = VelodeIdentity.class.getName() + ".user";
    /** The access token the filter renewed during the request, which the browser's cookie does not hold yet. */
    private static final String ACCESS_ATTRIBUTE = VelodeIdentity.class.getName() + ".access";
    private static final Logger LOGGER = LoggerFactory.getLogger(VelodeIdentity.class);

    private final VelodeIdentityProperties properties;
    private final ConnectionManager connections;
    private final IdentityClient client;
    private final JwtValidator validator;
    private final Clock clock;
    /** The renewals being asked for right now, so that each refresh token is used once at a time on this replica. */
    private final Map<String, CompletableFuture<Refreshed>> refreshing = new ConcurrentHashMap<>();

    VelodeIdentity(VelodeIdentityProperties properties, ConnectionManager connections, IdentityClient client) {
        this(properties, connections, client, Clock.systemUTC());
    }

    VelodeIdentity(VelodeIdentityProperties properties, ConnectionManager connections, IdentityClient client, Clock clock) {
        this.properties = properties;
        this.connections = connections;
        this.client = client;
        this.clock = clock;
        this.validator = client == null ? null : new JwtValidator(client, properties.organizationId(), clock);
    }

    /** False until an administrator approves this application in the Identity panel. */
    public boolean isConnected() {
        return connections.connected().isPresent();
    }

    /**
     * What Identity says of an access token right now: its user, while the session is in force, has not been ended
     * anywhere and the user may still enter this application. Nothing is remembered. Use it, through
     * {@link #verifyRemotely}, before what must not wait for the access token to expire.
     */
    public Optional<IdentityUser> verify(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        return send("/verify", Map.of("token", token)).filter(response -> response.status() == 200)
            .flatMap(VelodeIdentity::user);
    }

    /**
     * Asks Identity whether the request's user is still signed in and admitted, instead of trusting the access
     * token: a session ended in another application, or a user who lost access, is refused at once, while
     * {@link #currentUser} takes them until their token expires, a few minutes at most.
     */
    public Optional<IdentityUser> verifyRemotely(HttpServletRequest request) {
        return sessionToken(request).flatMap(this::verify);
    }

    /**
     * Ends a session in this application: Identity stops renewing it at once, here and in every replica, and
     * ends with it the sign-in it shares with other applications. The browser goes nowhere else.
     *
     * @param token the session's refresh token, or its access token
     */
    public void signOut(String token) {
        if (token == null || token.isBlank()) {
            return;
        }
        send("/session/revoke", Map.of("token", token));
    }

    /**
     * The user signed in through the connector's web endpoints, from the access token Identity signed for this
     * application: checked here, without asking Identity. A user who signs out elsewhere or loses access is
     * refused once the token expires, within minutes; {@link #verifyRemotely} asks Identity instead.
     */
    public Optional<IdentityUser> currentUser(HttpServletRequest request) {
        if (request.getAttribute(USER_ATTRIBUTE) instanceof Checked checked) {
            return Optional.ofNullable(checked.user());
        }
        return sessionToken(request).flatMap(token -> held(token, Duration.ZERO))
            .filter(token -> !expired(token, clock.instant()))
            .map(AccessToken::user);
    }

    /** What the access token says, when Identity signed it for this application. */
    private Optional<AccessToken> held(String token, Duration grace) {
        return connections.connected().flatMap(connection -> validator.validate(token, connection.appSlug(), grace));
    }

    private static boolean expired(AccessToken token, Instant now) {
        return now.isAfter(token.expiresAt().plus(JwtValidator.CLOCK_SKEW));
    }

    /**
     * Renews the request's session when its access token is about to expire, has expired or is missing, and says
     * who the request's user is from then on. The connector's filter calls it before the application sees the
     * request and keeps what it renewed in the browser's cookies. When Identity cannot be reached, an access token
     * that has not expired stands, and one that has stands for {@code velode.identity.outage-grace} more; one
     * Identity refused never does.
     */
    Renewal renew(HttpServletRequest request) {
        String access = cookie(request, ACCESS_COOKIE);
        String refresh = cookie(request, REFRESH_COOKIE);
        if ((access == null && refresh == null) || connections.connected().isEmpty()) {
            return Renewal.NONE;
        }
        Instant now = clock.instant();
        Optional<AccessToken> held = access == null ? Optional.empty() : held(access, properties.outageGrace());
        boolean fresh = held.filter(token -> token.expiresAt().minus(properties.renewBefore()).isAfter(now)).isPresent();
        if (fresh || refresh == null) {
            remember(request, held.filter(token -> !expired(token, now)).map(AccessToken::user).orElse(null), null);
            return Renewal.NONE;
        }
        Refreshed refreshed = refreshOnce(refresh);
        switch (refreshed.outcome()) {
            case RENEWED -> {
                Optional<IdentityUser> user = held(refreshed.session().accessToken(), Duration.ZERO)
                    .map(AccessToken::user)
                    .filter(renewed -> renewed.userId().equals(refreshed.session().user().userId()));
                if (user.isEmpty()) {
                    remember(request, null, null);
                    return Renewal.NONE;
                }
                remember(request, user.get(), refreshed.session().accessToken());
                return new Renewal(refreshed.session(), false);
            }
            case ENDED -> {
                remember(request, null, null);
                return new Renewal(null, true);
            }
            case UNAVAILABLE -> {
                Optional<AccessToken> standing = held;
                if (standing.isPresent() && expired(standing.get(), now)) {
                    LOGGER.warn("Velode Identity cannot be reached to renew a session; its access token, expired at {},"
                        + " is taken for velode.identity.outage-grace ({})", standing.get().expiresAt(),
                        properties.outageGrace());
                }
                remember(request, standing.map(AccessToken::user).orElse(null), null);
                return Renewal.NONE;
            }
            default -> {
                remember(request, null, null);
                return Renewal.NONE;
            }
        }
    }

    private static void remember(HttpServletRequest request, IdentityUser user, String access) {
        request.setAttribute(USER_ATTRIBUTE, new Checked(user));
        if (access != null) {
            request.setAttribute(ACCESS_ATTRIBUTE, access);
        }
    }

    /** Asks Identity to renew, or waits for the answer when another request is already renewing the same session. */
    private Refreshed refreshOnce(String refresh) {
        String key = digest(refresh);
        CompletableFuture<Refreshed> mine = new CompletableFuture<>();
        CompletableFuture<Refreshed> first = refreshing.putIfAbsent(key, mine);
        if (first != null) {
            return first.join();
        }
        Refreshed refreshed = Refreshed.UNAVAILABLE;
        try {
            refreshed = refresh(refresh);
        } finally {
            mine.complete(refreshed);
            refreshing.remove(key, mine);
        }
        return refreshed;
    }

    private Refreshed refresh(String refresh) {
        Optional<Response> sent;
        try {
            sent = send("/session/refresh", fields("refreshToken", refresh));
        } catch (IdentityUnavailableException exception) {
            return Refreshed.UNAVAILABLE;
        }
        if (sent.isEmpty()) {
            return Refreshed.UNAVAILABLE;
        }
        Response response = sent.get();
        if (response.status() == 200) {
            return session(response).map(session -> new Refreshed(session, Refreshed.Outcome.RENEWED))
                .orElse(Refreshed.REFUSED);
        }
        if (response.status() == 401 && "INVALID_REFRESH_TOKEN".equals(response.text("error"))) {
            return Refreshed.ENDED;
        }
        return response.status() >= 500 ? Refreshed.UNAVAILABLE : Refreshed.REFUSED;
    }

    private static String digest(String token) {
        try {
            return HexFormat.of().formatHex(
                MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available", exception);
        }
    }

    /** The second factors of the user signed in through the connector's web endpoints. */
    public AccountStep secondFactor(HttpServletRequest request) {
        return accountStep("/account/second-factor", request, fields());
    }

    /**
     * Starts setting up an authenticator app for the signed-in user. Identity mails the user a code that
     * {@link #confirmAuthenticator} needs with a code of the new authenticator; keep the setup server-side, such as
     * in an HttpOnly cookie, and show its QR code or key.
     */
    public AccountStep startAuthenticatorSetup(HttpServletRequest request) {
        return accountStep("/account/authenticator/setup", request, fields());
    }

    /** Mails a fresh confirmation code for a started setup; Identity applies a sign-in code's resend limits. */
    public AccountStep resendAuthenticatorCode(HttpServletRequest request, AuthenticatorSetup setup) {
        return accountStep("/account/authenticator/resend", request, setupFields(setup));
    }

    /** Turns the authenticator on with the mailed code and a code the new authenticator shows. */
    public AccountStep confirmAuthenticator(
        HttpServletRequest request, AuthenticatorSetup setup, String emailCode, String code
    ) {
        Map<String, String> fields = setupFields(setup);
        fields.putAll(fields("emailCode", emailCode, "code", code));
        return accountStep("/account/authenticator/confirm", request, fields);
    }

    /** Turns the authenticator off with a code it shows; wrong codes count towards the sign-in lockouts. */
    public AccountStep disableAuthenticator(HttpServletRequest request, String code) {
        return accountStep("/account/authenticator/disable", request, fields("code", code));
    }

    /**
     * The security keys of the user signed in through the connector's web endpoints, and whether this application
     * can add one: it must live under one of the organization's application domains.
     */
    public SecurityKeysStep securityKeys(HttpServletRequest request) {
        return securityKeysStep("/account/security-keys", request, fields());
    }

    /**
     * What the browser needs to create a key for the signed-in user: {@link SecurityKeysStep#options()}. Identity
     * answers {@code RECENT_AUTHENTICATION_REQUIRED} unless the user signed in a short while ago, because an open
     * session alone does not prove who is at the keyboard; the application then asks the user to sign in again.
     */
    public SecurityKeysStep securityKeyRegistrationOptions(HttpServletRequest request) {
        SecurityKeysStep step = securityKeysStep("/account/security-keys/registration-options", request, fields());
        return step.failed() || step.options() != null ? step : SecurityKeysStep.failed(AccountStep.ACCOUNT_FAILED);
    }

    /**
     * Adds the key the browser created for the options of {@link #securityKeyRegistrationOptions}.
     *
     * @param name what the user calls the key, 64 characters at most
     * @param credential the browser's PublicKeyCredential as JSON text
     */
    public SecurityKeysStep registerSecurityKey(HttpServletRequest request, String name, String credential) {
        return securityKeysStep(
            "/account/security-keys/register", request, fields("name", name, "credential", credential));
    }

    /** Removes one of the user's keys, under the same recent sign-in rule as adding one. */
    public SecurityKeysStep removeSecurityKey(HttpServletRequest request, UUID keyId) {
        return securityKeysStep(
            "/account/security-keys/remove", request, fields("keyId", keyId == null ? null : keyId.toString()));
    }

    private SecurityKeysStep securityKeysStep(String path, HttpServletRequest request, Map<String, String> fields) {
        Optional<String> token = sessionToken(request);
        if (token.isEmpty()) {
            return SecurityKeysStep.failed(AccountStep.SIGNED_OUT);
        }
        fields.put("token", token.get());
        Browser.of(request).describe(fields);
        Optional<Response> sent = send(path, fields);
        if (sent.isEmpty()) {
            return SecurityKeysStep.failed(LoginStep.NOT_CONNECTED);
        }
        Response response = sent.get();
        if (response.status() != 200) {
            return SecurityKeysStep.failed(
                response.text("error") == null ? AccountStep.ACCOUNT_FAILED : response.text("error"));
        }
        List<SecurityKey> keys = new ArrayList<>();
        for (Map<?, ?> key : response.objects("keys")) {
            try {
                keys.add(new SecurityKey(
                    UUID.fromString(String.valueOf(key.get("id"))), String.valueOf(key.get("name")),
                    Instant.parse(String.valueOf(key.get("createdAt"))), instant(key.get("lastUsedAt")),
                    Boolean.parseBoolean(String.valueOf(key.get("usable")))));
            } catch (IllegalArgumentException | DateTimeParseException exception) {
                return SecurityKeysStep.failed(AccountStep.ACCOUNT_FAILED);
            }
        }
        return new SecurityKeysStep(
            Boolean.parseBoolean(response.text("available")), List.copyOf(keys), options(response), null);
    }

    /**
     * The users this application admits, when Identity restricts it to assigned users. Which of its users may read
     * and change the list is the application's own decision: check it before calling.
     */
    public ApplicationUsersStep applicationUsers(HttpServletRequest request) {
        return applicationUsersStep("/application/users", request, fields());
    }

    /**
     * Admits a user to this application by email. Identity creates the account when the organization has none,
     * and mails the user where to sign in; the first sign-in verifies it.
     */
    public ApplicationUsersStep addApplicationUser(HttpServletRequest request, String email) {
        return applicationUsersStep("/application/users/add", request, fields("email", email));
    }

    /** Stops admitting a user to this application; the account and its other applications stay. */
    public ApplicationUsersStep removeApplicationUser(HttpServletRequest request, String email) {
        return applicationUsersStep("/application/users/remove", request, fields("email", email));
    }

    private ApplicationUsersStep applicationUsersStep(String path, HttpServletRequest request, Map<String, String> fields) {
        Optional<String> token = sessionToken(request);
        if (token.isEmpty()) {
            return ApplicationUsersStep.failed(AccountStep.SIGNED_OUT);
        }
        fields.put("token", token.get());
        Browser.of(request).describeReader(fields);
        Optional<Response> sent = send(path, fields);
        if (sent.isEmpty()) {
            return ApplicationUsersStep.failed(LoginStep.NOT_CONNECTED);
        }
        Response response = sent.get();
        if (response.status() != 200) {
            return ApplicationUsersStep.failed(
                response.text("error") == null ? AccountStep.ACCOUNT_FAILED : response.text("error"));
        }
        List<ApplicationUser> users = new ArrayList<>();
        for (Map<?, ?> user : response.objects("users")) {
            try {
                users.add(new ApplicationUser(
                    UUID.fromString(String.valueOf(user.get("userId"))), String.valueOf(user.get("email")),
                    Boolean.parseBoolean(String.valueOf(user.get("verified"))), instant(user.get("grantedAt"))));
            } catch (IllegalArgumentException exception) {
                return ApplicationUsersStep.failed(AccountStep.ACCOUNT_FAILED);
            }
        }
        return new ApplicationUsersStep(List.copyOf(users), null);
    }

    /** A moment Identity may leave out. */
    private static Instant instant(Object value) {
        try {
            return value == null ? null : Instant.parse(value.toString());
        } catch (DateTimeParseException exception) {
            return null;
        }
    }

    private AccountStep accountStep(String path, HttpServletRequest request, Map<String, String> fields) {
        Optional<String> token = sessionToken(request);
        if (token.isEmpty()) {
            return AccountStep.failed(AccountStep.SIGNED_OUT);
        }
        fields.put("token", token.get());
        Browser.of(request).describeReader(fields);
        Optional<Response> sent = send(path, fields);
        if (sent.isEmpty()) {
            return AccountStep.failed(LoginStep.NOT_CONNECTED);
        }
        Response response = sent.get();
        if (response.status() != 200) {
            return AccountStep.failed(response.text("error") == null ? AccountStep.ACCOUNT_FAILED : response.text("error"));
        }
        if (response.text("setupId") == null) {
            return new AccountStep(new SecondFactor(
                Boolean.parseBoolean(response.text("authenticator")),
                Boolean.parseBoolean(response.text("securityKeys"))), null, null);
        }
        try {
            return new AccountStep(null, new AuthenticatorSetup(
                UUID.fromString(response.text("setupId")), response.text("manualKey"), response.text("otpauthUri"),
                response.text("qrDataUri"), Instant.parse(response.text("expiresAt"))), null);
        } catch (IllegalArgumentException | NullPointerException | DateTimeParseException exception) {
            return AccountStep.failed(AccountStep.ACCOUNT_FAILED);
        }
    }

    private static Map<String, String> setupFields(AuthenticatorSetup setup) {
        return setup == null ? fields() : fields("setupId", setup.id().toString(), "manualKey", setup.manualKey());
    }

    /** The request's access token: the one renewed during the request, or the browser's. */
    private static Optional<String> sessionToken(HttpServletRequest request) {
        if (request.getAttribute(ACCESS_ATTRIBUTE) instanceof String renewed) {
            return Optional.of(renewed);
        }
        return Optional.ofNullable(cookie(request, ACCESS_COOKIE));
    }

    /** The first value of a cookie that is not blank, or null. */
    static String cookie(HttpServletRequest request, String name) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) {
            return null;
        }
        for (Cookie cookie : cookies) {
            if (name.equals(cookie.getName()) && !cookie.getValue().isBlank()) {
                return cookie.getValue();
            }
        }
        return null;
    }

    /** What this application's own sign-in page must render before {@link #startLogin}; empty until connected. */
    public Optional<LoginOptions> loginOptions() {
        return send("/login-flow/options", Map.of()).filter(response -> response.status() == 200)
            .map(response -> new LoginOptions(response.text("turnstileSiteKey"), response.text("turnstileAction"),
                response.text("secondFactorTurnstileAction"),
                // An older Identity names no providers; a name that is not a registration id is not one it uses.
                response.texts("providers").stream().filter(name -> PROVIDER.matcher(name).matches()).toList(),
                Boolean.parseBoolean(response.text("passkeys"))));
    }

    /**
     * Starts signing in with one of {@link LoginOptions#providers()}, such as Google, on this application's own
     * page. Send the browser to the authorization address, and keep the flow server-side, such as in an HttpOnly
     * cookie: the provider returns the browser to {@code {app-url}/velode-identity/oauth/callback}, where
     * {@link #completeOAuthLogin} finishes it. Fails with Identity's error code, such as
     * {@code PROVIDER_UNAVAILABLE}, {@code TURNSTILE_REJECTED}, {@code LOCKED} or {@code RATE_LIMITED}; with
     * {@code VALIDATION_ERROR}, without asking Identity, for a name that is not a registration id; and with
     * {@code LOGIN_FAILED} when Identity gives no usable answer, as one without provider sign-in on an application's
     * own page does, or names an authorization address that is not HTTPS.
     *
     * @param provider the provider's registration id, as {@link LoginOptions#providers()} names it
     * @param browser the browser this request serves
     * @param turnstileToken token solved on this page when {@link #loginOptions()} names a site key, otherwise null
     */
    public OAuthStart startOAuthLogin(String provider, Browser browser, String turnstileToken) {
        if (provider == null || !PROVIDER.matcher(provider).matches()) {
            return OAuthStart.failed("VALIDATION_ERROR");
        }
        Optional<Response> sent = send("/login-flow/oauth-start", browser.describe(fields(
            "provider", provider, "redirectUri", properties.appUrl() + OAUTH_CALLBACK_PATH,
            "turnstileToken", turnstileToken)));
        if (sent.isEmpty()) {
            return OAuthStart.failed(LoginStep.NOT_CONNECTED);
        }
        Response response = sent.get();
        if (response.status() != 200) {
            return OAuthStart.failed(response.text("error") == null ? LoginStep.LOGIN_FAILED : response.text("error"));
        }
        String authorizationUrl = response.text("authorizationUrl");
        String secret = response.text("flowSecret");
        if (!"OAUTH_REDIRECT".equals(response.text("next")) || !https(authorizationUrl)
            || response.text("flowId") == null || secret == null || !FLOW_SECRET.matcher(secret).matches()) {
            return OAuthStart.failed(LoginStep.LOGIN_FAILED);
        }
        return continued(response, null)
            .map(flow -> new OAuthStart(flow, authorizationUrl, null))
            .orElseGet(() -> OAuthStart.failed(LoginStep.LOGIN_FAILED));
    }

    /**
     * Finishes a provider sign-in with what the provider appended to the callback address; Identity trades the code
     * with the provider itself. Answers {@code TOTP} when the account has an authenticator, continued with
     * {@link #submitAuthenticatorCode} and the same flow, otherwise {@code DONE}. A flow is used once, whatever
     * Identity answers. Fails with Identity's error code,
     * such as {@code NO_FLOW}, {@code OAUTH_CANCELLED}, {@code OAUTH_FAILED}, {@code UNKNOWN_EMAIL},
     * {@code UNVERIFIED_EMAIL}, {@code AMBIGUOUS_EMAIL}, {@code ACCESS_DENIED}, {@code LOCKED} or
     * {@code RATE_LIMITED}.
     *
     * @param flow the flow {@link #startOAuthLogin} started
     * @param state the callback's {@code state} parameter
     * @param code the callback's {@code code} parameter, absent when the user cancelled
     * @param error the callback's {@code error} parameter, present when the user cancelled or the provider refused
     * @param issuer the callback's {@code iss} parameter, when the provider sends one
     * @param browser the browser this request serves
     */
    public LoginStep completeOAuthLogin(
        LoginFlow flow, String state, String code, String error, String issuer, Browser browser
    ) {
        if (flow == null) {
            return LoginStep.failed("NO_FLOW");
        }
        return loginStep("/login-flow/oauth-callback", flow, browser.describe(fields(
            "state", state, "code", code, "error", error, "iss", issuer)));
    }

    /**
     * Shares the sign-in a session just came from with the organization's other applications under
     * {@code velode.identity.sso-domain}: the token to keep in a cookie of that domain. Empty when no domain is
     * configured, and when Identity declines: the session is not fresh from a sign-in of its own, or the
     * organization does not list the domain.
     *
     * @param browser the browser this request serves
     */
    public Optional<SharedSignIn> shareSignIn(IdentitySession session, Browser browser) {
        if (properties.ssoDomain() == null || session == null) {
            return Optional.empty();
        }
        return send("/login-flow/sso-start", browser.describe(fields(
            "token", session.accessToken(), "ssoDomain", properties.ssoDomain())))
            .filter(response -> response.status() == 200)
            .flatMap(response -> {
                String token = response.text("ssoToken");
                try {
                    return token == null || !SSO_TOKEN.matcher(token).matches()
                        ? Optional.<SharedSignIn>empty()
                        : Optional.of(new SharedSignIn(token, Instant.parse(String.valueOf(response.text("expiresAt")))));
                } catch (DateTimeParseException exception) {
                    return Optional.empty();
                }
            });
    }

    /**
     * Signs the browser in with the sign-in it shares with the organization's other applications under
     * {@code velode.identity.sso-domain}. Identity answers {@code DONE} with a session of this application when the
     * shared sign-in is in force and this application admits its user; {@code INVALID_SSO_SESSION} means the token
     * is of no use any more and {@code ACCESS_DENIED} that this application does not admit the user.
     *
     * @param ssoToken the token {@link #shareSignIn} answered in another application, as the browser's cookie holds it
     * @param browser the browser this request serves
     */
    public LoginStep signInWithSharedSignIn(String ssoToken, Browser browser) {
        if (properties.ssoDomain() == null || ssoToken == null || !SSO_TOKEN.matcher(ssoToken).matches()) {
            return LoginStep.failed(LoginStep.INVALID_SSO_SESSION);
        }
        return loginStep("/login-flow/sso", null, browser.describe(fields(
            "ssoToken", ssoToken, "ssoDomain", properties.ssoDomain())));
    }

    /** The provider's page receives the user's sign-in, so it is only followed over HTTPS. */
    private static boolean https(String address) {
        if (address == null) {
            return false;
        }
        try {
            URI uri = new URI(address);
            return uri.getScheme() != null && "https".equals(uri.getScheme().toLowerCase(Locale.ROOT))
                && uri.getHost() != null && uri.getRawUserInfo() == null;
        } catch (URISyntaxException exception) {
            return false;
        }
    }

    /**
     * Starts email sign-in on this application's own page. Identity answers {@code EMAIL_CODE} whether or not the
     * address has an account, and emails a code only when it may sign in.
     *
     * @param browser the browser this request serves
     * @param turnstileToken token solved on this page when {@link #loginOptions()} names a site key, otherwise null
     */
    public LoginStep startLogin(String email, Browser browser, String turnstileToken) {
        return loginStep("/login-flow/start", null, browser.describeReader(fields(
            "email", email, "turnstileToken", turnstileToken)));
    }

    /** Emails a fresh code for a started flow; Identity applies its cooldown and resend limit. */
    public LoginStep resendLoginCode(LoginFlow flow, Browser browser, String turnstileToken) {
        return loginStep("/login-flow/resend", flow, browser.describeReader(fields("turnstileToken", turnstileToken)));
    }

    /** Submits the emailed code; answers {@code TOTP} when the account has a second factor, otherwise {@code DONE}. */
    public LoginStep submitLoginCode(LoginFlow flow, String code, Browser browser) {
        return loginStep("/login-flow/email-code", flow, browser.describe(fields("code", code)));
    }

    /**
     * Submits the authenticator code of an account with a second factor. After some wrong codes Identity answers
     * {@code TURNSTILE_REJECTED} until the code comes with a token solved on this page for
     * {@link LoginOptions#secondFactorTurnstileAction()}.
     *
     * @param turnstileToken that token, or null while Identity has not asked for one
     */
    public LoginStep submitAuthenticatorCode(LoginFlow flow, String code, Browser browser, String turnstileToken) {
        return loginStep("/login-flow/totp", flow, browser.describe(fields(
            "code", code, "turnstileToken", turnstileToken)));
    }

    /**
     * Asks for what the browser needs to sign with one of the account's security keys, as the second factor of a
     * flow whose {@link LoginStep#methods()} include {@code SECURITY_KEY}. Answers {@code SECURITY_KEY} with
     * {@link LoginStep#options()}; asking again replaces them.
     */
    public LoginStep securityKeyOptions(LoginFlow flow, Browser browser) {
        return loginStep("/login-flow/security-key-options", flow, browser.describe(fields()));
    }

    /**
     * Submits what the security key signed. One that is not accepted fails with {@code INVALID_CREDENTIAL} and
     * counts as a wrong authenticator code does, so the same Turnstile token is asked for after some failures.
     *
     * @param credential the browser's credential for the options, as JSON text
     * @param turnstileToken that token, or null while Identity has not asked for one
     */
    public LoginStep submitSecurityKey(LoginFlow flow, String credential, Browser browser, String turnstileToken) {
        return loginStep("/login-flow/security-key", flow, browser.describe(fields(
            "credential", credential, "turnstileToken", turnstileToken)));
    }

    /**
     * Starts a passkey sign-in, when {@link LoginOptions#passkeys()} says the page may offer one. Answers
     * {@code PASSKEY} with a flow to keep server-side and {@link LoginStep#options()}; fails with
     * {@code PASSKEYS_UNAVAILABLE} for an application outside the organization's application domains.
     */
    public LoginStep startPasskeyLogin(Browser browser) {
        return loginStep("/login-flow/passkey-options", null, browser.describe(fields()));
    }

    /** Submits what the passkey signed; answers {@code DONE}, or fails with {@code INVALID_CREDENTIAL}. */
    public LoginStep submitPasskey(LoginFlow flow, String credential, Browser browser) {
        return loginStep("/login-flow/passkey", flow, browser.describe(fields("credential", credential)));
    }

    private LoginStep loginStep(String path, LoginFlow flow, Map<String, String> fields) {
        if (flow != null) {
            fields.put("flowId", flow.id().toString());
            fields.put("flowSecret", flow.secret());
        }
        Optional<Response> sent = send(path, fields);
        if (sent.isEmpty()) {
            return LoginStep.failed(LoginStep.NOT_CONNECTED);
        }
        Response response = sent.get();
        if (response.status() != 200) {
            return LoginStep.failed(response.text("error") == null ? LoginStep.LOGIN_FAILED : response.text("error"));
        }
        Optional<LoginStep> step = switch (String.valueOf(response.text("next"))) {
            case "EMAIL_CODE" -> continued(response, flow)
                .map(next -> new LoginStep(LoginStep.Next.EMAIL_CODE, next, null, null));
            case "TOTP" -> secondFactor(LoginStep.Next.TOTP, flow, response);
            case "SECURITY_KEY" -> secondFactor(LoginStep.Next.SECURITY_KEY, flow, response);
            case "PASSKEY" -> continued(response, null)
                .filter(started -> options(response) != null)
                .map(started -> new LoginStep(LoginStep.Next.PASSKEY, started, null, null, List.of(), options(response)));
            case "DONE" -> session(response).map(this::confirmed);
            default -> Optional.empty();
        };
        return step.orElseGet(() -> LoginStep.failed(LoginStep.LOGIN_FAILED));
    }

    /** The flow goes on with the account's second factor: the one to ask for first and those it can give. */
    private static Optional<LoginStep> secondFactor(LoginStep.Next next, LoginFlow flow, Response response) {
        List<String> methods =
            response.texts("methods").stream().filter(LoginStep.METHODS::contains).distinct().toList();
        return Optional.ofNullable(flow).map(current -> new LoginStep(
            // An Identity before security keys on an application's page names none: the one it asks for is the only one.
            next, current, null, null, methods.isEmpty() ? List.of(next.name()) : methods, options(response)));
    }

    /** What the browser signs: the text of a JSON object, or null for anything else Identity answers there. */
    private static String options(Response response) {
        return response.data().get("options") instanceof String options && options.startsWith("{") ? options : null;
    }

    /** The flow Identity started, or the one in progress when it did not name a new one. */
    private static Optional<LoginFlow> continued(Response response, LoginFlow flow) {
        String id = response.text("flowId");
        String secret = response.text("flowSecret");
        if (id == null) {
            return Optional.ofNullable(flow);
        }
        try {
            // A secret of any other shape is not one Identity makes, and the flow cookie could not carry it whole.
            return secret == null || !FLOW_SECRET.matcher(secret).matches()
                ? Optional.empty()
                : Optional.of(new LoginFlow(UUID.fromString(id), secret));
        } catch (IllegalArgumentException exception) {
            return Optional.empty();
        }
    }

    /** A session is handed to the application only when Identity signed its access token, for the same user. */
    private LoginStep confirmed(IdentitySession session) {
        if (held(session.accessToken(), Duration.ZERO)
            .filter(token -> token.user().userId().equals(session.user().userId())).isEmpty()) {
            return LoginStep.failed(LoginStep.LOGIN_FAILED);
        }
        return new LoginStep(LoginStep.Next.DONE, null, session, null);
    }

    private static Map<String, String> fields(String... namesAndValues) {
        Map<String, String> fields = new LinkedHashMap<>();
        for (int index = 0; index < namesAndValues.length; index += 2) {
            if (namesAndValues[index + 1] != null) {
                fields.put(namesAndValues[index], namesAndValues[index + 1]);
            }
        }
        return fields;
    }

    /** Identity's answer, or empty while this application is not connected. */
    private Optional<Response> send(String path, Map<String, String> fields) {
        // A refused key is retried once: another replica may have replaced it, or it was replaced before a crash.
        for (int attempt = 0; attempt < 2; attempt++) {
            Optional<Connection> connection = connections.connected();
            if (connection.isEmpty()) {
                return Optional.empty();
            }
            Map<String, String> body = new LinkedHashMap<>();
            body.put("appSlug", connection.get().appSlug());
            body.putAll(fields);
            Response response = client.post(path, connection.get().key(), body);
            if (!response.keyRefused()) {
                return Optional.of(response);
            }
            connections.recover(connection.get());
        }
        return Optional.empty();
    }

    /** An answer without a usable user identifier proves nobody's identity. */
    private static Optional<IdentityUser> user(Response response) {
        String userId = response.text("userId");
        try {
            return userId == null ? Optional.empty()
                : Optional.of(new IdentityUser(UUID.fromString(userId), response.text("email")));
        } catch (IllegalArgumentException exception) {
            return Optional.empty();
        }
    }

    /** The session Identity issued or renewed, or empty when its answer lacks the user, a token or an expiry. */
    private static Optional<IdentitySession> session(Response response) {
        String access = response.text("accessToken");
        String refresh = response.text("refreshToken");
        if (access == null || refresh == null) {
            return Optional.empty();
        }
        try {
            Instant accessExpiresAt = Instant.parse(String.valueOf(response.text("accessExpiresAt")));
            Instant refreshExpiresAt = Instant.parse(String.valueOf(response.text("refreshExpiresAt")));
            Instant sessionExpiresAt = Instant.parse(String.valueOf(response.text("sessionExpiresAt")));
            return user(response).map(user -> new IdentitySession(
                user, access, accessExpiresAt, refresh, refreshExpiresAt, sessionExpiresAt));
        } catch (DateTimeParseException exception) {
            return Optional.empty();
        }
    }

    /**
     * The browser a request serves, as Identity counts and records it: its limits and lockouts follow the address,
     * and its audit trail names both. The mails it causes are written in the languages it accepts.
     *
     * @param address IP address of the browser
     * @param userAgent what the browser calls itself, or null
     * @param language the browser's Accept-Language, or null
     */
    public record Browser(String address, String userAgent, String language) {

        private static final int MAX_USER_AGENT_LENGTH = 512;
        private static final int MAX_LANGUAGE_LENGTH = 256;

        public Browser {
            if (userAgent != null && userAgent.length() > MAX_USER_AGENT_LENGTH) {
                userAgent = userAgent.substring(0, MAX_USER_AGENT_LENGTH);
            }
            if (language != null && language.length() > MAX_LANGUAGE_LENGTH) {
                language = language.substring(0, MAX_LANGUAGE_LENGTH);
            }
        }

        /** A browser whose language is not known: Identity writes the mails it causes in Spanish. */
        public Browser(String address, String userAgent) {
            this(address, userAgent, null);
        }

        /**
         * The browser behind a request. Behind a proxy the address is the browser's only when the application
         * takes it from the proxy's headers, as {@code server.forward-headers-strategy} makes it do.
         */
        public static Browser of(HttpServletRequest request) {
            return new Browser(request.getRemoteAddr(), request.getHeader("User-Agent"),
                request.getHeader("Accept-Language"));
        }

        private Map<String, String> describe(Map<String, String> fields) {
            if (address != null) {
                fields.put("clientAddress", address);
            }
            if (userAgent != null && !userAgent.isBlank()) {
                fields.put("userAgent", userAgent);
            }
            return fields;
        }

        /** The same, with the language of the mail the call may cause; only those calls take it. */
        private Map<String, String> describeReader(Map<String, String> fields) {
            describe(fields);
            if (language != null && !language.isBlank()) {
                fields.put("language", language);
            }
            return fields;
        }
    }

    /**
     * A user Identity authenticated and admits to this application.
     *
     * @param userId immutable identifier to own the user's data with
     * @param email the user's primary email in the organization
     */
    public record IdentityUser(UUID userId, String email) {
    }

    /**
     * What this application's own sign-in page renders before starting a sign-in.
     *
     * @param turnstileSiteKey Cloudflare Turnstile site key of the organization, or null when no step asks for it
     * @param turnstileAction action the widget must declare for a token that starts a sign-in, or null when
     *     starting one requires none
     * @param secondFactorTurnstileAction action the widget must declare for the token Identity asks for after some
     *     wrong second-factor codes, or null when it never asks
     * @param providers registration ids of the providers, such as {@code google}, the page may offer through
     *     {@link VelodeIdentity#startOAuthLogin}; empty when there are none or Identity does not offer them
     * @param passkeys whether the page may offer passkey sign-in through {@link VelodeIdentity#startPasskeyLogin}
     */
    public record LoginOptions(
        String turnstileSiteKey, String turnstileAction, String secondFactorTurnstileAction, List<String> providers,
        boolean passkeys
    ) {

        public LoginOptions {
            providers = providers == null ? List.of() : List.copyOf(providers);
        }
    }

    /**
     * A provider sign-in Identity started: send the browser to the authorization address and keep the flow
     * server-side, such as in an HttpOnly cookie, for {@link VelodeIdentity#completeOAuthLogin}.
     *
     * @param flow the flow the provider's callback finishes, unless the start failed
     * @param authorizationUrl the provider's HTTPS sign-in page, carrying this sign-in's state, unless the start failed
     * @param error why the start failed, such as {@code PROVIDER_UNAVAILABLE}, {@code LOCKED} or
     *     {@link LoginStep#LOGIN_FAILED}
     */
    public record OAuthStart(LoginFlow flow, String authorizationUrl, String error) {

        static OAuthStart failed(String error) {
            return new OAuthStart(null, null, error);
        }

        public boolean failed() {
            return error != null;
        }

        /** The address carries the sign-in's state, which only the browser that started it should hold. */
        @Override
        public String toString() {
            return "OAuthStart[flow=" + flow + ", error=" + error + "]";
        }
    }

    /**
     * One sign-in on this application's own page in progress. Keep it server-side, such as in an HttpOnly cookie;
     * it continues the sign-in.
     */
    public record LoginFlow(UUID id, String secret) {

        @Override
        public String toString() {
            return "LoginFlow[id=" + id + "]";
        }
    }

    /**
     * What Identity decided for one sign-in step: the next step, or the error that stopped this one.
     *
     * @param flow the flow to continue, until {@code DONE}
     * @param session the user's session in this application, once {@code DONE}
     * @param error Identity's error code, such as {@code INVALID_CODE}, {@code INVALID_CREDENTIAL}, {@code LOCKED} or
     *     {@code RATE_LIMITED}
     * @param methods the second factors the account can give on this page, {@code TOTP}, {@code SECURITY_KEY} or
     *     both, when the next step is one of them; otherwise empty
     * @param options what the browser's {@code navigator.credentials.get} needs, as the JSON text of a
     *     {@code PublicKeyCredentialRequestOptionsJSON}, when a step asked for it; otherwise null
     */
    public record LoginStep(
        Next next, LoginFlow flow, IdentitySession session, String error, List<String> methods, String options
    ) {

        /** The second factors a page can ask for. */
        static final List<String> METHODS = List.of(Next.TOTP.name(), Next.SECURITY_KEY.name());

        public LoginStep {
            methods = methods == null ? List.of() : List.copyOf(methods);
        }

        /** A step with no second factor to choose and nothing for the browser to sign. */
        public LoginStep(Next next, LoginFlow flow, IdentitySession session, String error) {
            this(next, flow, session, error, List.of(), null);
        }

        /** This application is not connected yet, so Identity cannot be asked. */
        public static final String NOT_CONNECTED = "NOT_CONNECTED";

        /** Identity gave no usable answer, or one whose access token it did not sign for the same user. */
        public static final String LOGIN_FAILED = "LOGIN_FAILED";

        /** The shared sign-in the browser holds is of no use any more: it ended, or was never one. */
        public static final String INVALID_SSO_SESSION = "INVALID_SSO_SESSION";

        static LoginStep failed(String error) {
            return new LoginStep(null, null, null, error);
        }

        public boolean failed() {
            return error != null;
        }

        /** The next thing the user does on this application's sign-in page. */
        public enum Next {
            EMAIL_CODE,
            TOTP,
            /** One of the account's security keys must sign, as its second factor. */
            SECURITY_KEY,
            /** A passkey sign-in started: the browser signs its options. */
            PASSKEY,
            DONE
        }
    }

    /**
     * The second factors of a user.
     *
     * @param authenticator whether the user signs in with an authenticator app code
     * @param securityKeys whether the user has security keys
     */
    public record SecondFactor(boolean authenticator, boolean securityKeys) {
    }

    /**
     * A sign-in the organization's applications under one domain share.
     *
     * @param token what the browser's cookie of that domain holds; it is no session of any application
     * @param expiresAt when the sign-in ends
     */
    public record SharedSignIn(String token, Instant expiresAt) {

        @Override
        public String toString() {
            return "SharedSignIn[expiresAt=" + expiresAt + "]";
        }
    }

    /**
     * One of the user's security keys.
     *
     * @param name what the user called it
     * @param lastUsedAt when it last signed in, or null while it never has
     * @param usable whether it signs on this application's pages; one that does not was added under another domain
     *     and can still be removed
     */
    public record SecurityKey(UUID id, String name, Instant createdAt, Instant lastUsedAt, boolean usable) {
    }

    /**
     * What Identity decided for one step on the signed-in user's security keys.
     *
     * @param available whether this application can add a key
     * @param keys the user's keys after the step, oldest first
     * @param options what the browser creates a key from, as JSON text; only registration options answer it
     * @param error Identity's error code, such as {@code RECENT_AUTHENTICATION_REQUIRED},
     *     {@code SECURITY_KEYS_UNAVAILABLE}, {@code INVALID_CREDENTIAL}, {@code INVALID_NAME},
     *     {@code ALREADY_REGISTERED}, {@code TOO_MANY_KEYS}, {@code ADMIN_FACTOR_REQUIRED} or {@code KEY_NOT_FOUND},
     *     or one of the constants of {@link AccountStep}
     */
    public record SecurityKeysStep(boolean available, List<SecurityKey> keys, String options, String error) {

        static SecurityKeysStep failed(String error) {
            return new SecurityKeysStep(false, List.of(), null, error);
        }

        public boolean failed() {
            return error != null;
        }
    }

    /**
     * A user this application admits.
     *
     * @param verified whether the user has signed in at least once
     */
    public record ApplicationUser(UUID userId, String email, boolean verified, Instant grantedAt) {
    }

    /**
     * What Identity decided for one step on this application's access list.
     *
     * @param users the users admitted after the step, by email
     * @param error Identity's error code, such as {@code USERS_NOT_MANAGED_BY_APPLICATION} (the application admits
     *     every user of its organization), {@code CANNOT_REMOVE_SELF}, {@code VALIDATION_ERROR} or
     *     {@code RATE_LIMITED}, or one of the constants of {@link AccountStep}
     */
    public record ApplicationUsersStep(List<ApplicationUser> users, String error) {

        static ApplicationUsersStep failed(String error) {
            return new ApplicationUsersStep(List.of(), error);
        }

        public boolean failed() {
            return error != null;
        }
    }

    /**
     * An authenticator app being set up. Show the QR code, or the key to type, and keep the id and key server-side:
     * the next steps need both.
     */
    public record AuthenticatorSetup(UUID id, String manualKey, String otpauthUri, String qrDataUri, Instant expiresAt) {

        @Override
        public String toString() {
            return "AuthenticatorSetup[id=" + id + ", expiresAt=" + expiresAt + "]";
        }
    }

    /**
     * What Identity decided for one step on the signed-in user's second factor.
     *
     * @param secondFactor the user's second factors after the step, unless it started a setup or failed
     * @param setup the setup a start began
     * @param error Identity's error code, such as {@code INVALID_CODE}, {@code INVALID_EMAIL_CODE},
     *     {@code SETUP_EXPIRED}, {@code LOCKED} or {@code MAIL_UNAVAILABLE}, or one of the constants here
     */
    public record AccountStep(SecondFactor secondFactor, AuthenticatorSetup setup, String error) {

        /** The request carries no session of this application: the user is not signed in. */
        public static final String SIGNED_OUT = "SIGNED_OUT";

        /** Identity gave no usable answer. */
        public static final String ACCOUNT_FAILED = "ACCOUNT_FAILED";

        static AccountStep failed(String error) {
            return new AccountStep(null, null, error);
        }

        public boolean failed() {
            return error != null;
        }
    }

    /**
     * A user's session in this application. The connector keeps both tokens in HttpOnly cookies.
     *
     * @param accessToken who the user is, signed by Identity and checked here until {@code accessExpiresAt}
     * @param refreshToken what renews the access token, once, until {@code refreshExpiresAt}
     * @param refreshExpiresAt when the session ends unless it is used before: it moves on with every renewal
     * @param sessionExpiresAt when the session ends however much it is used, and the user signs in again
     */
    public record IdentitySession(
        IdentityUser user, String accessToken, Instant accessExpiresAt, String refreshToken, Instant refreshExpiresAt,
        Instant sessionExpiresAt
    ) {

        @Override
        public String toString() {
            return "IdentitySession[user=" + user + ", refreshExpiresAt=" + refreshExpiresAt + "]";
        }
    }

    /**
     * What the filter keeps in the browser after {@link #renew}: a renewed session, or that the session ended.
     *
     * @param session the renewed session, or null
     * @param ended whether Identity no longer renews the session, so its cookies only cost a call each request
     */
    record Renewal(IdentitySession session, boolean ended) {

        static final Renewal NONE = new Renewal(null, false);
    }

    /** Who the filter found a request's user to be, null for nobody. */
    private record Checked(IdentityUser user) {
    }

    /** What Identity answered a renewal. */
    private record Refreshed(IdentitySession session, Outcome outcome) {

        static final Refreshed ENDED = new Refreshed(null, Outcome.ENDED);
        static final Refreshed REFUSED = new Refreshed(null, Outcome.REFUSED);
        static final Refreshed UNAVAILABLE = new Refreshed(null, Outcome.UNAVAILABLE);

        enum Outcome {
            RENEWED,
            /** The refresh token is of no use any more: unknown, expired, revoked or used before. */
            ENDED,
            /** Identity refused the renewal for another reason, such as an organization not active. */
            REFUSED,
            /** Identity could not be reached, did not answer, or this application is not connected. */
            UNAVAILABLE
        }
    }
}
