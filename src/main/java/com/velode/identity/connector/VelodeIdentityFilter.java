package com.velode.identity.connector;

import com.velode.identity.connector.VelodeIdentity.SecurityKey;
import com.velode.identity.connector.VelodeIdentity.SecurityKeysStep;
import com.velode.identity.connector.VelodeIdentity.AccountStep;
import com.velode.identity.connector.VelodeIdentity.AuthenticatorSetup;
import com.velode.identity.connector.VelodeIdentity.Browser;
import com.velode.identity.connector.VelodeIdentity.IdentitySession;
import com.velode.identity.connector.VelodeIdentity.LoginFlow;
import com.velode.identity.connector.VelodeIdentity.LoginOptions;
import com.velode.identity.connector.VelodeIdentity.LoginStep;
import com.velode.identity.connector.VelodeIdentity.OAuthStart;
import com.velode.identity.connector.VelodeIdentity.Renewal;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;
import org.springframework.boot.json.JsonParseException;

/**
 * Serves the JSON steps of the application's own sign-in and settings pages, the address a provider returns that
 * page's sign-in to and the sign-out address, to which the application only has to post a form. No answer sends
 * the browser to Identity. Before any other request reaches the application it renews the user's session when its
 * access token is about to expire.
 */
class VelodeIdentityFilter extends HttpFilter {

    static final String LOGOUT_PATH = "/velode-identity/logout";
    static final String SSO_PATH = "/velode-identity/sso";
    /** The prefix makes browsers keep it only when it is Secure, whoever under the domain tries to set it. */
    static final String SSO_COOKIE = "__Secure-velode_identity_sso";

    private static final long serialVersionUID = 1L;
    private static final String RETURN_PARAMETER = "returnTo";
    private static final String HOME = "/";
    private static final String FLOW_PATH = "/velode-identity/flow/";
    private static final String OAUTH_START_STEP = "oauth-start";
    private static final String PASSKEY_START_STEP = "passkey-options";
    private static final Set<String> FLOW_STEPS = Set.of("options", "start", "resend", "code", "totp", OAUTH_START_STEP,
        "security-key-options", "security-key", PASSKEY_START_STEP, "passkey");
    /** The steps that carry what a security key signed, which is larger than anything a user types. */
    private static final Set<String> CREDENTIAL_STEPS = Set.of("security-key", "passkey");
    private static final int MAX_CREDENTIAL_BODY_BYTES = 32 * 1024;
    static final String WEBAUTHN_SCRIPT_PATH = "/velode-identity/webauthn.js";
    private static final String WEBAUTHN_SCRIPT = "webauthn.js";
    private static final String FLOW_COOKIE = "velode_identity_flow";
    private static final Duration FLOW_TTL = Duration.ofMinutes(20);
    private static final String IDENTITY_UNAVAILABLE = "IDENTITY_UNAVAILABLE";
    /**
     * What a provider sign-in's start may answer the page besides {@code IDENTITY_UNAVAILABLE}, which stands for
     * every other answer, such as an Identity that does not know the step.
     */
    private static final Set<String> OAUTH_START_ERRORS = Set.of("VALIDATION_ERROR", "PROVIDER_UNAVAILABLE",
        "INVALID_REDIRECT_URI", "TURNSTILE_REJECTED", "LOCKED", "RATE_LIMITED", LoginStep.NOT_CONNECTED);
    /** The only form in which anything Identity says reaches the sign-in page's address. */
    private static final Pattern ERROR_CODE = Pattern.compile("[A-Z_]{1,40}");
    private static final int SEE_OTHER = 303;
    /** What a provider's form may carry on to the callback's address; a name or an identity token never is. */
    private static final List<String> OAUTH_RETURN_PARAMETERS = List.of("state", "code", "error");
    private static final int MAX_OAUTH_PARAMETER_LENGTH = 2048;
    private static final int MAX_RETURN_TO_LENGTH = 1024;
    private static final String ACCOUNT_PATH = "/velode-identity/account/";
    private static final String SECOND_FACTOR_STEP = "second-factor";
    private static final String SECURITY_KEYS_STEP = "security-keys";
    private static final String KEY_REGISTER_STEP = "security-keys/register";
    private static final Set<String> KEY_STEPS = Set.of(SECURITY_KEYS_STEP, "security-keys/registration-options",
        KEY_REGISTER_STEP, "security-keys/remove");
    private static final Set<String> ACCOUNT_STEPS = Set.of(SECOND_FACTOR_STEP, "authenticator/setup",
        "authenticator/resend", "authenticator/confirm", "authenticator/disable");
    private static final String SETUP_COOKIE = "velode_identity_authenticator_setup";
    private static final int MAX_BODY_BYTES = 8192;
    private static final int LOCKED = 423;
    private static final int TOO_MANY_REQUESTS = 429;

    private final transient VelodeIdentity identity;
    private final String appOrigin;
    private final String loginPage;
    private final String signedOutPage;
    private final String ssoDomain;

    VelodeIdentityFilter(VelodeIdentity identity, String appOrigin, String loginPage, String signedOutPage) {
        this(identity, appOrigin, loginPage, signedOutPage, null);
    }

    /**
     * @param loginPage path of the application's own sign-in page, as {@code velode.identity.login-page} gives it
     * @param signedOutPage path a sign-out leaves the browser at, as {@code velode.identity.signed-out-page} gives it
     * @param ssoDomain domain the application shares its sign-in under, as {@code velode.identity.sso-domain} gives
     *     it, or null when it shares none
     */
    VelodeIdentityFilter(
        VelodeIdentity identity, String appOrigin, String loginPage, String signedOutPage, String ssoDomain
    ) {
        this.identity = identity;
        this.appOrigin = appOrigin;
        this.loginPage = loginPage;
        this.signedOutPage = signedOutPage;
        this.ssoDomain = ssoDomain;
    }

    @Override
    protected void doFilter(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
        throws IOException, ServletException {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        switch (path) {
            case VelodeIdentity.OAUTH_CALLBACK_PATH -> oauthCallback(request, response);
            case WEBAUTHN_SCRIPT_PATH -> webAuthnScript(request, response);
            case LOGOUT_PATH -> logout(request, response);
            case SSO_PATH -> sso(request, response);
            default -> {
                if (path.startsWith(FLOW_PATH)) {
                    flow(path.substring(FLOW_PATH.length()), request, response);
                } else if (path.startsWith(ACCOUNT_PATH)) {
                    renew(request, response);
                    account(path.substring(ACCOUNT_PATH.length()), request, response);
                } else {
                    renew(request, response);
                    chain.doFilter(request, response);
                }
            }
        }
    }

    /**
     * Renews the session of a request whose access token is about to expire, keeping the new tokens in the browser,
     * and drops the cookies of a session Identity ended. A request without the connector's cookies is left as it is.
     * The application then reads who the user is from {@link VelodeIdentity#currentUser}.
     */
    private void renew(HttpServletRequest request, HttpServletResponse response) {
        Renewal renewal;
        try {
            renewal = identity.renew(request);
        } catch (IdentityUnavailableException exception) {
            // Without Identity's keys nobody can be recognised; the application asks and answers for itself.
            return;
        }
        if (renewal.session() != null) {
            keep(renewal.session(), request, response);
        } else if (renewal.ended()) {
            drop(request, response);
        }
    }

    /** Both tokens live as long as the session may still be renewed; the access token's own expiry is in it. */
    private static void keep(IdentitySession session, HttpServletRequest request, HttpServletResponse response) {
        Duration lifetime = Duration.between(Instant.now(), session.refreshExpiresAt());
        response.addCookie(cookie(VelodeIdentity.ACCESS_COOKIE, session.accessToken(), lifetime, request));
        response.addCookie(cookie(VelodeIdentity.REFRESH_COOKIE, session.refreshToken(), lifetime, request));
    }

    private static void drop(HttpServletRequest request, HttpServletResponse response) {
        response.addCookie(cookie(VelodeIdentity.ACCESS_COOKIE, "", Duration.ZERO, request));
        response.addCookie(cookie(VelodeIdentity.REFRESH_COOKIE, "", Duration.ZERO, request));
    }

    /**
     * JSON steps for the application's own sign-in page. Identity decides every step; the flow stays in an HttpOnly
     * cookie the page's scripts never read. JSON bodies and the origin check keep other sites from starting or
     * continuing a flow.
     */
    private void flow(String step, HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setHeader("Cache-Control", "no-store");
        boolean post = "POST".equals(request.getMethod());
        if (!FLOW_STEPS.contains(step)) {
            json(response, HttpServletResponse.SC_NOT_FOUND, Map.of("error", "NOT_FOUND"));
            return;
        }
        // Options is read with GET; every other step is a POST.
        if ("options".equals(step) == post) {
            json(response, HttpServletResponse.SC_METHOD_NOT_ALLOWED, Map.of("error", "METHOD_NOT_ALLOWED"));
            return;
        }
        if (post && (request.getContentType() == null
            || !request.getContentType().toLowerCase(Locale.ROOT).startsWith("application/json"))) {
            json(response, HttpServletResponse.SC_UNSUPPORTED_MEDIA_TYPE, Map.of("error", "JSON_REQUIRED"));
            return;
        }
        if (post && !sameOrigin(request, false)) {
            json(response, HttpServletResponse.SC_FORBIDDEN, Map.of("error", "CROSS_ORIGIN"));
            return;
        }
        Map<String, Object> body = post
            ? body(request, CREDENTIAL_STEPS.contains(step) ? MAX_CREDENTIAL_BODY_BYTES : MAX_BODY_BYTES)
            : Map.of();
        if (body == null) {
            json(response, HttpServletResponse.SC_BAD_REQUEST, Map.of("error", "INVALID_REQUEST"));
            return;
        }
        try {
            if ("options".equals(step)) {
                options(response);
                return;
            }
            if (OAUTH_START_STEP.equals(step)) {
                oauthStart(body, request, response);
                return;
            }
            Browser browser = Browser.of(request);
            // An authenticator code may continue an email sign-in or a provider sign-in alike.
            Optional<LoginFlow> flow = flowCookie(request).map(FlowCookie::flow);
            boolean starts = "start".equals(step) || PASSKEY_START_STEP.equals(step);
            if (!starts && flow.isEmpty()) {
                json(response, HttpServletResponse.SC_BAD_REQUEST, Map.of("error", "NO_FLOW"));
                return;
            }
            LoginStep result = switch (step) {
                case "start" -> identity.startLogin(text(body, "email"), browser, text(body, "turnstileToken"));
                case "resend" -> identity.resendLoginCode(flow.get(), browser, text(body, "turnstileToken"));
                case "code" -> identity.submitLoginCode(flow.get(), text(body, "code"), browser);
                case "security-key-options" -> identity.securityKeyOptions(flow.get(), browser);
                case "security-key" -> identity.submitSecurityKey(
                    flow.get(), text(body, "credential"), browser, text(body, "turnstileToken"));
                case PASSKEY_START_STEP -> identity.startPasskeyLogin(browser);
                case "passkey" -> identity.submitPasskey(flow.get(), text(body, "credential"), browser);
                default -> identity.submitAuthenticatorCode(
                    flow.get(), text(body, "code"), browser, text(body, "turnstileToken"));
            };
            respond(result, request, response);
        } catch (IdentityUnavailableException exception) {
            json(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE, Map.of("error", IDENTITY_UNAVAILABLE));
        }
    }

    /**
     * Starts a provider sign-in and answers where to send the browser. The flow, the provider and where to land
     * afterwards stay in the flow cookie, which the provider's return to {@link VelodeIdentity#OAUTH_CALLBACK_PATH}
     * carries back: it is a top-level navigation, which {@code SameSite=Lax} cookies follow.
     */
    private void oauthStart(Map<String, Object> body, HttpServletRequest request, HttpServletResponse response)
        throws IOException {
        String provider = text(body, "provider");
        OAuthStart started = identity.startOAuthLogin(provider, Browser.of(request), text(body, "turnstileToken"));
        if (started.failed()) {
            String error = OAUTH_START_ERRORS.contains(started.error()) ? started.error() : IDENTITY_UNAVAILABLE;
            json(response, status(error), Map.of("error", error));
            return;
        }
        // A browser drops a cookie over 4 KB, which would end the sign-in at the callback.
        String returnTo = localPath(text(body, RETURN_PARAMETER));
        FlowCookie flow = new FlowCookie(started.flow(), provider,
            returnTo.length() > MAX_RETURN_TO_LENGTH ? HOME : returnTo);
        response.addCookie(cookie(FLOW_COOKIE, flow.value(), FLOW_TTL, request));
        Map<String, String> fields = new LinkedHashMap<>();
        fields.put("next", "REDIRECT");
        fields.put("url", started.authorizationUrl());
        json(response, HttpServletResponse.SC_OK, fields);
    }

    /**
     * The provider returns the browser here, from its own site, so no origin check applies: the flow cookie, which
     * only this application sets, and the state Identity compares are what tie the return to the sign-in this browser
     * started. Every answer is a redirect, to where the sign-in started from once it is done and otherwise to the
     * application's sign-in page; nothing of the request reaches either address.
     */
    private void oauthCallback(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setHeader("Cache-Control", "no-store");
        // The address carries the provider's one-time code; no page reached from here may see it.
        response.setHeader("Referrer-Policy", "no-referrer");
        if ("POST".equals(request.getMethod())) {
            oauthFormPost(request, response);
            return;
        }
        if (!"GET".equals(request.getMethod())) {
            response.setHeader("Allow", "GET, POST");
            response.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED, "The provider returns with a GET or a form");
            return;
        }
        Optional<FlowCookie> flow = flowCookie(request).filter(FlowCookie::fromProvider);
        if (flow.isEmpty()) {
            signInFailed("NO_FLOW", request, response);
            return;
        }
        LoginStep step;
        try {
            step = identity.completeOAuthLogin(flow.get().flow(), request.getParameter("state"),
                request.getParameter("code"), request.getParameter("error"), request.getParameter("iss"),
                Browser.of(request));
        } catch (IdentityUnavailableException exception) {
            signInFailed(IDENTITY_UNAVAILABLE, request, response);
            return;
        }
        if (step.failed()) {
            signInFailed(step.error(), request, response);
            return;
        }
        String returnTo = flow.get().returnTo();
        switch (step.next()) {
            case DONE -> {
                signedIn(step.session(), request, response, true);
                seeOther(response, request.getContextPath() + returnTo);
            }
            case TOTP, SECURITY_KEY -> {
                // The same flow continues with the account's second factor on the application's sign-in page.
                response.addCookie(cookie(FLOW_COOKIE, flow.get().value(), FLOW_TTL, request));
                seeOther(response, request.getContextPath() + loginPage
                    + "?step=" + (step.next() == LoginStep.Next.TOTP ? "totp" : "security-key")
                    // Only names of this fixed list reach the address.
                    + (step.methods().size() > 1 ? "&methods=" + String.join(",", step.methods()) : "")
                    + "&" + RETURN_PARAMETER + "=" + URLEncoder.encode(returnTo, StandardCharsets.UTF_8));
            }
            default -> signInFailed(LoginStep.LOGIN_FAILED, request, response);
        }
    }

    /**
     * A provider that answers with a form, as Apple does, posts it from its own site, and a {@code SameSite=Lax}
     * cookie does not follow another site's form: the flow cookie is not here. The browser is sent back to this
     * address with a GET, a navigation the cookie does follow, carrying only what the provider's return carries in
     * an address. Nothing is decided here, so anybody's form gets no further than the same GET would.
     */
    private void oauthFormPost(HttpServletRequest request, HttpServletResponse response) {
        String type = request.getContentType();
        if (type == null || !type.toLowerCase(Locale.ROOT).startsWith("application/x-www-form-urlencoded")) {
            signInFailed(LoginStep.LOGIN_FAILED, request, response);
            return;
        }
        StringBuilder query = new StringBuilder();
        for (String name : OAUTH_RETURN_PARAMETERS) {
            String value = request.getParameter(name);
            if (value != null && !value.isEmpty() && value.length() <= MAX_OAUTH_PARAMETER_LENGTH) {
                query.append(query.isEmpty() ? "?" : "&").append(name).append('=')
                    .append(URLEncoder.encode(value, StandardCharsets.UTF_8));
            }
        }
        if (query.isEmpty()) {
            signInFailed(LoginStep.LOGIN_FAILED, request, response);
            return;
        }
        seeOther(response, request.getContextPath() + VelodeIdentity.OAUTH_CALLBACK_PATH + query);
    }

    /** Ends the flow and tells the sign-in page why, only ever with a code: nothing else of the request is echoed. */
    private void signInFailed(String error, HttpServletRequest request, HttpServletResponse response) {
        response.addCookie(cookie(FLOW_COOKIE, "", Duration.ZERO, request));
        String code = error != null && ERROR_CODE.matcher(error).matches() ? error : LoginStep.LOGIN_FAILED;
        seeOther(response, request.getContextPath() + loginPage + "?error="
            + URLEncoder.encode(code, StandardCharsets.UTF_8));
    }

    /** A 303 makes the browser load the next page with a GET, whatever brought it here. */
    private static void seeOther(HttpServletResponse response, String location) {
        response.setStatus(SEE_OTHER);
        response.setHeader("Location", location);
    }

    /**
     * JSON steps on the signed-in user's second factor, for the application's own settings page. The user is the one
     * the session cookie names; a setup in progress stays in an HttpOnly cookie the page's scripts never read, so the
     * page only shows its QR code and key. The same checks as the sign-in steps keep other sites out.
     */
    private void account(String step, HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setHeader("Cache-Control", "no-store");
        boolean post = "POST".equals(request.getMethod());
        if (!ACCOUNT_STEPS.contains(step) && !KEY_STEPS.contains(step)) {
            json(response, HttpServletResponse.SC_NOT_FOUND, Map.of("error", "NOT_FOUND"));
            return;
        }
        // The second factors and the keys are read with GET; every change is a POST.
        if ((SECOND_FACTOR_STEP.equals(step) || SECURITY_KEYS_STEP.equals(step)) == post) {
            json(response, HttpServletResponse.SC_METHOD_NOT_ALLOWED, Map.of("error", "METHOD_NOT_ALLOWED"));
            return;
        }
        if (post && (request.getContentType() == null
            || !request.getContentType().toLowerCase(Locale.ROOT).startsWith("application/json"))) {
            json(response, HttpServletResponse.SC_UNSUPPORTED_MEDIA_TYPE, Map.of("error", "JSON_REQUIRED"));
            return;
        }
        if (post && !sameOrigin(request, false)) {
            json(response, HttpServletResponse.SC_FORBIDDEN, Map.of("error", "CROSS_ORIGIN"));
            return;
        }
        Map<String, Object> body = post
            ? body(request, KEY_REGISTER_STEP.equals(step) ? MAX_CREDENTIAL_BODY_BYTES : MAX_BODY_BYTES)
            : Map.of();
        if (body == null) {
            json(response, HttpServletResponse.SC_BAD_REQUEST, Map.of("error", "INVALID_REQUEST"));
            return;
        }
        if (KEY_STEPS.contains(step)) {
            securityKeys(step, body, request, response);
            return;
        }
        Optional<AuthenticatorSetup> setup = setupCookie(request);
        if (("authenticator/resend".equals(step) || "authenticator/confirm".equals(step)) && setup.isEmpty()) {
            json(response, HttpServletResponse.SC_BAD_REQUEST, Map.of("error", "NO_SETUP"));
            return;
        }
        try {
            AccountStep result = switch (step) {
                case SECOND_FACTOR_STEP -> identity.secondFactor(request);
                case "authenticator/setup" -> identity.startAuthenticatorSetup(request);
                case "authenticator/resend" -> identity.resendAuthenticatorCode(request, setup.get());
                case "authenticator/confirm" -> identity.confirmAuthenticator(
                    request, setup.get(), text(body, "emailCode"), text(body, "code"));
                default -> identity.disableAuthenticator(request, text(body, "code"));
            };
            respond(step, result, request, response);
        } catch (IdentityUnavailableException exception) {
            json(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE, Map.of("error", "IDENTITY_UNAVAILABLE"));
        }
    }

    /**
     * The signed-in user's security keys, for the application's own settings page: the list, what the browser needs
     * to create one, the key it created, and removing one. Identity decides who may change them and when.
     */
    private void securityKeys(
        String step, Map<String, Object> body, HttpServletRequest request, HttpServletResponse response
    ) throws IOException {
        try {
            SecurityKeysStep result = switch (step) {
                case SECURITY_KEYS_STEP -> identity.securityKeys(request);
                case KEY_REGISTER_STEP -> identity.registerSecurityKey(
                    request, text(body, "name"), text(body, "credential"));
                case "security-keys/remove" -> identity.removeSecurityKey(request, keyId(text(body, "keyId")));
                default -> identity.securityKeyRegistrationOptions(request);
            };
            if (result.failed()) {
                json(response, accountStatus(result.error()), Map.of("error", result.error()));
                return;
            }
            if (result.options() != null) {
                // JSON text, as Identity wrote it: the page parses it and gives it to the browser.
                json(response, HttpServletResponse.SC_OK, Map.of("options", result.options()));
                return;
            }
            Map<String, Object> fields = new LinkedHashMap<>();
            fields.put("available", result.available());
            fields.put("keys", result.keys().stream().map(VelodeIdentityFilter::key).toList());
            json(response, HttpServletResponse.SC_OK, fields);
        } catch (IdentityUnavailableException exception) {
            json(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE, Map.of("error", IDENTITY_UNAVAILABLE));
        }
    }

    private static Map<String, Object> key(SecurityKey key) {
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("id", key.id().toString());
        fields.put("name", key.name());
        fields.put("createdAt", key.createdAt().toString());
        if (key.lastUsedAt() != null) {
            fields.put("lastUsedAt", key.lastUsedAt().toString());
        }
        fields.put("usable", key.usable());
        return fields;
    }

    /** The key a page names, or null for anything that names none: Identity then refuses the step. */
    private static UUID keyId(String value) {
        try {
            return value == null ? null : UUID.fromString(value);
        } catch (IllegalArgumentException exception) {
            return null;
        }
    }

    private void respond(String step, AccountStep result, HttpServletRequest request, HttpServletResponse response)
        throws IOException {
        if (result.failed()) {
            if ("SETUP_EXPIRED".equals(result.error())) {
                response.addCookie(cookie(SETUP_COOKIE, "", Duration.ZERO, request));
            }
            json(response, accountStatus(result.error()), Map.of("error", result.error()));
            return;
        }
        if (result.setup() != null) {
            AuthenticatorSetup setup = result.setup();
            response.addCookie(cookie(SETUP_COOKIE, setup.id() + "." + setup.manualKey(),
                Duration.between(Instant.now(), setup.expiresAt()), request));
            Map<String, Object> fields = new LinkedHashMap<>();
            fields.put("manualKey", setup.manualKey());
            fields.put("otpauthUri", setup.otpauthUri());
            fields.put("qrDataUri", setup.qrDataUri());
            fields.put("expiresAt", setup.expiresAt().toString());
            json(response, HttpServletResponse.SC_OK, fields);
            return;
        }
        if ("authenticator/resend".equals(step)) {
            json(response, HttpServletResponse.SC_OK, Map.of("sent", true));
            return;
        }
        if ("authenticator/confirm".equals(step)) {
            response.addCookie(cookie(SETUP_COOKIE, "", Duration.ZERO, request));
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("authenticator", result.secondFactor().authenticator());
        fields.put("securityKeys", result.secondFactor().securityKeys());
        json(response, HttpServletResponse.SC_OK, fields);
    }

    private static int accountStatus(String error) {
        return switch (error) {
            case AccountStep.SIGNED_OUT, "INVALID_SESSION" -> HttpServletResponse.SC_UNAUTHORIZED;
            case "INVALID_CODE", "INVALID_EMAIL_CODE", "VALIDATION_ERROR", "INVALID_CREDENTIAL", "INVALID_NAME",
                "SECURITY_KEYS_UNAVAILABLE" -> HttpServletResponse.SC_BAD_REQUEST;
            case "RECENT_AUTHENTICATION_REQUIRED" -> HttpServletResponse.SC_FORBIDDEN;
            case "KEY_NOT_FOUND" -> HttpServletResponse.SC_NOT_FOUND;
            case "ALREADY_ENABLED", "NOT_ENABLED", "ALREADY_REGISTERED", "TOO_MANY_KEYS", "ADMIN_FACTOR_REQUIRED" ->
                HttpServletResponse.SC_CONFLICT;
            case "SETUP_EXPIRED" -> HttpServletResponse.SC_GONE;
            case "LOCKED" -> LOCKED;
            case "RATE_LIMITED" -> TOO_MANY_REQUESTS;
            default -> HttpServletResponse.SC_SERVICE_UNAVAILABLE;
        };
    }

    private static Optional<AuthenticatorSetup> setupCookie(HttpServletRequest request) {
        String[] parts = cookieValue(request, SETUP_COOKIE).split("\\.", 2);
        try {
            return parts.length == 2
                ? Optional.of(new AuthenticatorSetup(UUID.fromString(parts[0]), parts[1], null, null, null))
                : Optional.empty();
        } catch (IllegalArgumentException exception) {
            return Optional.empty();
        }
    }

    private void options(HttpServletResponse response) throws IOException {
        Optional<LoginOptions> options = identity.loginOptions();
        if (options.isEmpty()) {
            json(response, HttpServletResponse.SC_SERVICE_UNAVAILABLE, Map.of("error", LoginStep.NOT_CONNECTED));
            return;
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        if (options.get().turnstileSiteKey() != null) {
            fields.put("turnstileSiteKey", options.get().turnstileSiteKey());
            // The action of a token that starts a sign-in, and of the one asked for after wrong second-factor codes.
            if (options.get().turnstileAction() != null) {
                fields.put("turnstileAction", options.get().turnstileAction());
            }
            if (options.get().secondFactorTurnstileAction() != null) {
                fields.put("secondFactorTurnstileAction", options.get().secondFactorTurnstileAction());
            }
        }
        fields.put("providers", options.get().providers());
        fields.put("passkeys", options.get().passkeys());
        json(response, HttpServletResponse.SC_OK, fields);
    }

    private void respond(LoginStep step, HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (step.failed()) {
            json(response, status(step.error()), Map.of("error", step.error()));
            return;
        }
        if (step.next() == LoginStep.Next.DONE) {
            signedIn(step.session(), request, response, true);
        } else {
            response.addCookie(cookie(FLOW_COOKIE, new FlowCookie(step.flow(), null, null).value(), FLOW_TTL, request));
        }
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("next", step.next().name());
        if (!step.methods().isEmpty()) {
            fields.put("methods", step.methods());
        }
        if (step.options() != null) {
            // JSON text, as Identity wrote it: the page parses it and gives it to the browser.
            fields.put("options", step.options());
        }
        json(response, HttpServletResponse.SC_OK, fields);
    }

    /**
     * The script an application's page loads to use security keys, served from the application's own origin so that
     * a content security policy of {@code script-src 'self'} admits it. It is the same for every user.
     */
    private void webAuthnScript(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (!"GET".equals(request.getMethod()) && !"HEAD".equals(request.getMethod())) {
            response.setHeader("Allow", "GET, HEAD");
            response.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED, "The script is read with a GET");
            return;
        }
        response.setHeader("Cache-Control", "public, max-age=3600");
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setContentType("text/javascript");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        try (InputStream script = VelodeIdentityFilter.class.getResourceAsStream(WEBAUTHN_SCRIPT)) {
            script.transferTo(response.getOutputStream());
        }
    }

    /**
     * The user's session goes in its cookies and the flow that led to it ends.
     *
     * @param share whether the user just signed in here, so that the sign-in may be shared under
     *     {@code velode.identity.sso-domain}; a session that came from a shared sign-in starts no other
     */
    private void signedIn(
        IdentitySession session, HttpServletRequest request, HttpServletResponse response, boolean share
    ) {
        keep(session, request, response);
        response.addCookie(cookie(FLOW_COOKIE, "", Duration.ZERO, request));
        if (!share || ssoDomain == null) {
            return;
        }
        try {
            identity.shareSignIn(session, Browser.of(request)).ifPresent(shared -> response.addCookie(
                ssoCookie(shared.token(), Duration.between(Instant.now(), shared.expiresAt()))));
        } catch (IdentityUnavailableException exception) {
            // The user is signed in to this application all the same; the others ask for their own sign-in.
        }
    }

    /**
     * Signs the browser in with the sign-in it shares under {@code velode.identity.sso-domain}, when it holds one,
     * and sends it on to {@code returnTo}; otherwise to the application's sign-in page, which goes on from there.
     * The application sends a browser here when it has no session, once: this address never leads back to itself.
     * Another site that sends a browser here signs its user in as themselves, which is what the cookie is for.
     */
    private void sso(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setHeader("Cache-Control", "no-store");
        if (!"GET".equals(request.getMethod())) {
            response.setHeader("Allow", "GET");
            response.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED, "A shared sign-in is used with a GET");
            return;
        }
        String asked = localPath(request.getParameter(RETURN_PARAMETER));
        String returnTo = asked.length() > MAX_RETURN_TO_LENGTH ? HOME : asked;
        String error = null;
        renew(request, response);
        try {
            if (identity.currentUser(request).isPresent()) {
                seeOther(response, request.getContextPath() + returnTo);
                return;
            }
            String token = cookieValue(request, SSO_COOKIE);
            if (ssoDomain != null && !token.isEmpty()) {
                LoginStep step = identity.signInWithSharedSignIn(token, Browser.of(request));
                if (!step.failed() && step.next() == LoginStep.Next.DONE) {
                    signedIn(step.session(), request, response, false);
                    seeOther(response, request.getContextPath() + returnTo);
                    return;
                }
                if (LoginStep.INVALID_SSO_SESSION.equals(step.error())) {
                    // The shared sign-in ended; the cookie would only be refused again.
                    response.addCookie(ssoCookie("", Duration.ZERO));
                } else if ("ACCESS_DENIED".equals(step.error())) {
                    error = step.error();
                }
            }
        } catch (IdentityUnavailableException exception) {
            // The sign-in page tells the user when Identity cannot be reached.
        }
        seeOther(response, request.getContextPath() + loginPage
            + "?" + RETURN_PARAMETER + "=" + URLEncoder.encode(returnTo, StandardCharsets.UTF_8)
            + (error == null ? "" : "&error=" + error));
    }

    /** Every application under the domain reads it, so it is for the whole domain; scripts never read it. */
    private Cookie ssoCookie(String value, Duration lifetime) {
        Cookie cookie = new Cookie(SSO_COOKIE, value);
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        cookie.setDomain(ssoDomain);
        cookie.setPath("/");
        cookie.setMaxAge((int) Math.max(0, lifetime.toSeconds()));
        cookie.setAttribute("SameSite", "Lax");
        return cookie;
    }

    private static int status(String error) {
        return switch (error) {
            case "INVALID_CODE", "INVALID_CREDENTIAL", "TURNSTILE_REJECTED", "VALIDATION_ERROR", "PROVIDER_UNAVAILABLE",
                "PASSKEYS_UNAVAILABLE" -> HttpServletResponse.SC_BAD_REQUEST;
            case "ACCESS_DENIED" -> HttpServletResponse.SC_FORBIDDEN;
            case "LOCKED" -> LOCKED;
            case "RATE_LIMITED" -> TOO_MANY_REQUESTS;
            default -> HttpServletResponse.SC_SERVICE_UNAVAILABLE;
        };
    }

    /**
     * The flow in the cookie: {@code id.secret} for an email sign-in, followed by {@code .provider.returnTo} for a
     * provider sign-in. Flow secrets are base64url and provider names lowercase letters, digits and hyphens, so the
     * dots separate them; where to land afterwards is base64url too, and checked again when it is read.
     */
    private static Optional<FlowCookie> flowCookie(HttpServletRequest request) {
        String[] parts = cookieValue(request, FLOW_COOKIE).split("\\.", -1);
        if ((parts.length != 2 && parts.length != 4) || parts[1].isEmpty()) {
            return Optional.empty();
        }
        LoginFlow flow;
        try {
            flow = new LoginFlow(UUID.fromString(parts[0]), parts[1]);
        } catch (IllegalArgumentException exception) {
            return Optional.empty();
        }
        if (parts.length == 2) {
            return Optional.of(new FlowCookie(flow, null, null));
        }
        return VelodeIdentity.PROVIDER.matcher(parts[2]).matches()
            ? Optional.of(new FlowCookie(flow, parts[2], localPath(decoded(parts[3]))))
            : Optional.empty();
    }

    /** A small JSON object, or null when the body is too large or not one. */
    private static Map<String, Object> body(HttpServletRequest request) throws IOException {
        return body(request, MAX_BODY_BYTES);
    }

    private static Map<String, Object> body(HttpServletRequest request, int maxBytes) throws IOException {
        byte[] bytes = request.getInputStream().readNBytes(maxBytes + 1);
        if (bytes.length > maxBytes) {
            return null;
        }
        String text = new String(bytes, StandardCharsets.UTF_8);
        if (text.isBlank()) {
            return Map.of();
        }
        try {
            return IdentityClient.parse(text);
        } catch (JsonParseException exception) {
            return null;
        }
    }

    private static String text(Map<String, Object> body, String field) {
        return body.get(field) instanceof String value ? value : null;
    }

    private static void json(HttpServletResponse response, int status, Map<String, ?> fields) throws IOException {
        response.setStatus(status);
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setContentType("application/json");
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.getWriter().write(IdentityClient.json(fields));
    }

    /**
     * Signing out is a form this application posts. Another site can make a browser follow a link with the session
     * cookie, so a link signs nobody out, and a form must show that this application sent it.
     */
    private void logout(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.setHeader("Cache-Control", "no-store");
        if (!"POST".equals(request.getMethod())) {
            response.setHeader("Allow", "POST");
            response.sendError(HttpServletResponse.SC_METHOD_NOT_ALLOWED, "Sign-out must be a POST");
            return;
        }
        if (!sameOrigin(request, true)) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN, "Sign-out must start in this application");
            return;
        }
        // The user is signed out here at once, and at Identity too: the session stops being renewed everywhere. The
        // browser stays in this application.
        String refresh = cookieValue(request, VelodeIdentity.REFRESH_COOKIE);
        String token = refresh.isBlank() ? cookieValue(request, VelodeIdentity.ACCESS_COOKIE) : refresh;
        if (!token.isBlank()) {
            signOut(token);
        }
        drop(request, response);
        if (ssoDomain != null) {
            // Identity ended the shared sign-in with the session; without its cookie no application tries it again.
            response.addCookie(ssoCookie("", Duration.ZERO));
        }
        seeOther(response, request.getContextPath() + signedOutPage);
    }

    /** A sign-out does not wait for Identity: unreachable, the user is still signed out of this application. */
    private void signOut(String token) {
        try {
            identity.signOut(token);
        } catch (IdentityUnavailableException exception) {
            // The cookies go all the same; the access token expires within minutes.
        }
    }

    /**
     * Browsers say which site started a request, and a request that names another site is always refused. One that
     * sends neither header is accepted for the JSON steps, whose body another site's form cannot send and which
     * callers other than browsers also use. Signing out has no such body, so there it is refused: current browsers
     * send at least one of the headers with a form this application posts.
     *
     * @param evidenceRequired refuse a request that does not say where it came from
     */
    private boolean sameOrigin(HttpServletRequest request, boolean evidenceRequired) {
        String site = request.getHeader("Sec-Fetch-Site");
        String origin = request.getHeader("Origin");
        if (evidenceRequired && site == null && origin == null) {
            return false;
        }
        return (site == null || "same-origin".equals(site) || "none".equals(site))
            && (origin == null || appOrigin.equals(origin));
    }

    private static String decoded(String value) {
        try {
            return new String(Base64.getUrlDecoder().decode(value), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException exception) {
            return HOME;
        }
    }

    /** Only paths inside this application are followed after sign-in. */
    private static String localPath(String path) {
        return path != null && path.startsWith("/") && !path.startsWith("//") && !path.contains("\\")
            && path.chars().noneMatch(Character::isISOControl) ? path : HOME;
    }

    private static String cookieValue(HttpServletRequest request, String name) {
        if (request.getCookies() != null) {
            for (Cookie cookie : request.getCookies()) {
                if (name.equals(cookie.getName())) {
                    return cookie.getValue();
                }
            }
        }
        return "";
    }

    /**
     * A sign-in on the application's own page, as its cookie keeps it.
     *
     * @param provider the provider of a provider sign-in, null for an email sign-in
     * @param returnTo where a provider sign-in lands once done, a path inside this application
     */
    private record FlowCookie(LoginFlow flow, String provider, String returnTo) {

        boolean fromProvider() {
            return provider != null;
        }

        String value() {
            String value = flow.id() + "." + flow.secret();
            return provider == null ? value : value + "." + provider + "." + Base64.getUrlEncoder().withoutPadding()
                .encodeToString(returnTo.getBytes(StandardCharsets.UTF_8));
        }

        @Override
        public String toString() {
            return "FlowCookie[flow=" + flow + ", provider=" + provider + "]";
        }
    }

    private static Cookie cookie(String name, String value, Duration lifetime, HttpServletRequest request) {
        Cookie cookie = new Cookie(name, value);
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        cookie.setPath(request.getContextPath().isEmpty() ? "/" : request.getContextPath());
        cookie.setMaxAge((int) Math.max(0, lifetime.toSeconds()));
        cookie.setAttribute("SameSite", "Lax");
        return cookie;
    }
}
